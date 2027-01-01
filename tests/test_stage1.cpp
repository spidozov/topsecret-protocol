#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef NOGDI
#define NOGDI
#endif
#endif

#include "config.hpp"
#include "smart_router.hpp"
#include "ts_client.hpp"
#include "ts_core.hpp"
#include "ts_logger.hpp"
#include "ts_server.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using boost::asio::ip::tcp;
using boost::asio::ip::udp;

namespace {

int g_failures = 0;

void report_check(bool cond, const char* expr, const char* file, int line, const std::string& detail = {}) {
    if (!cond) {
        ++g_failures;
        std::cerr << "[FAIL] " << file << ":" << line << " (" << expr << ")";
        if (!detail.empty()) {
            std::cerr << " - " << detail;
        }
        std::cerr << std::endl;
    }
}

#define CHECK(cond) report_check(static_cast<bool>(cond), #cond, __FILE__, __LINE__)
#define CHECK_MSG(cond, msg) report_check(static_cast<bool>(cond), #cond, __FILE__, __LINE__, (msg))

struct IoRunner {
    boost::asio::io_context io;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work;
    std::vector<std::thread> threads;

    explicit IoRunner(size_t n_threads = 2)
        : work(boost::asio::make_work_guard(io)) {
        for (size_t i = 0; i < n_threads; ++i) {
            threads.emplace_back([this]() {
                io.run();
            });
        }
    }

    void stop() {
        work.reset();
        io.stop();
        for (auto& t : threads) {
            if (t.joinable()) {
                t.join();
            }
        }
        threads.clear();
    }

    ~IoRunner() {
        stop();
    }
};

template <typename Pred>
bool wait_until(Pred&& pred, int timeout_ms = 10000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

uint16_t reserve_free_udp_port() {
    boost::asio::io_context tmp_io;
    udp::socket sock(tmp_io, udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    uint16_t port = sock.local_endpoint().port();
    boost::system::error_code ec;
    sock.close(ec);
    return port;
}

uint16_t reserve_free_tcp_port() {
    boost::asio::io_context tmp_io;
    tcp::acceptor acc(tmp_io, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    uint16_t port = acc.local_endpoint().port();
    boost::system::error_code ec;
    acc.close(ec);
    return port;
}

std::string find_reachable_non_loopback_ipv4() {
    try {
        boost::asio::io_context tmp_io;
        udp::socket probe_route(tmp_io, udp::v4());
        boost::system::error_code ec;
        probe_route.connect(udp::endpoint(boost::asio::ip::make_address_v4("8.8.8.8"), 53), ec);
        if (ec) {
            return "";
        }
        const auto ep = probe_route.local_endpoint(ec);
        if (ec || !ep.address().is_v4() || ep.address().is_loopback() || ep.address().is_unspecified()) {
            return "";
        }
        const std::string cand = ep.address().to_string();

        // Confirm UDP packets sent to cand actually arrive with non-loopback source addr
        udp::socket srv_probe(tmp_io, udp::endpoint(udp::v4(), 0));
        udp::socket cli_probe(tmp_io, udp::endpoint(udp::v4(), 0));
        cli_probe.non_blocking(true, ec);
        srv_probe.non_blocking(true, ec);

        const uint8_t ping = 0x42;
        const udp::endpoint dst(boost::asio::ip::make_address_v4(cand), srv_probe.local_endpoint().port());
        cli_probe.send_to(boost::asio::buffer(&ping, 1), dst, 0, ec);
        if (ec) {
            return "";
        }

        uint8_t buf[8]{};
        udp::endpoint sender;
        for (int i = 0; i < 10; ++i) {
            const size_t n = srv_probe.receive_from(boost::asio::buffer(buf), sender, 0, ec);
            if (!ec && n == 1 && buf[0] == ping) {
                if (sender.address().is_v4() && !sender.address().is_loopback()) {
                    return cand;
                }
                return "";
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    } catch (...) {
    }
    return "";
}

uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]));
}

uint32_t crc32_ieee(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (int b = 0; b < 8; ++b) {
            const uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

bool contains_ascii(const std::vector<uint8_t>& buf, const std::string& needle) {
    if (needle.empty() || buf.size() < needle.size()) {
        return false;
    }
    auto it = std::search(buf.begin(), buf.end(), needle.begin(), needle.end());
    return it != buf.end();
}

std::vector<uint8_t> make_pattern_bytes(size_t len, uint32_t seed) {
    std::vector<uint8_t> out(len);
    uint32_t x = seed ^ 0x9E3779B9u;
    for (size_t i = 0; i < len; ++i) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out[i] = static_cast<uint8_t>((x >> 16) & 0xFFu);
    }
    return out;
}

TSPConfig invoke_parse_args(const std::vector<std::string>& args) {
    std::vector<std::string> mutable_args = args;
    std::vector<char*> argv;
    argv.reserve(mutable_args.size() + 1);
    for (auto& s : mutable_args) {
        argv.push_back(s.data());
    }
    argv.push_back(nullptr);
    return TSPConfig::parse_args(static_cast<int>(mutable_args.size()), argv.data());
}

bool verify_stun_packet(const std::vector<uint8_t>& pkt, bool expect_request) {
    if (pkt.size() < 28) return false;
    if (expect_request) {
        if (!is_stun_request(pkt.data(), pkt.size())) return false;
        if (pkt[0] != 0x00 || pkt[1] != 0x01) return false;
    } else {
        if (!is_stun_response(pkt.data(), pkt.size())) return false;
        if (pkt[0] != 0x01 || pkt[1] != 0x01) return false;
    }
    // RFC 5389 Magic Cookie 0x2112A442
    if (pkt[4] != 0x21 || pkt[5] != 0x12 || pkt[6] != 0xA4 || pkt[7] != 0x42) return false;
    const uint16_t msg_len = read_be16(pkt.data() + 2);
    if (static_cast<size_t>(20 + msg_len) != pkt.size()) return false;

    // Last attribute must be FINGERPRINT (0x8028, len 4) with CRC32 ^ 0x5354554E
    const size_t fp_off = pkt.size() - 8;
    if (read_be16(pkt.data() + fp_off) != 0x8028u) return false;
    if (read_be16(pkt.data() + fp_off + 2) != 0x0004u) return false;
    const uint32_t wire_fp = read_be32(pkt.data() + fp_off + 4);
    const uint32_t expected_fp = crc32_ieee(pkt.data(), fp_off) ^ 0x5354554Eu;
    return wire_fp == expected_fp;
}

class WireCaptureProxy {
public:
    WireCaptureProxy(boost::asio::io_context& io, const udp::endpoint& server_ep)
        : sock_(io, udp::endpoint(boost::asio::ip::address_v4::loopback(), 0)),
          server_ep_(server_ep) {
        boost::system::error_code ec;
        sock_.set_option(boost::asio::socket_base::receive_buffer_size(4 * 1024 * 1024), ec);
        sock_.set_option(boost::asio::socket_base::send_buffer_size(4 * 1024 * 1024), ec);
        start_recv();
    }

    ~WireCaptureProxy() {
        stop();
    }

    uint16_t port() const {
        boost::system::error_code ec;
        auto ep = sock_.local_endpoint(ec);
        return ec ? 0 : ep.port();
    }

    void stop() {
        running_.store(false);
        boost::system::error_code ec;
        sock_.close(ec);
    }

    std::vector<std::vector<uint8_t>> snapshot_packets() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return captured_;
    }

private:
    void start_recv() {
        if (!running_.load()) return;
        sock_.async_receive_from(
            boost::asio::buffer(buf_), sender_ep_,
            [this](const boost::system::error_code& ec, std::size_t bytes) {
                if (!running_.load()) return;
                if (!ec && bytes > 0) {
                    auto pkt = std::make_shared<std::vector<uint8_t>>(buf_.begin(), buf_.begin() + bytes);
                    udp::endpoint dest;
                    bool have_dest = false;
                    {
                        std::lock_guard<std::mutex> lock(mutex_);
                        captured_.push_back(*pkt);
                        if (sender_ep_ == server_ep_) {
                            if (has_client_) {
                                dest = client_ep_;
                                have_dest = true;
                            }
                        } else {
                            client_ep_ = sender_ep_;
                            has_client_ = true;
                            dest = server_ep_;
                            have_dest = true;
                        }
                    }
                    if (have_dest) {
                        sock_.async_send_to(
                            boost::asio::buffer(*pkt), dest,
                            [pkt](const boost::system::error_code&, std::size_t) {});
                    }
                }
                if (!ec || ec != boost::asio::error::operation_aborted) {
                    start_recv();
                }
            });
    }

    udp::socket sock_;
    udp::endpoint server_ep_;
    udp::endpoint client_ep_;
    bool has_client_ = false;
    udp::endpoint sender_ep_;
    std::array<uint8_t, 65535> buf_{};
    std::atomic<bool> running_{true};
    mutable std::mutex mutex_;
    std::vector<std::vector<uint8_t>> captured_;
};

// Deterministic lossy + reordering UDP MITM relay for Test 2.
// Drops exact 10% of all relayed packets with coprime slot rotation (cannot lockstep with timers),
// and reorders every 3rd kept RTP packet behind the following packet (with a 15ms safety flush).
class LossyReorderRelay {
public:
    LossyReorderRelay(boost::asio::io_context& io, const udp::endpoint& server_ep, const std::string& key)
        : sock_(io, udp::endpoint(boost::asio::ip::address_v4::loopback(), 0)),
          c2s_timer_(io),
          s2c_timer_(io),
          server_ep_(server_ep),
          crypto_(key) {
        boost::system::error_code ec;
        sock_.set_option(boost::asio::socket_base::receive_buffer_size(4 * 1024 * 1024), ec);
        sock_.set_option(boost::asio::socket_base::send_buffer_size(4 * 1024 * 1024), ec);
        start_recv();
    }

    ~LossyReorderRelay() {
        stop();
    }

    uint16_t port() const {
        boost::system::error_code ec;
        auto ep = sock_.local_endpoint(ec);
        return ec ? 0 : ep.port();
    }

    void stop() {
        running_.store(false);
        boost::system::error_code ec;
        sock_.close(ec);
        try { c2s_timer_.cancel(); } catch (...) {}
        try { s2c_timer_.cancel(); } catch (...) {}
    }

    size_t dropped_count() const { return dropped_.load(); }
    size_t total_count() const { return total_.load(); }
    size_t reordered_count() const { return reordered_.load(); }
    size_t sack_ack_count() const { return sack_acks_.load(); }
    size_t retransmit_count() const { return retransmits_.load(); }

private:
    struct HoldSlot {
        bool has_held = false;
        std::vector<uint8_t> pkt;
        udp::endpoint dest;
        uint64_t kept_rtp_count = 0;
    };

    void inspect_rtp_copy(const std::vector<uint8_t>& pkt, bool from_client) {
        if (pkt.empty() || pkt[0] < 128 || pkt[0] > 191) return;
        if (pkt.size() >= 2 && pkt[1] >= 200 && pkt[1] <= 206) return; // SRTCP
        uint16_t rtp_seq = 0;
        uint32_t ssrc = 0;
        std::vector<uint8_t> plain;
        if (!crypto_.decrypt(pkt.data(), pkt.size(), rtp_seq, ssrc, plain)) {
            return;
        }
        try {
            TSFrame frame = TSFrame::unpack(plain.data(), plain.size());
            if (frame.command == CMD_ACK) {
                if (frame.sack_mask != 0) {
                    sack_acks_.fetch_add(1);
                }
            } else if (frame.command == CMD_DATA && from_client) {
                const uint64_t key_pair = (static_cast<uint64_t>(frame.stream_id) << 32) |
                                          static_cast<uint64_t>(frame.seq);
                std::lock_guard<std::mutex> lock(inspect_mutex_);
                if (!seen_client_data_seqs_.insert(key_pair).second) {
                    retransmits_.fetch_add(1);
                }
            }
        } catch (...) {
        }
    }

    void send_packet(const std::vector<uint8_t>& pkt, const udp::endpoint& dest) {
        auto shared = std::make_shared<std::vector<uint8_t>>(pkt);
        sock_.async_send_to(
            boost::asio::buffer(*shared), dest,
            [shared](const boost::system::error_code&, std::size_t) {});
    }

    void flush_held_locked(HoldSlot& slot, boost::asio::steady_timer& timer) {
        if (!slot.has_held) return;
        std::vector<uint8_t> pkt = std::move(slot.pkt);
        udp::endpoint dest = slot.dest;
        slot.has_held = false;
        try { timer.cancel(); } catch (...) {}
        send_packet(pkt, dest);
    }

    void arm_flush_timer(bool is_c2s) {
        boost::asio::steady_timer& timer = is_c2s ? c2s_timer_ : s2c_timer_;
        timer.expires_after(std::chrono::milliseconds(15));
        timer.async_wait([this, is_c2s](const boost::system::error_code& ec) {
            if (ec || !running_.load()) return;
            std::lock_guard<std::mutex> lock(mutex_);
            HoldSlot& slot = is_c2s ? c2s_hold_ : s2c_hold_;
            if (slot.has_held) {
                std::vector<uint8_t> pkt = std::move(slot.pkt);
                udp::endpoint dest = slot.dest;
                slot.has_held = false;
                send_packet(pkt, dest);
            }
        });
    }

    void start_recv() {
        if (!running_.load()) return;
        sock_.async_receive_from(
            boost::asio::buffer(buf_), sender_ep_,
            [this](const boost::system::error_code& ec, std::size_t bytes) {
                if (!running_.load()) return;
                if (!ec && bytes > 0) {
                    std::vector<uint8_t> pkt(buf_.begin(), buf_.begin() + bytes);

                    bool from_server = (sender_ep_ == server_ep_);
                    udp::endpoint dest;
                    bool have_dest = false;
                    {
                        std::lock_guard<std::mutex> lock(mutex_);
                        if (from_server) {
                            if (has_client_) {
                                dest = client_ep_;
                                have_dest = true;
                            }
                        } else {
                            client_ep_ = sender_ep_;
                            has_client_ = true;
                            dest = server_ep_;
                            have_dest = true;
                        }
                    }

                    if (have_dest) {
                        inspect_rtp_copy(pkt, !from_server);

                        const uint64_t idx = total_.fetch_add(1);
                        const uint64_t block = idx / 10;
                        const uint64_t drop_slot = (block * 7 + 3) % 10;
                        if ((idx % 10) == drop_slot) {
                            dropped_.fetch_add(1);
                        } else {
                            const bool is_rtp = (pkt[0] >= 128 && pkt[0] <= 191) &&
                                                !(pkt.size() >= 2 && pkt[1] >= 200 && pkt[1] <= 206);
                            if (!is_rtp) {
                                send_packet(pkt, dest);
                            } else {
                                std::lock_guard<std::mutex> lock(mutex_);
                                const bool is_c2s = !from_server;
                                HoldSlot& slot = is_c2s ? c2s_hold_ : s2c_hold_;
                                boost::asio::steady_timer& timer = is_c2s ? c2s_timer_ : s2c_timer_;
                                slot.kept_rtp_count++;
                                if (!slot.has_held && (slot.kept_rtp_count % 3) == 1) {
                                    slot.has_held = true;
                                    slot.pkt = std::move(pkt);
                                    slot.dest = dest;
                                    arm_flush_timer(is_c2s);
                                } else {
                                    send_packet(pkt, dest);
                                    if (slot.has_held) {
                                        reordered_.fetch_add(1);
                                        flush_held_locked(slot, timer);
                                    }
                                }
                            }
                        }
                    }
                }
                if (!ec || ec != boost::asio::error::operation_aborted) {
                    start_recv();
                }
            });
    }

    udp::socket sock_;
    boost::asio::steady_timer c2s_timer_;
    boost::asio::steady_timer s2c_timer_;
    udp::endpoint server_ep_;
    udp::endpoint client_ep_;
    bool has_client_ = false;
    udp::endpoint sender_ep_;
    std::array<uint8_t, 65535> buf_{};
    std::atomic<bool> running_{true};

    std::mutex mutex_;
    HoldSlot c2s_hold_;
    HoldSlot s2c_hold_;

    TSCrypto crypto_;
    std::mutex inspect_mutex_;
    std::unordered_set<uint64_t> seen_client_data_seqs_;

    std::atomic<size_t> total_{0};
    std::atomic<size_t> dropped_{0};
    std::atomic<size_t> reordered_{0};
    std::atomic<size_t> sack_acks_{0};
    std::atomic<size_t> retransmits_{0};
};

class LocalTcpEchoServer {
public:
    explicit LocalTcpEchoServer(boost::asio::io_context& io)
        : io_(io),
          acceptor_(io, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0)) {
        start_accept();
    }

    ~LocalTcpEchoServer() {
        stop();
    }

    uint16_t port() const {
        boost::system::error_code ec;
        auto ep = acceptor_.local_endpoint(ec);
        return ec ? 0 : ep.port();
    }

    size_t accepted_count() const {
        return accepted_.load();
    }

    void stop() {
        running_.store(false);
        boost::system::error_code ec;
        acceptor_.close(ec);
    }

private:
    struct Conn : public std::enable_shared_from_this<Conn> {
        tcp::socket sock;
        std::array<uint8_t, 8192> buf{};

        explicit Conn(boost::asio::io_context& io) : sock(io) {}

        void start() {
            do_read();
        }

        void do_read() {
            auto self = shared_from_this();
            sock.async_read_some(
                boost::asio::buffer(buf),
                [this, self](const boost::system::error_code& ec, std::size_t len) {
                    if (ec || len == 0) {
                        boost::system::error_code cec;
                        sock.close(cec);
                        return;
                    }
                    auto data = std::make_shared<std::vector<uint8_t>>(buf.begin(), buf.begin() + len);
                    boost::asio::async_write(
                        sock, boost::asio::buffer(*data),
                        [this, self, data](const boost::system::error_code& wec, std::size_t) {
                            if (!wec) {
                                do_read();
                            } else {
                                boost::system::error_code cec;
                                sock.close(cec);
                            }
                        });
                });
        }
    };

    void start_accept() {
        if (!running_.load()) return;
        auto conn = std::make_shared<Conn>(io_);
        acceptor_.async_accept(
            conn->sock,
            [this, conn](const boost::system::error_code& ec) {
                if (!running_.load()) return;
                if (!ec) {
                    accepted_.fetch_add(1);
                    conn->start();
                }
                if (!ec || ec != boost::asio::error::operation_aborted) {
                    start_accept();
                }
            });
    }

    boost::asio::io_context& io_;
    tcp::acceptor acceptor_;
    std::atomic<bool> running_{true};
    std::atomic<size_t> accepted_{0};
};

// Synchronous SOCKS5 IPv4 CONNECT helper with bounded socket timeout.
bool socks5_connect_ipv4(uint16_t socks_port,
                         const std::string& dst_ip,
                         uint16_t dst_port,
                         tcp::socket& out_sock,
                         uint8_t& out_reply_status) {
    out_reply_status = 0xFF;
    try {
        boost::system::error_code ec;
        out_sock.connect(tcp::endpoint(boost::asio::ip::address_v4::loopback(), socks_port), ec);
        if (ec) return false;

        // Greeting: VER=5, NMETHODS=1, NOAUTH=0
        const uint8_t greeting[3] = {0x05, 0x01, 0x00};
        boost::asio::write(out_sock, boost::asio::buffer(greeting, sizeof(greeting)), ec);
        if (ec) return false;

        uint8_t method_rep[2] = {0, 0};
        boost::asio::read(out_sock, boost::asio::buffer(method_rep, sizeof(method_rep)), ec);
        if (ec || method_rep[0] != 0x05 || method_rep[1] != 0x00) return false;

        const auto v4 = boost::asio::ip::make_address_v4(dst_ip, ec);
        if (ec) return false;
        const auto bytes = v4.to_bytes();

        uint8_t req[10] = {
            0x05, 0x01, 0x00, 0x01,
            bytes[0], bytes[1], bytes[2], bytes[3],
            static_cast<uint8_t>((dst_port >> 8) & 0xFF),
            static_cast<uint8_t>(dst_port & 0xFF)
        };
        boost::asio::write(out_sock, boost::asio::buffer(req, sizeof(req)), ec);
        if (ec) return false;

        uint8_t rep_hdr[4] = {0, 0, 0, 0};
        boost::asio::read(out_sock, boost::asio::buffer(rep_hdr, sizeof(rep_hdr)), ec);
        if (ec) return false;
        if (rep_hdr[0] != 0x05) return false;
        out_reply_status = rep_hdr[1];

        size_t rest_len = 0;
        if (rep_hdr[3] == 0x01) {
            rest_len = 6;
        } else if (rep_hdr[3] == 0x04) {
            rest_len = 18;
        } else if (rep_hdr[3] == 0x03) {
            uint8_t dlen = 0;
            boost::asio::read(out_sock, boost::asio::buffer(&dlen, 1), ec);
            if (ec) return false;
            rest_len = static_cast<size_t>(dlen) + 2;
        } else {
            return false;
        }

        std::vector<uint8_t> rest(rest_len);
        boost::asio::read(out_sock, boost::asio::buffer(rest), ec);
        if (ec) return false;
        return true;
    } catch (...) {
        return false;
    }
}

void check_socks5_udp_datagrams(boost::asio::io_context& io, uint16_t socks_port) {
    const auto loopback = boost::asio::ip::address_v4::loopback();
    tcp::socket control(io);
    control.connect(tcp::endpoint(loopback, socks_port));
    const std::array<uint8_t, 3> greeting{5, 1, 0};
    boost::asio::write(control, boost::asio::buffer(greeting));
    std::array<uint8_t, 2> method{};
    boost::asio::read(control, boost::asio::buffer(method));
    if (method[0] != 5 || method[1] != 0) {
        CHECK_MSG(false, "SOCKS5 no-auth greeting failed");
        return;
    }

    const std::array<uint8_t, 10> associate{5, 3, 0, 1};
    boost::asio::write(control, boost::asio::buffer(associate));
    std::array<uint8_t, 10> reply{};
    boost::asio::read(control, boost::asio::buffer(reply));
    if (reply[0] != 5 || reply[1] != 0 || reply[3] != 1) {
        CHECK_MSG(false, "SOCKS5 UDP ASSOCIATE failed");
        return;
    }

    const udp::endpoint relay(loopback, read_be16(reply.data() + 8));
    udp::socket application(io, udp::endpoint(loopback, 0));
    udp::socket target(io, udp::endpoint(loopback, 0));
    application.non_blocking(true);
    target.non_blocking(true);
    const uint16_t target_port = target.local_endpoint().port();
    const std::array<uint8_t, 10> header{
        0, 0, 0, 1, 127, 0, 0, 1,
        static_cast<uint8_t>(target_port >> 8), static_cast<uint8_t>(target_port)
    };

    std::vector<uint8_t> received(65535);
    auto receive = [&](udp::socket& socket, udp::endpoint& sender) {
        size_t size = 0;
        boost::system::error_code ec;
        wait_until([&] {
            size = socket.receive_from(boost::asio::buffer(received), sender, 0, ec);
            return ec != boost::asio::error::would_block && ec != boost::asio::error::try_again;
        }, 2500);
        return !ec ? size : 0;
    };

    const std::array<std::pair<size_t, size_t>, 7> cases{{
        {64, 64}, {1200, 1200}, {64, 8192}, {8192, 64}, {1232, 1232}, {60000, 60000}, {96, 96}
    }};
    for (const auto& sizes : cases) {
        const auto request_data = make_pattern_bytes(sizes.first, 519);
        const auto response_data = make_pattern_bytes(sizes.second, 312);
        std::vector<uint8_t> request(header.begin(), header.end());
        request.insert(request.end(), request_data.begin(), request_data.end());
        application.send_to(boost::asio::buffer(request), relay);

        udp::endpoint server_sender;
        const size_t request_size = receive(target, server_sender);
        const bool request_ok = request_size == request_data.size() &&
            std::equal(request_data.begin(), request_data.end(), received.begin());
        CHECK_MSG(request_ok, "UDP request lost or changed: " + std::to_string(sizes.first) + " bytes");
        if (!request_ok) continue;

        target.send_to(boost::asio::buffer(response_data), server_sender);
        udp::endpoint relay_sender;
        const size_t response_size = receive(application, relay_sender);
        CHECK_MSG(response_size == header.size() + response_data.size() && relay_sender == relay &&
                      std::equal(header.begin(), header.end(), received.begin()) &&
                      std::equal(response_data.begin(), response_data.end(), received.begin() + header.size()),
                  "UDP response lost or changed: " + std::to_string(sizes.second) + " bytes");
    }
}

void run_test1_cli_profiles_and_wire() {
    std::cout << "[Test 1] CLI Config + All 11 Profiles + WebRTC Wire Format..." << std::endl;

    // 1A. Flag args
    {
        TSPConfig cfg = invoke_parse_args({
            "tsp",
            "-m", "server",
            "-l", "0.0.0.0:9999",
            "-r", "10.20.30.40:5555",
            "-k", "MySecretKey",
            "-p", "sber",
            "-t", "6",
            "--bypass-ru",
            "--upstream-socks", "127.0.0.1:10808",
            "--reality-dest", "stun.example.org:19302",
            "--short-id", "deadbeefcafebabe",
            "--allow-private",
            "--log-level", "debug"
        });
        CHECK(cfg.mode == "server");
        CHECK(cfg.listen_ip == "0.0.0.0");
        CHECK(cfg.listen_port == 9999);
        CHECK(cfg.remote_ip == "10.20.30.40");
        CHECK(cfg.remote_port == 5555);
        CHECK(cfg.key == "MySecretKey");
        CHECK(cfg.profile == "salute_jazz");
        CHECK(cfg.threads == 6);
        CHECK(cfg.bypass_ru == true);
        CHECK(cfg.routing_mode == "bypass-ru");
        CHECK(cfg.upstream_socks_ip == "127.0.0.1");
        CHECK(cfg.upstream_socks_port == 10808);
        CHECK(cfg.reality_dest == "stun.example.org:19302");
        CHECK(cfg.short_id == "deadbeefcafebabe");
        CHECK(cfg.allow_private_targets == true);
        CHECK(cfg.log_level == "debug");
    }

    // 1B. JSON config + CLI override
    {
        std::error_code ec;
        const std::filesystem::path tmp_json =
            std::filesystem::temp_directory_path(ec) / "tsp_test_stage1_cfg.json";
        {
            std::ofstream out(tmp_json);
            out << "{\n"
                << "  \"mode\": \"client\",\n"
                << "  \"listen_ip\": \"127.0.0.1\",\n"
                << "  \"listen_port\": 10855,\n"
                << "  \"remote_ip\": \"198.51.100.10\",\n"
                << "  \"remote_port\": 44333,\n"
                << "  \"key\": \"JsonKey\",\n"
                << "  \"profile\": \"yandex\",\n"
                << "  \"bypass_ru\": true,\n"
                << "  \"threads\": 8\n"
                << "}\n";
        }
        TSPConfig cfg = invoke_parse_args({
            "tsp", "-c", tmp_json.string(), "-t", "3", "--log-level=warn"
        });
        std::filesystem::remove(tmp_json, ec);

        CHECK(cfg.mode == "client");
        CHECK(cfg.listen_port == 10855);
        CHECK(cfg.remote_ip == "198.51.100.10");
        CHECK(cfg.remote_port == 44333);
        CHECK(cfg.key == "JsonKey");
        CHECK(cfg.profile == "yandex_telemost");
        CHECK(cfg.bypass_ru == true);
        CHECK(cfg.routing_mode == "bypass-ru");
        CHECK(cfg.threads == 3);
        CHECK(cfg.log_level == "warn");
    }

    // 1C. 6-arg vpn-pc-client positional invocation (argc == 7)
    {
        TSPConfig cfg = invoke_parse_args({
            "tsp", "10800", "192.0.2.10", "44333", "ExampleOnlyKey", "bypass-ru", "yandex"
        });
        CHECK(cfg.mode == "client");
        CHECK(cfg.listen_ip == "127.0.0.1");
        CHECK(cfg.listen_port == 10800);
        CHECK(cfg.remote_ip == "192.0.2.10");
        CHECK(cfg.remote_port == 44333);
        CHECK(cfg.key == "ExampleOnlyKey");
        CHECK(cfg.routing_mode == "bypass-ru");
        CHECK(cfg.bypass_ru == true);
        CHECK(cfg.profile == "yandex_telemost");
    }

    // 1D. 4-arg TS-UI server positional invocation (argc == 5)
    {
        TSPConfig cfg = invoke_parse_args({
            "ts_server", "44333", "10808", "TopSecretKey", "sber"
        });
        CHECK(cfg.mode == "server");
        CHECK(cfg.listen_ip == "0.0.0.0");
        CHECK(cfg.listen_port == 44333);
        CHECK(cfg.upstream_socks_port == 10808);
        CHECK(cfg.key == "TopSecretKey");
        CHECK(cfg.profile == "salute_jazz");
    }

    // 1E. Profile aliases
    {
        const std::vector<std::pair<std::string, std::string>> aliases = {
            {"yandex", "yandex_telemost"},
            {"sber", "salute_jazz"},
            {"mts", "mts_link"},
            {"kontur", "kontur_talk"},
            {"teams", "ms_teams"},
            {"meet", "google_meet"},
            {"jitsi", "jitsi_meet"}
        };
        auto& mgr = ObfuscationProfileManager::instance();
        for (const auto& kv : aliases) {
            CHECK_MSG(TSPConfig::normalize_profile(kv.first) == kv.second, kv.first);
            CHECK_MSG(mgr.get_profile(kv.first).id == kv.second, kv.first);
        }
    }

    // 1F. All 11 profiles: STUN, TSCrypto 20B RTP + 0xBEDE + uint16_t padding + MTU, and live UDP wire capture
    const std::vector<std::string> profiles = {
        "salute_jazz",
        "yandex_telemost",
        "kontur_talk",
        "mts_link",
        "express",
        "discord",
        "zoom",
        "google_meet",
        "ms_teams",
        "jitsi_meet",
        "global"
    };

    auto& mgr = ObfuscationProfileManager::instance();
    CHECK(mgr.get_all_profiles().size() == 11);

    const std::string saved_profile = g_obfuscate_profile;
    const std::string hint_sig = "TopSecretHint";
    const std::string sess_sig = "TopSecretSession";

    for (const std::string& pid : profiles) {
        g_obfuscate_profile = pid;
        const ObfuscationProfile prof = mgr.get_profile(pid);
        CHECK_MSG(prof.id == pid, pid);
        CHECK_MSG(!prof.sni.empty(), pid);
        CHECK_MSG(mgr.is_valid_payload_type(prof.payload_type), pid);

        // STUN RFC 5389 FINGERPRINT check
        std::array<uint8_t, 12> tx_id{};
        std::vector<uint8_t> stun_req = make_stun_request(tx_id);
        CHECK_MSG(verify_stun_packet(stun_req, true), "STUN request invalid for " + pid);
        std::vector<uint8_t> stun_resp =
            make_stun_response(tx_id.data(), udp::endpoint(boost::asio::ip::address_v4::loopback(), 44333));
        CHECK_MSG(verify_stun_packet(stun_resp, false), "STUN response invalid for " + pid);

        // TSCrypto unit wire-format check (20B RTP + RFC 8285 0xBEDE + uint16_t padding + MTU <= 1280)
        TSCrypto crypto("WireKey_" + pid);
        const std::vector<uint8_t> small_payload = make_pattern_bytes(64, 1001);
        constexpr size_t kFixedOverhead = 20 + 12 + 2 + 16; // 20B RTP+Ext + 12B Nonce + 2B pad_len + 16B Tag

        bool saw_pad_ge_256 = false;
        const int trials = (prof.max_padding >= 280) ? 128 : 24;
        for (int t = 0; t < trials; ++t) {
            const uint32_t seq = static_cast<uint32_t>(t + 1);
            const uint32_t ssrc = 0x10203040u + static_cast<uint32_t>(t);
            std::vector<uint8_t> pkt = crypto.encrypt(seq, ssrc, small_payload);

            CHECK_MSG(pkt.size() <= 1280, "MTU exceeded for " + pid);
            CHECK_MSG(pkt.size() >= kFixedOverhead + small_payload.size(), "Short packet for " + pid);
            CHECK_MSG(pkt[0] == 0x90, "RTP version/X flags != 0x90 for " + pid);
            CHECK_MSG((pkt[1] & 0x7Fu) == prof.payload_type, "RTP PT mismatch for " + pid);
            CHECK_MSG(pkt[12] == 0xBE && pkt[13] == 0xDE && pkt[14] == 0x00 && pkt[15] == 0x01,
                      "RFC 8285 0xBEDE extension missing for " + pid);

            const size_t actual_pad = pkt.size() - kFixedOverhead - small_payload.size();
            CHECK_MSG(actual_pad >= prof.min_padding && actual_pad <= prof.max_padding,
                      "Padding out of profile bounds for " + pid);
            if (actual_pad >= 256) {
                saw_pad_ge_256 = true;
            }

            uint16_t dec_seq = 0;
            uint32_t dec_ssrc = 0;
            std::vector<uint8_t> dec_payload;
            CHECK_MSG(crypto.decrypt(pkt.data(), pkt.size(), dec_seq, dec_ssrc, dec_payload),
                      "TSCrypto decrypt failed for " + pid);
            CHECK_MSG(dec_seq == static_cast<uint16_t>(seq & 0xFFFFu), pid);
            CHECK_MSG(dec_ssrc == ssrc, pid);
            CHECK_MSG(dec_payload == small_payload, pid);
        }
        if (prof.max_padding >= 280) {
            CHECK_MSG(saw_pad_ge_256, "Expected >= 256 byte uint16_t padding without wraparound for " + pid);
        }

        // Near-MTU frame payload check (1150B max frame payload -> <= 1280B on wire)
        const std::vector<uint8_t> max_payload = make_pattern_bytes(1150, 2002);
        std::vector<uint8_t> max_pkt = crypto.encrypt(777, 0xCAFEBABEu, max_payload);
        CHECK_MSG(max_pkt.size() <= 1280, "1150B payload exceeded 1280 MTU for " + pid);
        uint16_t dec_seq = 0;
        uint32_t dec_ssrc = 0;
        std::vector<uint8_t> dec_max;
        CHECK_MSG(crypto.decrypt(max_pkt.data(), max_pkt.size(), dec_seq, dec_ssrc, dec_max), pid);
        CHECK_MSG(dec_max == max_payload, pid);

        // Live UDP proxy capture of STUN + DTLS Handshake + Direct SRTP/RTP data
        {
            IoRunner runner(2);
            const std::string key = "LiveWireKey_" + pid;
            auto server = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::SERVER);
            std::atomic<bool> got_probe{false};
            const std::vector<uint8_t> probe_bytes = make_pattern_bytes(128, 3003);

            server->set_on_receive_callback(
                [&](uint32_t stream_id, uint8_t cmd, std::vector<uint8_t> payload, const udp::endpoint&) {
                    if (stream_id == 42 && cmd == CMD_DATA && payload == probe_bytes) {
                        got_probe.store(true);
                    }
                });
            server->start();

            const udp::endpoint srv_ep(boost::asio::ip::address_v4::loopback(), server->get_local_port());
            WireCaptureProxy proxy(runner.io, srv_ep);

            auto client = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::CLIENT);
            const udp::endpoint proxy_ep(boost::asio::ip::address_v4::loopback(), proxy.port());
            client->set_remote_endpoint(proxy_ep);
            client->start();
            client->init_stream(42);
            client->send_frame_reliably(42, CMD_DATA, probe_bytes, proxy_ep, nullptr);

            const bool done = wait_until([&]() {
                return client->is_connected() && server->is_connected() && got_probe.load();
            }, 8000);
            CHECK_MSG(done, "Handshake/probe timed out for profile " + pid);

            const auto captured = proxy.snapshot_packets();
            bool saw_stun_req = false;
            bool saw_stun_resp = false;
            bool saw_dtls = false;
            bool saw_sni = false;
            bool saw_dtls_app_data = false;
            bool saw_rtp_data = false;
            bool leaked_signature = false;

            for (const auto& pkt : captured) {
                CHECK_MSG(pkt.size() <= 1280, "Captured UDP packet > 1280B for " + pid);
                if (contains_ascii(pkt, hint_sig) || contains_ascii(pkt, sess_sig)) {
                    leaked_signature = true;
                }
                if (pkt.empty()) continue;

                const uint8_t fb = pkt[0];
                if (fb <= 3) {
                    if (is_stun_request(pkt.data(), pkt.size())) {
                        CHECK_MSG(verify_stun_packet(pkt, true), pid);
                        saw_stun_req = true;
                    } else if (is_stun_response(pkt.data(), pkt.size())) {
                        CHECK_MSG(verify_stun_packet(pkt, false), pid);
                        saw_stun_resp = true;
                    }
                } else if (fb >= 20 && fb <= 63) {
                    saw_dtls = true;
                    if (fb == 23) {
                        saw_dtls_app_data = true;
                    }
                    if (contains_ascii(pkt, prof.sni)) {
                        saw_sni = true;
                    }
                } else if (fb >= 128 && fb <= 191) {
                    if (pkt.size() >= 2 && pkt[1] >= 200 && pkt[1] <= 206) {
                        continue; // SRTCP
                    }
                    CHECK_MSG(pkt[0] == 0x90, "Wire RTP byte 0 != 0x90 for " + pid);
                    CHECK_MSG((pkt[1] & 0x7Fu) == prof.payload_type, "Wire RTP PT mismatch for " + pid);
                    CHECK_MSG(pkt.size() >= 20 && pkt[12] == 0xBE && pkt[13] == 0xDE,
                              "Wire RTP missing RFC 8285 0xBEDE for " + pid);
                    saw_rtp_data = true;
                }
            }

            CHECK_MSG(!leaked_signature, "Plaintext TopSecret* signature leaked in DTLS for " + pid);
            CHECK_MSG(saw_stun_req && saw_stun_resp, "Missing STUN handshake packets for " + pid);
            CHECK_MSG(saw_dtls, "Missing DTLS handshake packets for " + pid);
            CHECK_MSG(saw_sni, "Profile SNI '" + prof.sni + "' missing in DTLS ClientHello for " + pid);
            CHECK_MSG(!saw_dtls_app_data, "Unexpected DTLS 0x17 AppData (double-wrapping) for " + pid);
            CHECK_MSG(saw_rtp_data, "Missing direct SRTP/RTP data packet after handshake for " + pid);

            client->stop();
            server->stop();
            proxy.stop();
            runner.stop();
        }
    }

    g_obfuscate_profile = saved_profile;
    std::cout << "[Test 1] Done." << std::endl;
}

void run_test2_lossy_ooo_sack() {
    std::cout << "[Test 2] 10% Lossy UDP + Out-of-Order + 32-bit SACK & Fast Retransmit..." << std::endl;

    const std::string saved_profile = g_obfuscate_profile;
    g_obfuscate_profile = "yandex_telemost";

    const std::string key = "Stage1LossySackKey";
    IoRunner runner(4);

    auto server = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::SERVER);
    constexpr size_t kNumStreams = 4;
    constexpr size_t kBytesPerStream = 64 * 1024; // 4 * 64 KB = 256 KB >= 200 KB
    constexpr size_t kChunkSendSize = 4096;

    std::mutex recv_mutex;
    std::unordered_map<uint32_t, std::vector<uint8_t>> received_streams;
    server->set_on_receive_callback(
        [&](uint32_t stream_id, uint8_t cmd, std::vector<uint8_t> payload, const udp::endpoint&) {
            if (cmd == CMD_DATA) {
                std::lock_guard<std::mutex> lock(recv_mutex);
                auto& dst = received_streams[stream_id];
                dst.insert(dst.end(), payload.begin(), payload.end());
            }
        });
    server->start();

    const udp::endpoint srv_ep(boost::asio::ip::address_v4::loopback(), server->get_local_port());
    LossyReorderRelay mitm(runner.io, srv_ep, key);
    const udp::endpoint mitm_ep(boost::asio::ip::address_v4::loopback(), mitm.port());

    auto client = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::CLIENT);
    client->set_remote_endpoint(mitm_ep);
    client->start();

    const bool connected = wait_until([&]() {
        return client->is_connected() && server->is_connected();
    }, 10000);
    CHECK(connected);

    std::unordered_map<uint32_t, std::vector<uint8_t>> expected_streams;
    std::atomic<size_t> acked_calls{0};
    std::atomic<size_t> failed_calls{0};
    size_t total_calls = 0;

    for (size_t s = 0; s < kNumStreams; ++s) {
        const uint32_t sid = static_cast<uint32_t>(100 + s);
        client->init_stream(sid);
        expected_streams[sid] = make_pattern_bytes(kBytesPerStream, static_cast<uint32_t>(5000 + s));
    }

    // Interleave 4 KB sends across the 4 streams (~256 KB total)
    for (size_t off = 0; off < kBytesPerStream; off += kChunkSendSize) {
        for (size_t s = 0; s < kNumStreams; ++s) {
            const uint32_t sid = static_cast<uint32_t>(100 + s);
            const auto& full_buf = expected_streams[sid];
            std::vector<uint8_t> slice(full_buf.begin() + off, full_buf.begin() + off + kChunkSendSize);
            ++total_calls;
            client->send_frame_reliably(
                sid, CMD_DATA, std::move(slice), mitm_ep,
                [&](bool ok) {
                    if (ok) {
                        acked_calls.fetch_add(1);
                    } else {
                        failed_calls.fetch_add(1);
                    }
                });
        }
    }

    const bool transferred = wait_until([&]() {
        if (acked_calls.load() + failed_calls.load() < total_calls) {
            return false;
        }
        std::lock_guard<std::mutex> lock(recv_mutex);
        for (size_t s = 0; s < kNumStreams; ++s) {
            const uint32_t sid = static_cast<uint32_t>(100 + s);
            auto it = received_streams.find(sid);
            if (it == received_streams.end() || it->second.size() < kBytesPerStream) {
                return false;
            }
        }
        return true;
    }, 25000);

    CHECK(transferred);
    CHECK(failed_calls.load() == 0);
    CHECK(acked_calls.load() == total_calls);

    {
        std::lock_guard<std::mutex> lock(recv_mutex);
        for (size_t s = 0; s < kNumStreams; ++s) {
            const uint32_t sid = static_cast<uint32_t>(100 + s);
            CHECK_MSG(received_streams[sid] == expected_streams[sid],
                      "Payload integrity mismatch on stream " + std::to_string(sid));
        }
    }

    CHECK_MSG(mitm.dropped_count() > 10, "Expected ~10% dropped packets");
    CHECK_MSG(mitm.reordered_count() > 10, "Expected reordered packets");
    CHECK_MSG(client->get_sack_acks_received() > 0, "Expected non-zero 32-bit SACK ACKs");
    CHECK_MSG(client->get_retransmits_sent() > 0, "Expected packet retransmissions");
    CHECK_MSG(client->has_session_crypto() && server->has_session_crypto(),
              "Expected per-session X25519 PFS session_crypto on both peers");

    std::cout << "[Test 2] Relayed=" << mitm.total_count()
              << " Dropped=" << mitm.dropped_count()
              << " Reordered=" << mitm.reordered_count()
              << " SACK_ACKs=" << client->get_sack_acks_received()
              << " Retransmits=" << client->get_retransmits_sent() << std::endl;

    client->stop();
    server->stop();
    mitm.stop();
    runner.stop();
    g_obfuscate_profile = saved_profile;
    std::cout << "[Test 2] Done." << std::endl;
}

void run_test3_multi_client_isolation() {
    std::cout << "[Test 3] Multi-Client Concurrency & Peer Isolation (colliding stream_id=1000)..." << std::endl;

    const std::string saved_profile = g_obfuscate_profile;
    g_obfuscate_profile = "discord";

    const std::string key = "Stage1MultiClientKey";
    IoRunner runner(4);

    auto server = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::SERVER);
    constexpr size_t kNumClients = 3;
    constexpr uint32_t kCollidingStreamId = 1000;
    constexpr size_t kPayloadSize = 16 * 1024;
    constexpr size_t kMsgSize = 2048;

    std::vector<std::shared_ptr<ReliableMux>> clients(kNumClients);
    std::vector<uint16_t> client_ports(kNumClients, 0);
    std::vector<std::vector<uint8_t>> client_sent(kNumClients);
    std::vector<std::vector<uint8_t>> expected_echo(kNumClients);
    std::vector<std::vector<uint8_t>> server_recv(kNumClients);
    std::vector<std::vector<uint8_t>> client_recv(kNumClients);
    std::mutex data_mutex;

    for (size_t i = 0; i < kNumClients; ++i) {
        client_sent[i] = make_pattern_bytes(kPayloadSize, static_cast<uint32_t>(9000 + i));
        expected_echo[i].resize(kPayloadSize);
        const uint8_t xor_mask = static_cast<uint8_t>(0x55u + i * 17u);
        for (size_t k = 0; k < kPayloadSize; ++k) {
            expected_echo[i][k] = static_cast<uint8_t>(client_sent[i][k] ^ xor_mask);
        }
    }

    server->set_on_receive_callback(
        [&](uint32_t stream_id, uint8_t cmd, std::vector<uint8_t> payload, const udp::endpoint& sender) {
            if (cmd != CMD_DATA || stream_id != kCollidingStreamId) return;

            int idx = -1;
            for (size_t i = 0; i < kNumClients; ++i) {
                if (sender.port() == client_ports[i]) {
                    idx = static_cast<int>(i);
                    break;
                }
            }
            if (idx < 0) return;

            {
                std::lock_guard<std::mutex> lock(data_mutex);
                auto& dst = server_recv[idx];
                dst.insert(dst.end(), payload.begin(), payload.end());
            }

            const uint8_t xor_mask = static_cast<uint8_t>(0x55u + idx * 17u);
            for (auto& b : payload) {
                b ^= xor_mask;
            }
            server->send_frame_reliably(kCollidingStreamId, CMD_DATA, std::move(payload), sender, nullptr);
        });
    server->start();

    const udp::endpoint srv_ep(boost::asio::ip::address_v4::loopback(), server->get_local_port());

    for (size_t i = 0; i < kNumClients; ++i) {
        clients[i] = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::CLIENT);
        client_ports[i] = clients[i]->get_local_port();
        clients[i]->set_on_receive_callback(
            [&, i](uint32_t stream_id, uint8_t cmd, std::vector<uint8_t> payload, const udp::endpoint&) {
                if (cmd == CMD_DATA && stream_id == kCollidingStreamId) {
                    std::lock_guard<std::mutex> lock(data_mutex);
                    auto& dst = client_recv[i];
                    dst.insert(dst.end(), payload.begin(), payload.end());
                }
            });
        clients[i]->set_remote_endpoint(srv_ep);
        clients[i]->start();
        clients[i]->init_stream(kCollidingStreamId);
    }

    const bool all_connected = wait_until([&]() {
        for (size_t i = 0; i < kNumClients; ++i) {
            if (!clients[i]->is_connected()) return false;
        }
        return server->get_peer_count() >= kNumClients;
    }, 10000);
    CHECK(all_connected);
    CHECK(server->get_peer_count() >= 3);

    // Send concurrently across all 3 clients using the same colliding stream_id=1000
    std::vector<std::thread> senders;
    for (size_t i = 0; i < kNumClients; ++i) {
        senders.emplace_back([&, i]() {
            for (size_t off = 0; off < kPayloadSize; off += kMsgSize) {
                std::vector<uint8_t> chunk(
                    client_sent[i].begin() + off,
                    client_sent[i].begin() + off + kMsgSize);
                clients[i]->send_frame_reliably(kCollidingStreamId, CMD_DATA, std::move(chunk), srv_ep, nullptr);
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        });
    }
    for (auto& t : senders) {
        t.join();
    }

    const bool all_echoed = wait_until([&]() {
        std::lock_guard<std::mutex> lock(data_mutex);
        for (size_t i = 0; i < kNumClients; ++i) {
            if (server_recv[i].size() < kPayloadSize || client_recv[i].size() < kPayloadSize) {
                return false;
            }
        }
        return true;
    }, 15000);
    CHECK(all_echoed);

    {
        std::lock_guard<std::mutex> lock(data_mutex);
        for (size_t i = 0; i < kNumClients; ++i) {
            CHECK_MSG(server_recv[i] == client_sent[i], "Server mix-up on client " + std::to_string(i));
            CHECK_MSG(client_recv[i] == expected_echo[i], "Client echo mix-up on client " + std::to_string(i));
        }
    }

    // Verify per-peer stream closure isolation
    const udp::endpoint c0_ep(boost::asio::ip::address_v4::loopback(), client_ports[0]);
    const udp::endpoint c1_ep(boost::asio::ip::address_v4::loopback(), client_ports[1]);
    const udp::endpoint c2_ep(boost::asio::ip::address_v4::loopback(), client_ports[2]);
    server->close_stream_locally(kCollidingStreamId, c0_ep);
    CHECK(server->is_stream_closed(kCollidingStreamId, c0_ep));
    CHECK(!server->is_stream_closed(kCollidingStreamId, c1_ep));
    CHECK(!server->is_stream_closed(kCollidingStreamId, c2_ep));

    for (auto& c : clients) {
        c->stop();
    }
    server->stop();
    runner.stop();
    g_obfuscate_profile = saved_profile;
    std::cout << "[Test 3] Done." << std::endl;
}

void run_test4_socks5_router_and_ssrf() {
    std::cout << "[Test 4] SOCKS5 CMD_CONNECT_OK, SmartRouter bypass-ru, and SSRF Filter..." << std::endl;

    const std::string saved_profile = g_obfuscate_profile;
    g_obfuscate_profile = "yandex_telemost";

    // 4A. SmartRouter ru_ips.json + domain/IP classification + SSRF IP validator
    const std::string ru_path = std::string(TSP_SOURCE_DIR) + "/tests/fixtures/ru_ips.json";
    auto& router = SmartRouter::instance();
    CHECK_MSG(router.load_ru_ips(ru_path), "Failed to load ru_ips.json from " + ru_path);
    CHECK(router.range_count() == 2);

    CHECK(router.is_ru_ip("192.0.2.10"));   // TEST-NET-1, in the fixture
    CHECK(router.is_ru_ip("198.51.100.1")); // TEST-NET-2, in the fixture
    CHECK(!router.is_ru_ip("192.0.2.16"));  // Immediately after the first range
    CHECK(!router.is_ru_ip("8.8.8.8"));      // External IP
    CHECK(!router.is_ru_ip("1.1.1.1"));      // External IP

    CHECK(router.is_ru_domain("mail.ru"));
    CHECK(router.is_ru_domain("telemost.yandex.ru"));
    CHECK(router.is_ru_domain("jazz.sber.ru"));
    CHECK(router.is_ru_domain("vk.com"));
    CHECK(router.is_ru_domain("gosuslugi.ru"));
    CHECK(router.is_ru_domain("test.su"));
    CHECK(router.is_ru_domain("example.xn--p1ai"));
    CHECK(!router.is_ru_domain("google.com"));
    CHECK(!router.is_ru_domain("notvk.com"));

    CHECK(router.should_bypass("192.0.2.10", "bypass-ru", true));
    CHECK(router.should_bypass("telemost.yandex.ru", "bypass-ru", true));
    CHECK(!router.should_bypass("8.8.8.8", "bypass-ru", true));
    CHECK(!router.should_bypass("google.com", "bypass-ru", true));
    CHECK(!router.should_bypass("192.0.2.10", "tunnel-all", false));
    CHECK(router.should_bypass("8.8.8.8", "direct", false));

    // SSRF address classification
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("127.0.0.1")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("10.0.0.1")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("172.16.0.1")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("172.31.255.254")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("192.168.1.1")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("169.254.10.20")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("100.64.0.1")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("0.0.0.0")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("224.0.0.1")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("::1")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("fc00::1")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("fe80::1")));
    CHECK(SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("::ffff:127.0.0.1")));
    CHECK(!SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("8.8.8.8")));
    CHECK(!SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("172.15.255.255")));
    CHECK(!SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("172.32.0.1")));
    CHECK(!SmartRouter::is_private_or_loopback(boost::asio::ip::make_address("2001:4860:4860::8888")));

    // 4B. End-to-end SOCKS5 TCP echo through ClientEngine -> ServerEngine -> local echo server
    IoRunner runner(4);
    LocalTcpEchoServer echo_server(runner.io);
    const uint16_t echo_port = echo_server.port();
    CHECK(echo_port != 0);

    {
        TSPConfig srv_cfg;
        srv_cfg.mode = "server";
        srv_cfg.listen_ip = "127.0.0.1";
        srv_cfg.listen_port = 0;
        srv_cfg.key = "Stage1SocksKey";
        srv_cfg.profile = "yandex_telemost";
        srv_cfg.allow_private_targets = true;

        ServerEngine server(runner.io, srv_cfg);
        server.start();
        const uint16_t srv_udp_port = server.get_listen_port();
        CHECK(srv_udp_port != 0);

        TSPConfig cli_cfg;
        cli_cfg.mode = "client";
        cli_cfg.listen_ip = "127.0.0.1";
        cli_cfg.listen_port = 0;
        cli_cfg.remote_ip = "127.0.0.1";
        cli_cfg.remote_port = srv_udp_port;
        cli_cfg.key = "Stage1SocksKey";
        cli_cfg.profile = "yandex_telemost";
        cli_cfg.routing_mode = "tunnel-all";
        cli_cfg.bypass_ru = false;
        cli_cfg.ru_ips_path = ru_path;

        ClientEngine client(runner.io, cli_cfg);
        client.start();
        const uint16_t socks_port = client.get_listen_port();
        CHECK(socks_port != 0);

        // Positive SOCKS5 CONNECT -> echo 32 KB
        {
            tcp::socket sock(runner.io);
            uint8_t status = 0xFF;
            const bool ok = socks5_connect_ipv4(socks_port, "127.0.0.1", echo_port, sock, status);
            CHECK(ok);
            CHECK_MSG(status == 0x00, "Expected SOCKS5 0x00 after CMD_CONNECT_OK");

            const std::vector<uint8_t> payload = make_pattern_bytes(32 * 1024, 4242);
            boost::system::error_code ec;
            boost::asio::write(sock, boost::asio::buffer(payload), ec);
            CHECK(!ec);

            std::vector<uint8_t> echoed(payload.size());
            boost::asio::read(sock, boost::asio::buffer(echoed), ec);
            CHECK(!ec);
            CHECK(echoed == payload);

            sock.close(ec);
        }

        // A finished local TCP client must not poison later TCP or UDP data paths.
        // Keep both tunnel engines alive and use fresh SOCKS control connections.
        {
            const size_t accepts_before_reconnects = echo_server.accepted_count();
            tcp::socket first_sock(runner.io);
            uint8_t first_status = 0xFF;
            const bool first_ok = socks5_connect_ipv4(socks_port, "127.0.0.1", echo_port,
                                                      first_sock, first_status);
            CHECK_MSG(first_ok && first_status == 0x00, "First TCP client failed to connect");
            const auto first_payload = make_pattern_bytes(257, 6101);
            boost::system::error_code ec;
            boost::asio::write(first_sock, boost::asio::buffer(first_payload), ec);
            CHECK_MSG(!ec, "First TCP client write failed");
            std::vector<uint8_t> first_echo(first_payload.size());
            boost::asio::read(first_sock, boost::asio::buffer(first_echo), ec);
            CHECK_MSG(!ec && first_echo == first_payload, "First TCP client echo mismatch");
            first_sock.close(ec);

            tcp::socket second_sock(runner.io);
            uint8_t second_status = 0xFF;
            const bool second_ok = socks5_connect_ipv4(socks_port, "127.0.0.1", echo_port,
                                                       second_sock, second_status);
            CHECK_MSG(second_ok && second_status == 0x00, "Second TCP client failed after first closed");
            const auto second_payload = make_pattern_bytes(513, 6102);
            boost::asio::write(second_sock, boost::asio::buffer(second_payload), ec);
            CHECK_MSG(!ec, "Second TCP client write failed");
            std::vector<uint8_t> second_echo(second_payload.size());
            boost::asio::read(second_sock, boost::asio::buffer(second_echo), ec);
            CHECK_MSG(!ec && second_echo == second_payload, "Second TCP client echo mismatch");
            second_sock.close(ec);

            CHECK_MSG(wait_until([&] {
                          return echo_server.accepted_count() >= accepts_before_reconnects + 2;
                      }, 2500),
                      "Echo server did not accept both successive TCP clients");
        }

        check_socks5_udp_datagrams(runner.io, socks_port);

        // Negative CMD_CONNECT_OK check: connecting to a closed port must NOT return SOCKS5 0x00
        {
            const uint16_t dead_port = reserve_free_tcp_port();
            tcp::socket sock(runner.io);
            uint8_t status = 0xFF;
            const bool got_reply = socks5_connect_ipv4(socks_port, "127.0.0.1", dead_port, sock, status);
            CHECK(!got_reply || status != 0x00);
            boost::system::error_code ec;
            sock.close(ec);
        }

        client.stop();
        server.stop();
    }

    // 4C. ServerEngine SSRF filter check (allow_private_targets == false, non-loopback peer endpoint)
    {
        const std::string non_loopback_ip = find_reachable_non_loopback_ipv4();
        if (!non_loopback_ip.empty()) {
            const size_t accepts_before = echo_server.accepted_count();

            TSPConfig srv_cfg;
            srv_cfg.mode = "server";
            srv_cfg.listen_ip = "0.0.0.0";
            srv_cfg.listen_port = 0;
            srv_cfg.key = "Stage1SsrfKey";
            srv_cfg.profile = "yandex_telemost";
            srv_cfg.allow_private_targets = false; // Enforce SSRF protection

            ServerEngine server(runner.io, srv_cfg);
            server.start();
            const uint16_t ssrf_srv_port = server.get_listen_port();
            CHECK(ssrf_srv_port != 0);

            TSPConfig cli_cfg;
            cli_cfg.mode = "client";
            cli_cfg.listen_ip = "127.0.0.1";
            cli_cfg.listen_port = 0;
            cli_cfg.remote_ip = non_loopback_ip;
            cli_cfg.remote_port = ssrf_srv_port;
            cli_cfg.key = "Stage1SsrfKey";
            cli_cfg.profile = "yandex_telemost";
            cli_cfg.routing_mode = "tunnel-all";
            cli_cfg.bypass_ru = false;
            cli_cfg.ru_ips_path = ru_path;

            ClientEngine client(runner.io, cli_cfg);
            client.start();

            tcp::socket sock(runner.io);
            uint8_t status = 0xFF;
            const bool got_reply = socks5_connect_ipv4(client.get_listen_port(), "127.0.0.1", echo_port, sock, status);
            CHECK_MSG(!got_reply || status != 0x00, "SSRF filter must block loopback target 127.0.0.1");
            CHECK_MSG(echo_server.accepted_count() == accepts_before,
                      "Echo server received connection despite SSRF filter");

            boost::system::error_code ec;
            sock.close(ec);
            client.stop();
            server.stop();
        } else {
            std::cout << "[Test 4] Note: skipping live non-loopback SSRF socket check (no reachable non-loopback IPv4)" << std::endl;
        }
    }

    // 4D. Direct routing bypass test (works without any remote ServerEngine)
    {
        TSPConfig cli_cfg;
        cli_cfg.mode = "client";
        cli_cfg.listen_ip = "127.0.0.1";
        cli_cfg.listen_port = 0;
        cli_cfg.remote_ip = "127.0.0.1";
        cli_cfg.remote_port = reserve_free_udp_port(); // No server listening here
        cli_cfg.key = "Stage1DirectKey";
        cli_cfg.profile = "yandex_telemost";
        cli_cfg.routing_mode = "direct";
        cli_cfg.bypass_ru = true;
        cli_cfg.ru_ips_path = ru_path;

        ClientEngine client(runner.io, cli_cfg);
        client.start();

        tcp::socket sock(runner.io);
        uint8_t status = 0xFF;
        const bool ok = socks5_connect_ipv4(client.get_listen_port(), "127.0.0.1", echo_port, sock, status);
        CHECK(ok);
        CHECK(status == 0x00);

        const std::vector<uint8_t> payload = make_pattern_bytes(4096, 8080);
        boost::system::error_code ec;
        boost::asio::write(sock, boost::asio::buffer(payload), ec);
        CHECK(!ec);

        std::vector<uint8_t> echoed(payload.size());
        boost::asio::read(sock, boost::asio::buffer(echoed), ec);
        CHECK(!ec);
        CHECK(echoed == payload);

        sock.close(ec);
        client.stop();
    }

    echo_server.stop();
    runner.stop();
    g_obfuscate_profile = saved_profile;
    std::cout << "[Test 4] Done." << std::endl;
}

} // namespace

int main() {
    TSLogger::instance().set_level(LogLevel::WARN);

    run_test1_cli_profiles_and_wire();
    run_test2_lossy_ooo_sack();
    run_test3_multi_client_isolation();
    run_test4_socks5_router_and_ssrf();

    if (g_failures == 0) {
        std::cout << "ALL STAGE 1 TESTS PASSED" << std::endl;
        return 0;
    }

    std::cerr << g_failures << " STAGE 1 CHECK(S) FAILED" << std::endl;
    return 1;
}
