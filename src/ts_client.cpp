#include "ts_client.hpp"
#include "smart_router.hpp"
#include <boost/version.hpp>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <functional>
#include <queue>
#include <random>
#include <vector>

using boost::asio::ip::tcp;
using boost::asio::ip::udp;

namespace {

constexpr size_t kMaxTcpFrameChunkBytes = 1000;
constexpr size_t kBackpressureHighWaterFrames = 4096;

#if BOOST_VERSION >= 107000
using SessionStrand = boost::asio::strand<boost::asio::io_context::executor_type>;
inline SessionStrand make_session_strand(boost::asio::io_context& io) {
    return boost::asio::make_strand(io);
}
#else
using SessionStrand = boost::asio::io_context::strand;
inline SessionStrand make_session_strand(boost::asio::io_context& io) {
    return boost::asio::io_context::strand(io);
}
#endif

boost::asio::ip::address normalize_v4_mapped(const boost::asio::ip::address& addr) {
    if (addr.is_v6() && addr.to_v6().is_v4_mapped()) {
        const auto b = addr.to_v6().to_bytes();
        const boost::asio::ip::address_v4::bytes_type b4 = {b[12], b[13], b[14], b[15]};
        return boost::asio::ip::address_v4(b4);
    }
    return addr;
}

std::vector<uint8_t> build_socks5_reply(
    uint8_t status,
    const boost::asio::ip::address& raw_addr = boost::asio::ip::address_v4::any(),
    uint16_t port = 0) {
    const auto addr = normalize_v4_mapped(raw_addr);
    const uint8_t port_hi = static_cast<uint8_t>((port >> 8) & 0xFF);
    const uint8_t port_lo = static_cast<uint8_t>(port & 0xFF);

    if (addr.is_v6()) {
        const auto bytes = addr.to_v6().to_bytes();
        std::vector<uint8_t> reply;
        reply.reserve(22);
        reply.push_back(0x05);
        reply.push_back(status);
        reply.push_back(0x00);
        reply.push_back(0x04);
        reply.insert(reply.end(), bytes.begin(), bytes.end());
        reply.push_back(port_hi);
        reply.push_back(port_lo);
        return reply;
    }

    const auto bytes = addr.to_v4().to_bytes();
    return {
        0x05, status, 0x00, 0x01,
        bytes[0], bytes[1], bytes[2], bytes[3],
        port_hi, port_lo
    };
}

std::vector<uint8_t> build_socks5_udp_packet(
    const std::string& src_host,
    uint16_t src_port,
    const uint8_t* data,
    size_t len) {
    std::vector<uint8_t> pkt;
    const uint8_t port_hi = static_cast<uint8_t>((src_port >> 8) & 0xFF);
    const uint8_t port_lo = static_cast<uint8_t>(src_port & 0xFF);

    boost::system::error_code ec;
    const auto parsed = boost::asio::ip::make_address(src_host, ec);
    if (!ec) {
        const auto addr = normalize_v4_mapped(parsed);
        if (addr.is_v4()) {
            const auto b = addr.to_v4().to_bytes();
            pkt.reserve(10 + len);
            pkt.insert(pkt.end(), {0x00, 0x00, 0x00, 0x01, b[0], b[1], b[2], b[3], port_hi, port_lo});
        } else {
            const auto b = addr.to_v6().to_bytes();
            pkt.reserve(22 + len);
            pkt.insert(pkt.end(), {0x00, 0x00, 0x00, 0x04});
            pkt.insert(pkt.end(), b.begin(), b.end());
            pkt.push_back(port_hi);
            pkt.push_back(port_lo);
        }
    } else {
        const size_t host_len = std::min<size_t>(src_host.size(), 255);
        pkt.reserve(7 + host_len + len);
        pkt.insert(pkt.end(), {0x00, 0x00, 0x00, 0x03, static_cast<uint8_t>(host_len)});
        pkt.insert(pkt.end(), src_host.begin(), src_host.begin() + host_len);
        pkt.push_back(port_hi);
        pkt.push_back(port_lo);
    }

    if (len > 0 && data != nullptr) {
        pkt.insert(pkt.end(), data, data + len);
    }
    return pkt;
}

uint8_t map_connect_error_to_socks5(const boost::system::error_code& ec) {
    if (ec == boost::asio::error::connection_refused) return 0x05;
    if (ec == boost::asio::error::host_unreachable || ec == boost::asio::error::host_not_found) return 0x04;
    if (ec == boost::asio::error::network_unreachable) return 0x03;
    if (ec == boost::asio::error::timed_out) return 0x06;
    if (ec == boost::asio::error::access_denied) return 0x02;
    return 0x01;
}

std::vector<uint8_t> pack_target_frame_payload(
    const std::string& host,
    uint16_t port,
    const uint8_t* extra = nullptr,
    size_t extra_len = 0) {
    const uint8_t host_len = static_cast<uint8_t>(std::min<size_t>(host.size(), 255));
    std::vector<uint8_t> out;
    out.reserve(1 + host_len + 2 + extra_len);
    out.push_back(host_len);
    out.insert(out.end(), host.begin(), host.begin() + host_len);
    out.push_back(static_cast<uint8_t>((port >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(port & 0xFF));
    if (extra_len > 0 && extra != nullptr) {
        out.insert(out.end(), extra, extra + extra_len);
    }
    return out;
}

bool unpack_target_frame_payload(
    const std::vector<uint8_t>& payload,
    std::string& out_host,
    uint16_t& out_port,
    size_t& out_data_offset) {
    if (payload.size() < 4) return false;
    const uint8_t host_len = payload[0];
    if (host_len == 0 || payload.size() < static_cast<size_t>(3 + host_len)) {
        return false;
    }
    out_host.assign(reinterpret_cast<const char*>(payload.data() + 1), host_len);
    out_port = static_cast<uint16_t>((static_cast<uint16_t>(payload[1 + host_len]) << 8) |
                                     static_cast<uint16_t>(payload[2 + host_len]));
    out_data_offset = static_cast<size_t>(3 + host_len);
    return true;
}

} // namespace

/**
 * @brief Handles one accepted local SOCKS5 TCP connection (CONNECT, DIRECT bypass, or UDP ASSOCIATE).
 */
class ClientSession : public std::enable_shared_from_this<ClientSession> {
public:
    ClientSession(
        boost::asio::io_context& io_context,
        tcp::socket client_socket,
        std::shared_ptr<ReliableMux> mux,
        udp::endpoint server_endpoint,
        bool has_server_endpoint,
        const TSPConfig& config,
        uint32_t stream_id,
        std::function<void(uint32_t, const ClientSession*)> on_unregister)
        : strand_(make_session_strand(io_context)),
          client_socket_(std::move(client_socket)),
          direct_socket_(io_context),
          local_udp_socket_(io_context),
          direct_udp_socket_(io_context),
          resolver_(io_context),
          udp_resolver_(io_context),
          backpressure_timer_(io_context),
          mux_(std::move(mux)),
          server_endpoint_(server_endpoint),
          has_server_endpoint_(has_server_endpoint),
          config_(config),
          stream_id_(stream_id),
          on_unregister_(std::move(on_unregister)) {
    }

    ~ClientSession() {
        if (!is_closed_.exchange(true)) {
            boost::system::error_code ec;
            client_socket_.close(ec);
            direct_socket_.close(ec);
            local_udp_socket_.close(ec);
            direct_udp_socket_.close(ec);
        }
    }

    uint32_t get_stream_id() const { return stream_id_; }

    void start() {
        auto self = shared_from_this();
        boost::asio::post(strand_, [this, self]() {
            if (!is_closed_.load()) {
                read_socks5_greeting();
            }
        });
    }

    void handle_connect_ok() {
        auto self = shared_from_this();
        boost::asio::post(strand_, [this, self]() {
            if (is_closed_.load() || state_ != State::TUNNEL_CONNECTING) {
                return;
            }
            state_ = State::TUNNEL_CONNECTED;
            send_socks5_reply(0x00, [this, self]() {
                start_local_read_loop();
            });
        });
    }

    void handle_remote_data(std::vector<uint8_t> payload) {
        if (payload.empty() || is_closed_.load()) return;
        auto self = shared_from_this();
        boost::asio::post(strand_, [this, self, data = std::move(payload)]() mutable {
            if (is_closed_.load() || state_ != State::TUNNEL_CONNECTED) return;
            enqueue_client_write(std::move(data));
        });
    }

    void handle_remote_udp_data(std::vector<uint8_t> payload) {
        if (is_closed_.load()) return;
        auto self = shared_from_this();
        boost::asio::post(strand_, [this, self, frame = std::move(payload)]() {
            if (is_closed_.load() || state_ != State::UDP_ASSOCIATE) return;
            std::string src_host;
            uint16_t src_port = 0;
            size_t data_offset = 0;
            if (!unpack_target_frame_payload(frame, src_host, src_port, data_offset)) {
                return;
            }
            const uint8_t* udp_bytes = frame.data() + data_offset;
            const size_t udp_len = frame.size() - data_offset;
            forward_udp_to_local_client(src_host, src_port, udp_bytes, udp_len);
        });
    }

    void handle_remote_close() {
        auto self = shared_from_this();
        boost::asio::post(strand_, [this, self]() {
            if (is_closed_.load()) return;
            if (state_ == State::TUNNEL_CONNECTING && !socks5_reply_sent_) {
                send_socks5_reply_and_close(0x05);
                return;
            }
            graceful_close_client_side(false);
        });
    }

    void request_close(bool notify_remote) {
        auto self = shared_from_this();
        boost::asio::post(strand_, [this, self, notify_remote]() {
            close_on_strand(notify_remote);
        });
    }

private:
    enum class State {
        GREETING,
        REQUEST,
        TUNNEL_CONNECTING,
        TUNNEL_CONNECTED,
        DIRECT_CONNECTING,
        DIRECT_CONNECTED,
        UDP_ASSOCIATE,
        CLOSING,
        CLOSED
    };

    struct WriteItem {
        std::vector<uint8_t> data;
        std::function<void()> on_sent;
    };

    void read_socks5_greeting() {
        auto self = shared_from_this();
        boost::asio::async_read(
            client_socket_, boost::asio::buffer(greeting_hdr_),
            boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec, std::size_t) {
                    if (is_closed_.load() || ec || greeting_hdr_[0] != 0x05 || greeting_hdr_[1] == 0) {
                        close_on_strand(false);
                        return;
                    }
                    methods_buf_.resize(greeting_hdr_[1]);
                    boost::asio::async_read(
                        client_socket_, boost::asio::buffer(methods_buf_),
                        boost::asio::bind_executor(
                            strand_,
                            [this, self](const boost::system::error_code& ec_methods, std::size_t) {
                                if (is_closed_.load() || ec_methods) {
                                    close_on_strand(false);
                                    return;
                                }
                                const bool has_no_auth =
                                    std::find(methods_buf_.begin(), methods_buf_.end(), 0x00) != methods_buf_.end();
                                if (!has_no_auth) {
                                    enqueue_client_write({0x05, 0xFF}, [this, self]() {
                                        close_on_strand(false);
                                    });
                                    return;
                                }
                                state_ = State::REQUEST;
                                enqueue_client_write({0x05, 0x00}, [this, self]() {
                                    read_socks5_request();
                                });
                            }));
                }));
    }

    void read_socks5_request() {
        if (is_closed_.load()) return;
        auto self = shared_from_this();
        boost::asio::async_read(
            client_socket_, boost::asio::buffer(req_hdr_),
            boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec, std::size_t) {
                    if (is_closed_.load() || ec || req_hdr_[0] != 0x05) {
                        close_on_strand(false);
                        return;
                    }

                    request_cmd_ = req_hdr_[1];
                    const uint8_t atyp = req_hdr_[3];

                    if (atyp == 0x01) {
                        addr_buf_.resize(6);
                        boost::asio::async_read(
                            client_socket_, boost::asio::buffer(addr_buf_),
                            boost::asio::bind_executor(
                                strand_,
                                [this, self](const boost::system::error_code& ec_addr, std::size_t) {
                                    if (is_closed_.load() || ec_addr) {
                                        close_on_strand(false);
                                        return;
                                    }
                                    boost::asio::ip::address_v4::bytes_type ip4{};
                                    std::memcpy(ip4.data(), addr_buf_.data(), 4);
                                    target_host_ = boost::asio::ip::address_v4(ip4).to_string();
                                    target_port_ = static_cast<uint16_t>(
                                        (static_cast<uint16_t>(addr_buf_[4]) << 8) |
                                        static_cast<uint16_t>(addr_buf_[5]));
                                    dispatch_socks5_request();
                                }));
                    } else if (atyp == 0x04) {
                        addr_buf_.resize(18);
                        boost::asio::async_read(
                            client_socket_, boost::asio::buffer(addr_buf_),
                            boost::asio::bind_executor(
                                strand_,
                                [this, self](const boost::system::error_code& ec_addr, std::size_t) {
                                    if (is_closed_.load() || ec_addr) {
                                        close_on_strand(false);
                                        return;
                                    }
                                    boost::asio::ip::address_v6::bytes_type ip6{};
                                    std::memcpy(ip6.data(), addr_buf_.data(), 16);
                                    target_host_ = boost::asio::ip::address_v6(ip6).to_string();
                                    target_port_ = static_cast<uint16_t>(
                                        (static_cast<uint16_t>(addr_buf_[16]) << 8) |
                                        static_cast<uint16_t>(addr_buf_[17]));
                                    dispatch_socks5_request();
                                }));
                    } else if (atyp == 0x03) {
                        boost::asio::async_read(
                            client_socket_, boost::asio::buffer(&domain_len_, 1),
                            boost::asio::bind_executor(
                                strand_,
                                [this, self](const boost::system::error_code& ec_len, std::size_t) {
                                    if (is_closed_.load() || ec_len) {
                                        close_on_strand(false);
                                        return;
                                    }
                                    addr_buf_.resize(static_cast<size_t>(domain_len_) + 2);
                                    boost::asio::async_read(
                                        client_socket_, boost::asio::buffer(addr_buf_),
                                        boost::asio::bind_executor(
                                            strand_,
                                            [this, self](const boost::system::error_code& ec_dom, std::size_t) {
                                                if (is_closed_.load() || ec_dom) {
                                                    close_on_strand(false);
                                                    return;
                                                }
                                                target_host_.assign(
                                                    reinterpret_cast<const char*>(addr_buf_.data()),
                                                    domain_len_);
                                                target_port_ = static_cast<uint16_t>(
                                                    (static_cast<uint16_t>(addr_buf_[domain_len_]) << 8) |
                                                    static_cast<uint16_t>(addr_buf_[domain_len_ + 1]));
                                                dispatch_socks5_request();
                                            }));
                                }));
                    } else {
                        send_socks5_reply_and_close(0x08);
                    }
                }));
    }

    void dispatch_socks5_request() {
        if (is_closed_.load()) return;

        if (request_cmd_ == 0x01) {
            if (target_host_.empty() || target_port_ == 0 || target_host_.size() > 255) {
                send_socks5_reply_and_close(0x01);
                return;
            }
            if (SmartRouter::instance().should_bypass(target_host_, config_.routing_mode, config_.bypass_ru)) {
                start_direct_connect();
            } else {
                initiate_ts_connection();
            }
        } else if (request_cmd_ == 0x03) {
            start_udp_associate();
        } else {
            send_socks5_reply_and_close(0x07);
        }
    }

    void send_socks5_reply(uint8_t status, std::function<void()> on_sent = nullptr) {
        socks5_reply_sent_ = true;
        enqueue_client_write(build_socks5_reply(status), std::move(on_sent));
    }

    void send_socks5_reply_and_close(uint8_t status) {
        if (socks5_reply_sent_) {
            graceful_close_client_side(false);
            return;
        }
        socks5_reply_sent_ = true;
        state_ = State::CLOSING;
        auto self = shared_from_this();
        enqueue_client_write(build_socks5_reply(status), [this, self]() {
            close_on_strand(false);
        });
    }

    void enqueue_client_write(std::vector<uint8_t> data, std::function<void()> on_sent = nullptr) {
        if (data.empty() && !on_sent) return;
        std::shared_ptr<WriteItem> first_item;
        {
            std::lock_guard<std::mutex> lock(write_mutex_);
            if (is_closed_.load() || close_after_client_write_) return;
            auto item = std::make_shared<WriteItem>();
            item->data = std::move(data);
            item->on_sent = std::move(on_sent);
            client_write_queue_.push(std::move(item));
            if (!client_writing_) {
                client_writing_ = true;
                first_item = std::move(client_write_queue_.front());
                client_write_queue_.pop();
            }
        }
        if (first_item) {
            do_client_write(std::move(first_item));
        }
    }

    void do_client_write(std::shared_ptr<WriteItem> item) {
        if (is_closed_.load()) {
            std::lock_guard<std::mutex> lock(write_mutex_);
            client_writing_ = false;
            return;
        }
        auto self = shared_from_this();
        boost::asio::async_write(
            client_socket_, boost::asio::buffer(item->data),
            boost::asio::bind_executor(
                strand_,
                [this, self, item](const boost::system::error_code& ec, std::size_t) {
                    if (ec) {
                        {
                            std::lock_guard<std::mutex> lock(write_mutex_);
                            client_writing_ = false;
                        }
                        close_on_strand(state_ == State::TUNNEL_CONNECTED || state_ == State::UDP_ASSOCIATE);
                        return;
                    }

                    if (item->on_sent) {
                        item->on_sent();
                    }

                    std::shared_ptr<WriteItem> next_item;
                    bool finish_close = false;
                    bool shutdown_send = false;
                    {
                        std::lock_guard<std::mutex> lock(write_mutex_);
                        if (!is_closed_.load() && !client_write_queue_.empty()) {
                            next_item = std::move(client_write_queue_.front());
                            client_write_queue_.pop();
                        } else {
                            client_writing_ = false;
                            if (close_after_client_write_) {
                                finish_close = true;
                            } else if (shutdown_client_send_after_write_) {
                                shutdown_client_send_after_write_ = false;
                                shutdown_send = true;
                            }
                        }
                    }

                    if (next_item) {
                        do_client_write(std::move(next_item));
                    } else if (finish_close) {
                        close_on_strand(false);
                    } else if (shutdown_send && !is_closed_.load()) {
                        boost::system::error_code sh_ec;
                        client_socket_.shutdown(tcp::socket::shutdown_send, sh_ec);
                    }
                }));
    }

    void graceful_close_client_side(bool notify_remote) {
        bool close_now = false;
        {
            std::lock_guard<std::mutex> lock(write_mutex_);
            if (client_writing_ || !client_write_queue_.empty()) {
                close_after_client_write_ = true;
            } else {
                close_now = true;
            }
        }
        if (close_now) {
            close_on_strand(notify_remote);
        }
    }

    void initiate_ts_connection() {
        if (!has_server_endpoint_ || !mux_) {
            send_socks5_reply_and_close(0x01);
            return;
        }

        state_ = State::TUNNEL_CONNECTING;
        mux_->init_stream(stream_id_);
        mux_stream_initialized_ = true;

        std::vector<uint8_t> payload = pack_target_frame_payload(target_host_, target_port_);
        auto self = shared_from_this();
        mux_->send_frame_reliably(
            stream_id_, CMD_CONNECT, std::move(payload), server_endpoint_,
            [this, self](bool success) {
                if (success) return;
                boost::asio::post(strand_, [this, self]() {
                    if (!is_closed_.load() && state_ == State::TUNNEL_CONNECTING) {
                        TS_LOG_WARN("[ClientSession] Tunnel connect timed out for "
                                    << target_host_ << ":" << target_port_);
                        send_socks5_reply_and_close(0x04);
                    }
                });
            });
    }

    void start_local_read_loop() {
        if (is_closed_.load() || state_ != State::TUNNEL_CONNECTED) return;

        if (mux_ && mux_->get_pending_frames(stream_id_) > kBackpressureHighWaterFrames) {
            auto self = shared_from_this();
            backpressure_timer_.expires_after(std::chrono::milliseconds(5));
            backpressure_timer_.async_wait(boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec) {
                    if (!ec && !is_closed_.load()) {
                        start_local_read_loop();
                    }
                }));
            return;
        }

        auto self = shared_from_this();
        client_socket_.async_read_some(
            boost::asio::buffer(local_read_buf_),
            boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec, std::size_t bytes_transferred) {
                    if (is_closed_.load()) return;
                    if (!ec && bytes_transferred > 0) {
                        for (size_t off = 0; off < bytes_transferred; off += kMaxTcpFrameChunkBytes) {
                            const size_t len = std::min(kMaxTcpFrameChunkBytes, bytes_transferred - off);
                            std::vector<uint8_t> chunk(
                                local_read_buf_.begin() + off,
                                local_read_buf_.begin() + off + len);
                            mux_->send_frame_reliably(stream_id_, CMD_DATA, std::move(chunk), server_endpoint_, nullptr);
                        }
                        start_local_read_loop();
                    } else {
                        close_on_strand(true);
                    }
                }));
    }

    void start_direct_connect() {
        state_ = State::DIRECT_CONNECTING;
        TS_LOG_DEBUG("[ClientSession] Direct bypass for " << target_host_ << ":" << target_port_);

        auto self = shared_from_this();
        resolver_.async_resolve(
            target_host_, std::to_string(target_port_),
            boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec, tcp::resolver::results_type results) {
                    if (is_closed_.load()) return;
                    if (ec || results.begin() == results.end()) {
                        send_socks5_reply_and_close(map_connect_error_to_socks5(ec));
                        return;
                    }
                    boost::asio::async_connect(
                        direct_socket_, results,
                        boost::asio::bind_executor(
                            strand_,
                            [this, self](const boost::system::error_code& ec_conn, const tcp::endpoint&) {
                                if (is_closed_.load()) return;
                                if (ec_conn) {
                                    send_socks5_reply_and_close(map_connect_error_to_socks5(ec_conn));
                                    return;
                                }
                                boost::system::error_code opt_ec;
                                direct_socket_.set_option(tcp::no_delay(true), opt_ec);
                                state_ = State::DIRECT_CONNECTED;

                                send_socks5_reply(0x00, [this, self]() {
                                    start_direct_client_read();
                                    start_direct_target_read();
                                });
                            }));
                }));
    }

    void enqueue_direct_write(std::vector<uint8_t> data) {
        if (data.empty()) return;
        std::shared_ptr<WriteItem> first_item;
        {
            std::lock_guard<std::mutex> lock(direct_write_mutex_);
            if (is_closed_.load() || direct_shutdown_after_write_) return;
            auto item = std::make_shared<WriteItem>();
            item->data = std::move(data);
            direct_write_queue_.push(std::move(item));
            if (!direct_writing_) {
                direct_writing_ = true;
                first_item = std::move(direct_write_queue_.front());
                direct_write_queue_.pop();
            }
        }
        if (first_item) {
            do_direct_write(std::move(first_item));
        }
    }

    void do_direct_write(std::shared_ptr<WriteItem> item) {
        if (is_closed_.load()) {
            std::lock_guard<std::mutex> lock(direct_write_mutex_);
            direct_writing_ = false;
            return;
        }
        auto self = shared_from_this();
        boost::asio::async_write(
            direct_socket_, boost::asio::buffer(item->data),
            boost::asio::bind_executor(
                strand_,
                [this, self, item](const boost::system::error_code& ec, std::size_t) {
                    if (ec) {
                        {
                            std::lock_guard<std::mutex> lock(direct_write_mutex_);
                            direct_writing_ = false;
                        }
                        close_on_strand(false);
                        return;
                    }

                    std::shared_ptr<WriteItem> next_item;
                    bool shutdown_send = false;
                    {
                        std::lock_guard<std::mutex> lock(direct_write_mutex_);
                        if (!is_closed_.load() && !direct_write_queue_.empty()) {
                            next_item = std::move(direct_write_queue_.front());
                            direct_write_queue_.pop();
                        } else {
                            direct_writing_ = false;
                            if (direct_shutdown_after_write_) {
                                shutdown_send = true;
                            }
                        }
                    }

                    if (next_item) {
                        do_direct_write(std::move(next_item));
                    } else if (shutdown_send && !is_closed_.load()) {
                        boost::system::error_code sh_ec;
                        direct_socket_.shutdown(tcp::socket::shutdown_send, sh_ec);
                        if (direct_target_eof_) {
                            graceful_close_client_side(false);
                        }
                    }
                }));
    }

    void start_direct_client_read() {
        if (is_closed_.load() || state_ != State::DIRECT_CONNECTED) return;
        auto self = shared_from_this();
        client_socket_.async_read_some(
            boost::asio::buffer(direct_client_read_buf_),
            boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec, std::size_t bytes_transferred) {
                    if (is_closed_.load()) return;
                    if (!ec && bytes_transferred > 0) {
                        std::vector<uint8_t> data(
                            direct_client_read_buf_.begin(),
                            direct_client_read_buf_.begin() + bytes_transferred);
                        enqueue_direct_write(std::move(data));
                        start_direct_client_read();
                    } else if (ec == boost::asio::error::eof) {
                        direct_client_eof_ = true;
                        bool shutdown_now = false;
                        {
                            std::lock_guard<std::mutex> lock(direct_write_mutex_);
                            if (direct_writing_ || !direct_write_queue_.empty()) {
                                direct_shutdown_after_write_ = true;
                            } else {
                                shutdown_now = true;
                            }
                        }
                        if (shutdown_now) {
                            boost::system::error_code sh_ec;
                            direct_socket_.shutdown(tcp::socket::shutdown_send, sh_ec);
                            if (direct_target_eof_) {
                                graceful_close_client_side(false);
                            }
                        }
                    } else {
                        close_on_strand(false);
                    }
                }));
    }

    void start_direct_target_read() {
        if (is_closed_.load() || state_ != State::DIRECT_CONNECTED) return;
        auto self = shared_from_this();
        direct_socket_.async_read_some(
            boost::asio::buffer(direct_target_read_buf_),
            boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec, std::size_t bytes_transferred) {
                    if (is_closed_.load()) return;
                    if (!ec && bytes_transferred > 0) {
                        std::vector<uint8_t> data(
                            direct_target_read_buf_.begin(),
                            direct_target_read_buf_.begin() + bytes_transferred);
                        enqueue_client_write(std::move(data));
                        start_direct_target_read();
                    } else if (ec == boost::asio::error::eof) {
                        direct_target_eof_ = true;
                        bool direct_done = false;
                        {
                            std::lock_guard<std::mutex> dlock(direct_write_mutex_);
                            direct_done = !direct_writing_ && direct_write_queue_.empty();
                        }
                        bool close_now = false;
                        bool shutdown_now = false;
                        {
                            std::lock_guard<std::mutex> lock(write_mutex_);
                            if (direct_client_eof_ && direct_done) {
                                if (client_writing_ || !client_write_queue_.empty()) {
                                    close_after_client_write_ = true;
                                } else {
                                    close_now = true;
                                }
                            } else {
                                if (client_writing_ || !client_write_queue_.empty()) {
                                    shutdown_client_send_after_write_ = true;
                                } else {
                                    shutdown_now = true;
                                }
                            }
                        }
                        if (close_now) {
                            close_on_strand(false);
                        } else if (shutdown_now) {
                            boost::system::error_code sh_ec;
                            client_socket_.shutdown(tcp::socket::shutdown_send, sh_ec);
                        }
                    } else {
                        graceful_close_client_side(false);
                    }
                }));
    }

    void start_udp_associate() {
        const bool direct_only = (config_.routing_mode == "direct");
        if (!direct_only && (!has_server_endpoint_ || !mux_)) {
            send_socks5_reply_and_close(0x01);
            return;
        }

        boost::system::error_code ec;
        const auto local_tcp_ep = client_socket_.local_endpoint(ec);
        boost::asio::ip::address bind_addr = ec
            ? boost::asio::ip::address(boost::asio::ip::address_v4::loopback())
            : normalize_v4_mapped(local_tcp_ep.address());

        const udp proto = bind_addr.is_v6() ? udp::v6() : udp::v4();
        local_udp_socket_.open(proto, ec);
        if (!ec) {
            local_udp_socket_.bind(udp::endpoint(bind_addr, 0), ec);
        }
        const auto bound_ep = local_udp_socket_.local_endpoint(ec);
        if (ec) {
            TS_LOG_WARN("[ClientSession] UDP ASSOCIATE bind failed: " << ec.message());
            send_socks5_reply_and_close(0x01);
            return;
        }

        boost::asio::ip::address reply_addr = normalize_v4_mapped(bound_ep.address());
        if (reply_addr.is_unspecified()) {
            reply_addr = reply_addr.is_v6()
                ? boost::asio::ip::address(boost::asio::ip::address_v6::loopback())
                : boost::asio::ip::address(boost::asio::ip::address_v4::loopback());
        }

        if (!direct_only) {
            mux_->init_stream(stream_id_);
            mux_stream_initialized_ = true;
        }
        state_ = State::UDP_ASSOCIATE;
        socks5_reply_sent_ = true;
        local_udp_read_buf_.resize(kMaxUdpDatagramBytes);

        auto self = shared_from_this();
        enqueue_client_write(
            build_socks5_reply(0x00, reply_addr, bound_ep.port()),
            [this, self]() {
                start_local_udp_read();
                start_udp_tcp_control_watch();
            });
    }

    void start_udp_tcp_control_watch() {
        if (is_closed_.load() || state_ != State::UDP_ASSOCIATE) return;
        auto self = shared_from_this();
        client_socket_.async_read_some(
            boost::asio::buffer(udp_ctrl_buf_),
            boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec, std::size_t) {
                    if (is_closed_.load()) return;
                    if (ec) {
                        close_on_strand(mux_stream_initialized_);
                    } else {
                        start_udp_tcp_control_watch();
                    }
                }));
    }

    void start_local_udp_read() {
        if (is_closed_.load() || state_ != State::UDP_ASSOCIATE) return;
        auto self = shared_from_this();
        local_udp_socket_.async_receive_from(
            boost::asio::buffer(local_udp_read_buf_), local_udp_sender_ep_,
            boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec, std::size_t bytes_transferred) {
                    if (is_closed_.load()) return;
                    if (ec) {
                        if (ec != boost::asio::error::operation_aborted) {
                            close_on_strand(mux_stream_initialized_);
                        }
                        return;
                    }

                    handle_local_udp_datagram(bytes_transferred);
                    start_local_udp_read();
                }));
    }

    void handle_local_udp_datagram(size_t bytes_transferred) {
        if (bytes_transferred < 4) return;
        if (local_udp_read_buf_[0] != 0x00 || local_udp_read_buf_[1] != 0x00 || local_udp_read_buf_[2] != 0x00) {
            return; // Invalid RSV or non-zero FRAG (RFC 1928 §7)
        }

        const uint8_t atyp = local_udp_read_buf_[3];
        std::string dst_host;
        uint16_t dst_port = 0;
        size_t hdr_len = 0;

        if (atyp == 0x01) {
            if (bytes_transferred < 10) return;
            boost::asio::ip::address_v4::bytes_type ip4{};
            std::memcpy(ip4.data(), &local_udp_read_buf_[4], 4);
            dst_host = boost::asio::ip::address_v4(ip4).to_string();
            dst_port = static_cast<uint16_t>((static_cast<uint16_t>(local_udp_read_buf_[8]) << 8) |
                                             static_cast<uint16_t>(local_udp_read_buf_[9]));
            hdr_len = 10;
        } else if (atyp == 0x03) {
            if (bytes_transferred < 5) return;
            const uint8_t dlen = local_udp_read_buf_[4];
            if (dlen == 0 || bytes_transferred < static_cast<size_t>(5 + dlen + 2)) return;
            dst_host.assign(reinterpret_cast<const char*>(&local_udp_read_buf_[5]), dlen);
            dst_port = static_cast<uint16_t>((static_cast<uint16_t>(local_udp_read_buf_[5 + dlen]) << 8) |
                                             static_cast<uint16_t>(local_udp_read_buf_[6 + dlen]));
            hdr_len = static_cast<size_t>(5 + dlen + 2);
        } else if (atyp == 0x04) {
            if (bytes_transferred < 22) return;
            boost::asio::ip::address_v6::bytes_type ip6{};
            std::memcpy(ip6.data(), &local_udp_read_buf_[4], 16);
            dst_host = boost::asio::ip::address_v6(ip6).to_string();
            dst_port = static_cast<uint16_t>((static_cast<uint16_t>(local_udp_read_buf_[20]) << 8) |
                                             static_cast<uint16_t>(local_udp_read_buf_[21]));
            hdr_len = 22;
        } else {
            return;
        }

        if (dst_host.empty() || dst_port == 0 || dst_host.size() > 255) return;

        {
            std::lock_guard<std::mutex> lock(udp_mutex_);
            last_udp_client_ep_ = local_udp_sender_ep_;
            has_udp_client_ep_ = true;
        }

        const uint8_t* udp_data = local_udp_read_buf_.data() + hdr_len;
        const size_t udp_len = bytes_transferred - hdr_len;

        if (SmartRouter::instance().should_bypass(dst_host, config_.routing_mode, config_.bypass_ru)) {
            send_direct_udp(dst_host, dst_port, std::vector<uint8_t>(udp_data, udp_data + udp_len));
            return;
        }

        if (!mux_ || !has_server_endpoint_) return;
        const size_t framed_size = 1 + dst_host.size() + 2 + udp_len;
        if (framed_size > kMaxUdpDatagramBytes) {
            TS_LOG_WARN("[ClientSession] Dropping oversized UDP datagram (" << framed_size << " bytes)");
            return;
        }

        std::vector<uint8_t> frame = pack_target_frame_payload(dst_host, dst_port, udp_data, udp_len);
        mux_->send_frame_reliably(stream_id_, CMD_UDP_DATA, std::move(frame), server_endpoint_, nullptr);
    }

    void send_direct_udp(const std::string& dst_host, uint16_t dst_port, std::vector<uint8_t> payload) {
        boost::system::error_code ec;
        const auto parsed = boost::asio::ip::make_address(dst_host, ec);
        if (!ec) {
            send_direct_udp_to_endpoint(udp::endpoint(parsed, dst_port), std::move(payload));
            return;
        }

        auto self = shared_from_this();
        auto shared_payload = std::make_shared<std::vector<uint8_t>>(std::move(payload));
        udp_resolver_.async_resolve(
            dst_host, std::to_string(dst_port),
            boost::asio::bind_executor(
                strand_,
                [this, self, shared_payload](const boost::system::error_code& res_ec, udp::resolver::results_type results) {
                    if (is_closed_.load() || res_ec || results.begin() == results.end()) return;
                    udp::endpoint chosen = *results.begin();
                    if (direct_udp_socket_.is_open()) {
                        boost::system::error_code ep_ec;
                        const auto local_ep = direct_udp_socket_.local_endpoint(ep_ec);
                        if (!ep_ec) {
                            for (const auto& entry : results) {
                                if (entry.endpoint().protocol() == local_ep.protocol()) {
                                    chosen = entry.endpoint();
                                    break;
                                }
                            }
                        }
                    }
                    send_direct_udp_to_endpoint(chosen, std::move(*shared_payload));
                }));
    }

    void send_direct_udp_to_endpoint(const udp::endpoint& target_ep, std::vector<uint8_t> payload) {
        if (!direct_udp_socket_.is_open()) {
            boost::system::error_code ec;
            direct_udp_socket_.open(target_ep.protocol(), ec);
            if (!ec) {
                direct_udp_socket_.bind(udp::endpoint(target_ep.protocol(), 0), ec);
            }
            if (ec) return;
            direct_udp_read_buf_.resize(kMaxUdpDatagramBytes);
            start_direct_udp_read();
        }

        auto self = shared_from_this();
        auto buf = std::make_shared<std::vector<uint8_t>>(std::move(payload));
        direct_udp_socket_.async_send_to(
            boost::asio::buffer(*buf), target_ep,
            boost::asio::bind_executor(
                strand_,
                [self, buf](const boost::system::error_code&, std::size_t) {}));
    }

    void start_direct_udp_read() {
        if (is_closed_.load() || state_ != State::UDP_ASSOCIATE) return;
        auto self = shared_from_this();
        direct_udp_socket_.async_receive_from(
            boost::asio::buffer(direct_udp_read_buf_), direct_udp_sender_ep_,
            boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec, std::size_t bytes_transferred) {
                    if (is_closed_.load() || ec) return;
                    forward_udp_to_local_client(
                        direct_udp_sender_ep_.address().to_string(),
                        direct_udp_sender_ep_.port(),
                        direct_udp_read_buf_.data(),
                        bytes_transferred);
                    start_direct_udp_read();
                }));
    }

    void forward_udp_to_local_client(
        const std::string& src_host,
        uint16_t src_port,
        const uint8_t* data,
        size_t len) {
        udp::endpoint dest_ep;
        {
            std::lock_guard<std::mutex> lock(udp_mutex_);
            if (!has_udp_client_ep_) return;
            dest_ep = last_udp_client_ep_;
        }
        if (!local_udp_socket_.is_open()) return;

        auto pkt = std::make_shared<std::vector<uint8_t>>(build_socks5_udp_packet(src_host, src_port, data, len));
        auto self = shared_from_this();
        local_udp_socket_.async_send_to(
            boost::asio::buffer(*pkt), dest_ep,
            boost::asio::bind_executor(
                strand_,
                [self, pkt](const boost::system::error_code&, std::size_t) {}));
    }

    void close_on_strand(bool notify_remote) {
        bool expected = false;
        if (!is_closed_.compare_exchange_strong(expected, true)) return;
        state_ = State::CLOSED;

        if (on_unregister_) {
            on_unregister_(stream_id_, this);
        }

        try { backpressure_timer_.cancel(); } catch (...) {}
        try { resolver_.cancel(); } catch (...) {}
        try { udp_resolver_.cancel(); } catch (...) {}

        {
            std::lock_guard<std::mutex> lock(write_mutex_);
            while (!client_write_queue_.empty()) client_write_queue_.pop();
            client_writing_ = false;
            close_after_client_write_ = false;
        }
        {
            std::lock_guard<std::mutex> lock(direct_write_mutex_);
            while (!direct_write_queue_.empty()) direct_write_queue_.pop();
            direct_writing_ = false;
        }

        boost::system::error_code ec;
        if (client_socket_.is_open()) {
            client_socket_.shutdown(tcp::socket::shutdown_both, ec);
            client_socket_.close(ec);
        }
        if (direct_socket_.is_open()) {
            direct_socket_.shutdown(tcp::socket::shutdown_both, ec);
            direct_socket_.close(ec);
        }
        if (local_udp_socket_.is_open()) {
            local_udp_socket_.close(ec);
        }
        if (direct_udp_socket_.is_open()) {
            direct_udp_socket_.close(ec);
        }

        if (mux_stream_initialized_ && mux_) {
            if (notify_remote && has_server_endpoint_) {
                std::weak_ptr<ReliableMux> weak_mux = mux_;
                const uint32_t sid = stream_id_;
                mux_->send_frame_reliably(
                    sid, CMD_CLOSE, {}, server_endpoint_,
                    [weak_mux, sid](bool) {
                        if (auto m = weak_mux.lock()) {
                            m->close_stream_locally(sid);
                        }
                    });
            } else {
                mux_->close_stream_locally(stream_id_);
            }
        }
    }

    SessionStrand strand_;
    tcp::socket client_socket_;
    tcp::socket direct_socket_;
    udp::socket local_udp_socket_;
    udp::socket direct_udp_socket_;
    tcp::resolver resolver_;
    udp::resolver udp_resolver_;
    boost::asio::steady_timer backpressure_timer_;

    std::shared_ptr<ReliableMux> mux_;
    udp::endpoint server_endpoint_;
    bool has_server_endpoint_ = false;
    TSPConfig config_;
    uint32_t stream_id_;
    std::function<void(uint32_t, const ClientSession*)> on_unregister_;

    State state_ = State::GREETING;
    std::atomic<bool> is_closed_{false};
    bool mux_stream_initialized_ = false;
    bool socks5_reply_sent_ = false;

    std::array<uint8_t, 2> greeting_hdr_{};
    std::vector<uint8_t> methods_buf_;
    std::array<uint8_t, 4> req_hdr_{};
    uint8_t request_cmd_ = 0;
    uint8_t domain_len_ = 0;
    std::vector<uint8_t> addr_buf_;

    std::string target_host_;
    uint16_t target_port_ = 0;

    std::array<uint8_t, 4096> local_read_buf_{};
    std::array<uint8_t, 8192> direct_client_read_buf_{};
    std::array<uint8_t, 8192> direct_target_read_buf_{};
    std::array<uint8_t, 64> udp_ctrl_buf_{};
    std::vector<uint8_t> local_udp_read_buf_;
    std::vector<uint8_t> direct_udp_read_buf_;

    std::mutex write_mutex_;
    std::queue<std::shared_ptr<WriteItem>> client_write_queue_;
    bool client_writing_ = false;
    bool close_after_client_write_ = false;
    bool shutdown_client_send_after_write_ = false;

    std::mutex direct_write_mutex_;
    std::queue<std::shared_ptr<WriteItem>> direct_write_queue_;
    bool direct_writing_ = false;
    bool direct_shutdown_after_write_ = false;
    bool direct_client_eof_ = false;
    bool direct_target_eof_ = false;

    std::mutex udp_mutex_;
    udp::endpoint local_udp_sender_ep_;
    udp::endpoint direct_udp_sender_ep_;
    udp::endpoint last_udp_client_ep_;
    bool has_udp_client_ep_ = false;
};

ClientEngine::ClientEngine(boost::asio::io_context& io_context, const TSPConfig& config)
    : io_context_(io_context),
      config_(config),
      acceptor_(io_context),
      stats_timer_(io_context),
      registry_(std::make_shared<SessionRegistry>()) {

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint32_t> dis(1000u, 0x3FFFFFFFu);
    next_stream_id_.store(dis(gen));

    SmartRouter::instance().load_ru_ips(config_.ru_ips_path);

    boost::system::error_code addr_ec;
    const std::string bind_ip = config_.listen_ip.empty() ? "127.0.0.1" : config_.listen_ip;
    auto listen_addr = boost::asio::ip::make_address(bind_ip, addr_ec);
    if (addr_ec) {
        TS_LOG_WARN("[ClientEngine] Invalid listen_ip '" << bind_ip << "', falling back to 127.0.0.1");
        listen_addr = boost::asio::ip::address_v4::loopback();
    }
    const tcp::endpoint listen_ep(listen_addr, config_.listen_port);
    acceptor_.open(listen_ep.protocol());
    acceptor_.set_option(tcp::acceptor::reuse_address(true));
    acceptor_.bind(listen_ep);
    acceptor_.listen();

    mux_ = std::make_shared<ReliableMux>(io_context_, 0, config_.key, MuxRole::CLIENT);
    if (!config_.short_id.empty() || !config_.reality_dest.empty()) {
        mux_->set_reality_config(config_.short_id, config_.reality_dest);
    }

    if (!config_.remote_ip.empty() && config_.remote_port > 0) {
        udp::resolver resolver(io_context_);
        boost::system::error_code res_ec;
        auto results = resolver.resolve(udp::v4(), config_.remote_ip, std::to_string(config_.remote_port), res_ec);
        if (!res_ec && results.begin() != results.end()) {
            server_endpoint_ = *results.begin();
            has_server_endpoint_ = true;
            mux_->set_remote_endpoint(server_endpoint_);
        } else {
            TS_LOG_WARN("[ClientEngine] Could not resolve remote server "
                        << config_.remote_ip << ":" << config_.remote_port << ": " << res_ec.message());
        }
    }

    std::weak_ptr<SessionRegistry> weak_reg = registry_;
    mux_->set_on_receive_callback(
        [weak_reg](uint32_t stream_id, uint8_t command, std::vector<uint8_t> payload, const udp::endpoint&) {
            auto reg = weak_reg.lock();
            if (!reg) return;
            std::shared_ptr<ClientSession> session;
            {
                std::lock_guard<std::mutex> lock(reg->mutex);
                auto it = reg->sessions.find(stream_id);
                if (it != reg->sessions.end()) {
                    session = it->second;
                }
            }
            if (!session) return;

            if (command == CMD_CONNECT_OK) {
                session->handle_connect_ok();
            } else if (command == CMD_DATA) {
                session->handle_remote_data(std::move(payload));
            } else if (command == CMD_UDP_DATA) {
                session->handle_remote_udp_data(std::move(payload));
            } else if (command == CMD_CLOSE) {
                session->handle_remote_close();
            }
        });
}

ClientEngine::~ClientEngine() {
    stop();
}

void ClientEngine::start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) return;

    mux_->start();
    start_accept();
    start_stats_timer();
    TS_LOG_INFO("[ClientEngine] Listening SOCKS5 on " << config_.listen_ip << ":" << get_listen_port()
                << " -> " << config_.remote_ip << ":" << config_.remote_port);
}

void ClientEngine::stop() {
    running_.store(false);
    boost::system::error_code ec;
    acceptor_.close(ec);
    try { stats_timer_.cancel(); } catch (...) {}

    std::vector<std::shared_ptr<ClientSession>> to_close;
    if (registry_) {
        std::lock_guard<std::mutex> lock(registry_->mutex);
        registry_->stopped = true;
        to_close.reserve(registry_->sessions.size());
        for (auto& kv : registry_->sessions) {
            to_close.push_back(kv.second);
        }
        registry_->sessions.clear();
    }
    for (auto& s : to_close) {
        s->request_close(false);
    }

    if (mux_) {
        mux_->stop();
    }
}

uint16_t ClientEngine::get_listen_port() const {
    boost::system::error_code ec;
    const auto ep = acceptor_.local_endpoint(ec);
    return ec ? 0 : ep.port();
}

uint32_t ClientEngine::allocate_stream_id() {
    std::lock_guard<std::mutex> lock(registry_->mutex);
    for (int tries = 0; tries < 65536; ++tries) {
        uint32_t candidate = next_stream_id_.fetch_add(1);
        if (candidate == 0) {
            candidate = next_stream_id_.fetch_add(1);
        }
        if (registry_->sessions.find(candidate) == registry_->sessions.end()) {
            return candidate;
        }
    }
    return next_stream_id_.fetch_add(1) | 1u;
}

void ClientEngine::start_accept() {
    if (!running_.load()) return;

    acceptor_.async_accept(
        [this](const boost::system::error_code& ec, tcp::socket socket) {
            if (!running_.load()) return;

            if (!ec) {
                boost::system::error_code opt_ec;
                socket.set_option(tcp::no_delay(true), opt_ec);

                const uint32_t sid = allocate_stream_id();
                std::weak_ptr<SessionRegistry> weak_reg = registry_;
                auto unregister_cb = [weak_reg](uint32_t stream_id, const ClientSession* expected) {
                    auto reg = weak_reg.lock();
                    if (!reg) return;
                    std::lock_guard<std::mutex> lock(reg->mutex);
                    auto it = reg->sessions.find(stream_id);
                    if (it != reg->sessions.end() && it->second.get() == expected) {
                        reg->sessions.erase(it);
                    }
                };

                auto session = std::make_shared<ClientSession>(
                    io_context_,
                    std::move(socket),
                    mux_,
                    server_endpoint_,
                    has_server_endpoint_,
                    config_,
                    sid,
                    std::move(unregister_cb));

                bool registered = false;
                {
                    std::lock_guard<std::mutex> lock(registry_->mutex);
                    if (!registry_->stopped) {
                        registry_->sessions[sid] = session;
                        registered = true;
                    }
                }
                if (registered) {
                    session->start();
                } else {
                    session->request_close(false);
                }
            }

            if (running_.load()) {
                start_accept();
            }
        });
}

void ClientEngine::start_stats_timer() {
    if (!running_.load()) return;

    stats_timer_.expires_after(std::chrono::seconds(5));
    stats_timer_.async_wait([this](const boost::system::error_code& ec) {
        if (!ec && running_.load()) {
            const int participants = mux_ ? mux_->get_active_participants() : 0;
            TS_LOG_INFO("[STATS] Active SSRC participants: " << participants);
            start_stats_timer();
        }
    });
}
