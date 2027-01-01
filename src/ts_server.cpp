#include "ts_server.hpp"
#include "smart_router.hpp"
#include <boost/version.hpp>
#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstring>
#include <functional>
#include <queue>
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

bool is_localhost_name(const std::string& host) {
    std::string lower;
    lower.reserve(host.size());
    for (unsigned char c : host) {
        lower.push_back(static_cast<char>(std::tolower(c)));
    }
    while (!lower.empty() && lower.back() == '.') {
        lower.pop_back();
    }
    if (lower == "localhost") return true;
    const std::string suffix = ".localhost";
    return lower.size() > suffix.size() &&
           lower.compare(lower.size() - suffix.size(), suffix.size(), suffix) == 0;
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

std::vector<uint8_t> pack_udp_reply_payload(
    const std::string& src_ip,
    uint16_t src_port,
    const uint8_t* data,
    size_t len) {
    const uint8_t ip_len = static_cast<uint8_t>(std::min<size_t>(src_ip.size(), 255));
    std::vector<uint8_t> out;
    out.reserve(1 + ip_len + 2 + len);
    out.push_back(ip_len);
    out.insert(out.end(), src_ip.begin(), src_ip.begin() + ip_len);
    out.push_back(static_cast<uint8_t>((src_port >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(src_port & 0xFF));
    if (len > 0 && data != nullptr) {
        out.insert(out.end(), data, data + len);
    }
    return out;
}

std::vector<uint8_t> build_socks5_connect_request(const std::string& host, uint16_t port) {
    std::vector<uint8_t> req;
    const uint8_t port_hi = static_cast<uint8_t>((port >> 8) & 0xFF);
    const uint8_t port_lo = static_cast<uint8_t>(port & 0xFF);

    boost::system::error_code ec;
    const auto addr = boost::asio::ip::make_address(host, ec);
    if (!ec) {
        if (addr.is_v4()) {
            const auto b = addr.to_v4().to_bytes();
            req = {0x05, 0x01, 0x00, 0x01, b[0], b[1], b[2], b[3], port_hi, port_lo};
            return req;
        }
        const auto b = addr.to_v6().to_bytes();
        req.reserve(22);
        req.insert(req.end(), {0x05, 0x01, 0x00, 0x04});
        req.insert(req.end(), b.begin(), b.end());
        req.push_back(port_hi);
        req.push_back(port_lo);
        return req;
    }

    const uint8_t host_len = static_cast<uint8_t>(std::min<size_t>(host.size(), 255));
    req.reserve(7 + host_len);
    req.insert(req.end(), {0x05, 0x01, 0x00, 0x03, host_len});
    req.insert(req.end(), host.begin(), host.begin() + host_len);
    req.push_back(port_hi);
    req.push_back(port_lo);
    return req;
}

} // namespace

/**
 * @brief Handles one client stream on the server (TCP connect / upstream SOCKS5 chain / UDP relay).
 */
class ServerSession : public std::enable_shared_from_this<ServerSession> {
public:
    ServerSession(
        boost::asio::io_context& io_context,
        uint32_t stream_id,
        std::string session_key,
        std::shared_ptr<ReliableMux> mux,
        udp::endpoint client_endpoint,
        const TSPConfig& config,
        std::function<void(const std::string&, const ServerSession*)> on_unregister)
        : strand_(make_session_strand(io_context)),
          stream_id_(stream_id),
          session_key_(std::move(session_key)),
          mux_(std::move(mux)),
          client_endpoint_(std::move(client_endpoint)),
          config_(config),
          on_unregister_(std::move(on_unregister)),
          target_socket_(io_context),
          resolver_(io_context),
          udp_resolver_(io_context),
          backpressure_timer_(io_context),
          udp_v4_(io_context),
          udp_v6_(io_context) {
    }

    ~ServerSession() {
        if (!is_closed_.exchange(true)) {
            boost::system::error_code ec;
            target_socket_.close(ec);
            udp_v4_.sock.close(ec);
            udp_v6_.sock.close(ec);
        }
    }

    void connect_to_target(const std::string& host, uint16_t port) {
        auto self = shared_from_this();
        boost::asio::post(strand_, [this, self, host, port]() {
            if (is_closed_.load()) return;
            if (host.empty() || port == 0 || host.size() > 255) {
                close_on_strand(true);
                return;
            }

            target_host_ = host;
            target_port_ = port;

            if (config_.upstream_socks_port > 0) {
                connect_via_upstream_socks();
                return;
            }

            resolver_.async_resolve(
                target_host_, std::to_string(target_port_),
                boost::asio::bind_executor(
                    strand_,
                    [this, self](const boost::system::error_code& ec, tcp::resolver::results_type results) {
                        if (is_closed_.load()) return;
                        if (ec || results.begin() == results.end()) {
                            TS_LOG_DEBUG("[ServerSession] Resolve failed for "
                                         << target_host_ << ":" << target_port_ << " (" << ec.message() << ")");
                            close_on_strand(true);
                            return;
                        }

                        std::vector<tcp::endpoint> allowed_endpoints;
                        bool blocked_private = false;
                        for (const auto& entry : results) {
                            const tcp::endpoint ep = entry.endpoint();
                            if (is_target_allowed(ep.address())) {
                                allowed_endpoints.push_back(ep);
                            } else {
                                blocked_private = true;
                            }
                        }

                        if (allowed_endpoints.empty()) {
                            if (blocked_private) {
                                TS_LOG_WARN("[ServerSession] Blocked private/loopback TCP target (SSRF): "
                                            << target_host_ << ":" << target_port_);
                            }
                            close_on_strand(true);
                            return;
                        }

                        boost::asio::async_connect(
                            target_socket_, allowed_endpoints,
                            boost::asio::bind_executor(
                                strand_,
                                [this, self](const boost::system::error_code& ec_conn, const tcp::endpoint&) {
                                    if (is_closed_.load()) return;
                                    if (ec_conn) {
                                        TS_LOG_DEBUG("[ServerSession] Connect failed to "
                                                     << target_host_ << ":" << target_port_ << ": " << ec_conn.message());
                                        close_on_strand(true);
                                        return;
                                    }
                                    on_target_connected();
                                }));
                    }));
        });
    }

    void write_to_target(std::vector<uint8_t> data) {
        if (data.empty() || is_closed_.load()) return;
        auto self = shared_from_this();
        boost::asio::post(strand_, [this, self, payload = std::move(data)]() mutable {
            if (is_closed_.load()) return;

            std::shared_ptr<std::vector<uint8_t>> to_write;
            {
                std::lock_guard<std::mutex> lock(state_mutex_);
                if (is_closed_.load() || close_after_write_) return;
                if (!is_connected_) {
                    pending_queue_.push(std::move(payload));
                    return;
                }
                write_queue_.push(std::move(payload));
                if (!is_writing_) {
                    is_writing_ = true;
                    to_write = std::make_shared<std::vector<uint8_t>>(std::move(write_queue_.front()));
                    write_queue_.pop();
                }
            }

            if (to_write) {
                do_write(std::move(to_write));
            }
        });
    }

    void handle_udp_data(std::vector<uint8_t> payload) {
        if (is_closed_.load()) return;
        auto self = shared_from_this();
        boost::asio::post(strand_, [this, self, frame = std::move(payload)]() {
            if (is_closed_.load()) return;

            std::string dst_host;
            uint16_t dst_port = 0;
            size_t data_offset = 0;
            if (!unpack_target_frame_payload(frame, dst_host, dst_port, data_offset)) {
                return;
            }
            if (dst_port == 0) return;

            std::vector<uint8_t> udp_data(frame.begin() + data_offset, frame.end());

            boost::system::error_code addr_ec;
            const auto parsed = boost::asio::ip::make_address(dst_host, addr_ec);
            if (!addr_ec) {
                if (!is_target_allowed(parsed)) {
                    TS_LOG_WARN("[ServerSession] Blocked private/loopback UDP target (SSRF): "
                                << dst_host << ":" << dst_port);
                    return;
                }
                send_udp_to_endpoint(udp::endpoint(parsed, dst_port), std::move(udp_data));
                return;
            }

            auto shared_data = std::make_shared<std::vector<uint8_t>>(std::move(udp_data));
            udp_resolver_.async_resolve(
                dst_host, std::to_string(dst_port),
                boost::asio::bind_executor(
                    strand_,
                    [this, self, dst_host, dst_port, shared_data](
                        const boost::system::error_code& ec,
                        udp::resolver::results_type results) {
                        if (is_closed_.load() || ec || results.begin() == results.end()) return;
                        bool found = false;
                        bool blocked_private = false;
                        udp::endpoint chosen;
                        for (const auto& entry : results) {
                            const udp::endpoint ep = entry.endpoint();
                            if (is_target_allowed(ep.address())) {
                                chosen = ep;
                                found = true;
                                break;
                            }
                            blocked_private = true;
                        }
                        if (!found) {
                            if (blocked_private) {
                                TS_LOG_WARN("[ServerSession] Blocked private/loopback UDP target (SSRF): "
                                            << dst_host << ":" << dst_port);
                            }
                            return;
                        }
                        send_udp_to_endpoint(chosen, std::move(*shared_data));
                    }));
        });
    }

    void handle_remote_close() {
        auto self = shared_from_this();
        boost::asio::post(strand_, [this, self]() {
            if (is_closed_.load()) return;

            bool close_now = false;
            {
                std::lock_guard<std::mutex> lock(state_mutex_);
                if (is_connected_ && (is_writing_ || !write_queue_.empty())) {
                    close_after_write_ = true;
                } else {
                    close_now = true;
                }
            }
            if (close_now) {
                close_on_strand(false);
            }
        });
    }

    void request_close(bool notify_remote) {
        auto self = shared_from_this();
        boost::asio::post(strand_, [this, self, notify_remote]() {
            close_on_strand(notify_remote);
        });
    }

private:
    struct UdpChannel {
        explicit UdpChannel(boost::asio::io_context& io) : sock(io) {}
        udp::socket sock;
        udp::endpoint sender_ep;
        std::vector<uint8_t> recv_buf;
        bool reading = false;
    };

    bool is_loopback_client() const {
        const auto addr = client_endpoint_.address();
        if (addr.is_loopback()) return true;
        if (addr.is_v6() && addr.to_v6().is_v4_mapped()) {
            const auto b = addr.to_v6().to_bytes();
            const boost::asio::ip::address_v4::bytes_type b4 = {b[12], b[13], b[14], b[15]};
            return boost::asio::ip::address_v4(b4).is_loopback();
        }
        return false;
    }

    bool is_target_allowed(const boost::asio::ip::address& addr) const {
        if (config_.allow_private_targets || is_loopback_client()) {
            return true;
        }
        return !SmartRouter::is_private_or_loopback(addr);
    }

    void connect_via_upstream_socks() {
        boost::system::error_code addr_ec;
        const auto literal_addr = boost::asio::ip::make_address(target_host_, addr_ec);
        if ((!addr_ec && !is_target_allowed(literal_addr)) ||
            (is_localhost_name(target_host_) && !(config_.allow_private_targets || is_loopback_client()))) {
            TS_LOG_WARN("[ServerSession] Blocked private/loopback upstream target (SSRF): "
                        << target_host_ << ":" << target_port_);
            close_on_strand(true);
            return;
        }

        const std::string upstream_ip = config_.upstream_socks_ip.empty() ? "127.0.0.1" : config_.upstream_socks_ip;
        const std::string upstream_port = std::to_string(config_.upstream_socks_port);

        auto self = shared_from_this();
        resolver_.async_resolve(
            upstream_ip, upstream_port,
            boost::asio::bind_executor(
                strand_,
                [this, self, upstream_ip, upstream_port](
                    const boost::system::error_code& ec,
                    tcp::resolver::results_type results) {
                    if (is_closed_.load()) return;
                    if (ec || results.begin() == results.end()) {
                        TS_LOG_WARN("[ServerSession] Failed to resolve upstream SOCKS5 "
                                    << upstream_ip << ":" << upstream_port << ": " << ec.message());
                        close_on_strand(true);
                        return;
                    }

                    boost::asio::async_connect(
                        target_socket_, results,
                        boost::asio::bind_executor(
                            strand_,
                            [this, self](const boost::system::error_code& ec_conn, const tcp::endpoint&) {
                                if (is_closed_.load()) return;
                                if (ec_conn) {
                                    TS_LOG_WARN("[ServerSession] Upstream SOCKS5 connect failed: " << ec_conn.message());
                                    close_on_strand(true);
                                    return;
                                }
                                perform_upstream_socks5_handshake();
                            }));
                }));
    }

    void perform_upstream_socks5_handshake() {
        boost::system::error_code opt_ec;
        target_socket_.set_option(tcp::no_delay(true), opt_ec);

        auto greeting = std::make_shared<std::array<uint8_t, 3>>(std::array<uint8_t, 3>{0x05, 0x01, 0x00});
        auto self = shared_from_this();
        boost::asio::async_write(
            target_socket_, boost::asio::buffer(*greeting),
            boost::asio::bind_executor(
                strand_,
                [this, self, greeting](const boost::system::error_code& ec, std::size_t) {
                    if (is_closed_.load() || ec) {
                        close_on_strand(true);
                        return;
                    }
                    auto reply = std::make_shared<std::array<uint8_t, 2>>();
                    boost::asio::async_read(
                        target_socket_, boost::asio::buffer(*reply),
                        boost::asio::bind_executor(
                            strand_,
                            [this, self, reply](const boost::system::error_code& ec_read, std::size_t) {
                                if (is_closed_.load() || ec_read || (*reply)[0] != 0x05 || (*reply)[1] != 0x00) {
                                    TS_LOG_WARN("[ServerSession] Upstream SOCKS5 auth negotiation failed");
                                    close_on_strand(true);
                                    return;
                                }
                                send_upstream_socks5_connect();
                            }));
                }));
    }

    void send_upstream_socks5_connect() {
        auto req = std::make_shared<std::vector<uint8_t>>(build_socks5_connect_request(target_host_, target_port_));
        auto self = shared_from_this();
        boost::asio::async_write(
            target_socket_, boost::asio::buffer(*req),
            boost::asio::bind_executor(
                strand_,
                [this, self, req](const boost::system::error_code& ec, std::size_t) {
                    if (is_closed_.load() || ec) {
                        close_on_strand(true);
                        return;
                    }
                    auto hdr = std::make_shared<std::array<uint8_t, 4>>();
                    boost::asio::async_read(
                        target_socket_, boost::asio::buffer(*hdr),
                        boost::asio::bind_executor(
                            strand_,
                            [this, self, hdr](const boost::system::error_code& ec_hdr, std::size_t) {
                                if (is_closed_.load() || ec_hdr || (*hdr)[0] != 0x05 || (*hdr)[1] != 0x00) {
                                    TS_LOG_DEBUG("[ServerSession] Upstream SOCKS5 CONNECT rejected (rep="
                                                 << (ec_hdr ? -1 : static_cast<int>((*hdr)[1])) << ")");
                                    close_on_strand(true);
                                    return;
                                }
                                drain_upstream_socks5_bind_addr((*hdr)[3]);
                            }));
                }));
    }

    void drain_upstream_socks5_bind_addr(uint8_t atyp) {
        auto self = shared_from_this();
        if (atyp == 0x01 || atyp == 0x04) {
            const size_t rem = (atyp == 0x01) ? 6u : 18u;
            auto tail = std::make_shared<std::vector<uint8_t>>(rem);
            boost::asio::async_read(
                target_socket_, boost::asio::buffer(*tail),
                boost::asio::bind_executor(
                    strand_,
                    [this, self, tail](const boost::system::error_code& ec, std::size_t) {
                        if (is_closed_.load() || ec) {
                            close_on_strand(true);
                            return;
                        }
                        on_target_connected();
                    }));
        } else if (atyp == 0x03) {
            auto dom_len = std::make_shared<uint8_t>(0);
            boost::asio::async_read(
                target_socket_, boost::asio::buffer(dom_len.get(), 1),
                boost::asio::bind_executor(
                    strand_,
                    [this, self, dom_len](const boost::system::error_code& ec, std::size_t) {
                        if (is_closed_.load() || ec) {
                            close_on_strand(true);
                            return;
                        }
                        auto tail = std::make_shared<std::vector<uint8_t>>(static_cast<size_t>(*dom_len) + 2);
                        boost::asio::async_read(
                            target_socket_, boost::asio::buffer(*tail),
                            boost::asio::bind_executor(
                                strand_,
                                [this, self, tail](const boost::system::error_code& ec_tail, std::size_t) {
                                    if (is_closed_.load() || ec_tail) {
                                        close_on_strand(true);
                                        return;
                                    }
                                    on_target_connected();
                                }));
                    }));
        } else {
            close_on_strand(true);
        }
    }

    void on_target_connected() {
        if (is_closed_.load()) return;

        boost::system::error_code opt_ec;
        target_socket_.set_option(tcp::no_delay(true), opt_ec);

        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            if (is_closed_.load()) return;
            is_connected_ = true;
        }

        mux_->send_frame_reliably(stream_id_, CMD_CONNECT_OK, {}, client_endpoint_);
        write_pending_data();
        start_target_read();
    }

    void write_pending_data() {
        std::shared_ptr<std::vector<uint8_t>> first_chunk;
        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            while (!pending_queue_.empty()) {
                write_queue_.push(std::move(pending_queue_.front()));
                pending_queue_.pop();
            }
            if (!is_writing_ && !write_queue_.empty()) {
                is_writing_ = true;
                first_chunk = std::make_shared<std::vector<uint8_t>>(std::move(write_queue_.front()));
                write_queue_.pop();
            }
        }
        if (first_chunk) {
            do_write(std::move(first_chunk));
        }
    }

    void do_write(std::shared_ptr<std::vector<uint8_t>> data_ptr) {
        if (is_closed_.load()) {
            std::lock_guard<std::mutex> lock(state_mutex_);
            is_writing_ = false;
            return;
        }

        auto self = shared_from_this();
        boost::asio::async_write(
            target_socket_, boost::asio::buffer(*data_ptr),
            boost::asio::bind_executor(
                strand_,
                [this, self, data_ptr](const boost::system::error_code& ec, std::size_t) {
                    if (ec) {
                        {
                            std::lock_guard<std::mutex> lock(state_mutex_);
                            is_writing_ = false;
                        }
                        close_on_strand(true);
                        return;
                    }

                    std::shared_ptr<std::vector<uint8_t>> next_chunk;
                    bool finish_close = false;
                    {
                        std::lock_guard<std::mutex> lock(state_mutex_);
                        if (!is_closed_.load() && !write_queue_.empty()) {
                            next_chunk = std::make_shared<std::vector<uint8_t>>(std::move(write_queue_.front()));
                            write_queue_.pop();
                        } else {
                            is_writing_ = false;
                            if (close_after_write_) {
                                finish_close = true;
                            }
                        }
                    }

                    if (next_chunk) {
                        do_write(std::move(next_chunk));
                    } else if (finish_close) {
                        close_on_strand(false);
                    }
                }));
    }

    void start_target_read() {
        if (is_closed_.load()) return;

        if (mux_ && mux_->get_pending_frames(stream_id_, client_endpoint_) > kBackpressureHighWaterFrames) {
            auto self = shared_from_this();
            backpressure_timer_.expires_after(std::chrono::milliseconds(5));
            backpressure_timer_.async_wait(boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec) {
                    if (!ec && !is_closed_.load()) {
                        start_target_read();
                    }
                }));
            return;
        }

        auto self = shared_from_this();
        target_socket_.async_read_some(
            boost::asio::buffer(read_buffer_),
            boost::asio::bind_executor(
                strand_,
                [this, self](const boost::system::error_code& ec, std::size_t length) {
                    if (is_closed_.load()) return;
                    if (!ec && length > 0) {
                        for (size_t off = 0; off < length; off += kMaxTcpFrameChunkBytes) {
                            const size_t chunk_len = std::min(kMaxTcpFrameChunkBytes, length - off);
                            std::vector<uint8_t> payload(
                                read_buffer_.begin() + off,
                                read_buffer_.begin() + off + chunk_len);
                            mux_->send_frame_reliably(stream_id_, CMD_DATA, std::move(payload), client_endpoint_);
                        }
                        start_target_read();
                    } else {
                        close_on_strand(true);
                    }
                }));
    }

    void send_udp_to_endpoint(const udp::endpoint& target_ep, std::vector<uint8_t> data) {
        const bool is_v4 = target_ep.address().is_v4();
        UdpChannel& channel = is_v4 ? udp_v4_ : udp_v6_;

        if (!channel.sock.is_open()) {
            boost::system::error_code ec;
            channel.sock.open(target_ep.protocol(), ec);
            if (!ec) {
                channel.sock.bind(udp::endpoint(target_ep.protocol(), 0), ec);
            }
            if (ec) {
                TS_LOG_WARN("[ServerSession] Failed to open UDP relay socket: " << ec.message());
                return;
            }
            if (!channel.reading) {
                channel.recv_buf.resize(kMaxUdpDatagramBytes);
                channel.reading = true;
                start_udp_read(is_v4);
            }
        }

        auto buf = std::make_shared<std::vector<uint8_t>>(std::move(data));
        auto self = shared_from_this();
        channel.sock.async_send_to(
            boost::asio::buffer(*buf), target_ep,
            boost::asio::bind_executor(
                strand_,
                [self, buf](const boost::system::error_code&, std::size_t) {}));
    }

    void start_udp_read(bool is_v4) {
        if (is_closed_.load()) return;
        UdpChannel& channel = is_v4 ? udp_v4_ : udp_v6_;
        if (!channel.sock.is_open()) {
            channel.reading = false;
            return;
        }

        auto self = shared_from_this();
        channel.sock.async_receive_from(
            boost::asio::buffer(channel.recv_buf), channel.sender_ep,
            boost::asio::bind_executor(
                strand_,
                [this, self, is_v4](const boost::system::error_code& ec, std::size_t bytes_transferred) {
                    UdpChannel& ch = is_v4 ? udp_v4_ : udp_v6_;
                    if (is_closed_.load() || ec) {
                        ch.reading = false;
                        return;
                    }

                    const std::string src_ip = ch.sender_ep.address().to_string();
                    const uint16_t src_port = ch.sender_ep.port();
                    const size_t framed_len = 1 + src_ip.size() + 2 + bytes_transferred;
                    if (src_ip.size() <= 255 && framed_len <= kMaxUdpDatagramBytes) {
                        std::vector<uint8_t> reply = pack_udp_reply_payload(
                            src_ip, src_port, ch.recv_buf.data(), bytes_transferred);
                        mux_->send_frame_reliably(stream_id_, CMD_UDP_DATA, std::move(reply), client_endpoint_);
                    } else {
                        TS_LOG_WARN("[ServerSession] Dropping oversized UDP reply (" << framed_len << " bytes)");
                    }

                    start_udp_read(is_v4);
                }));
    }

    void close_on_strand(bool notify_remote) {
        bool expected = false;
        if (!is_closed_.compare_exchange_strong(expected, true)) return;

        if (on_unregister_) {
            on_unregister_(session_key_, this);
        }

        try { backpressure_timer_.cancel(); } catch (...) {}
        try { resolver_.cancel(); } catch (...) {}
        try { udp_resolver_.cancel(); } catch (...) {}

        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            while (!pending_queue_.empty()) pending_queue_.pop();
            while (!write_queue_.empty()) write_queue_.pop();
            is_writing_ = false;
            close_after_write_ = false;
        }

        boost::system::error_code ec;
        if (target_socket_.is_open()) {
            target_socket_.shutdown(tcp::socket::shutdown_both, ec);
            target_socket_.close(ec);
        }
        if (udp_v4_.sock.is_open()) {
            udp_v4_.sock.close(ec);
        }
        if (udp_v6_.sock.is_open()) {
            udp_v6_.sock.close(ec);
        }

        if (mux_) {
            if (notify_remote) {
                std::weak_ptr<ReliableMux> weak_mux = mux_;
                const uint32_t sid = stream_id_;
                const udp::endpoint peer = client_endpoint_;
                mux_->send_frame_reliably(
                    sid, CMD_CLOSE, {}, peer,
                    [weak_mux, sid, peer](bool) {
                        if (auto m = weak_mux.lock()) {
                            m->close_stream_locally(sid, peer);
                        }
                    });
            } else {
                mux_->close_stream_locally(stream_id_, client_endpoint_);
            }
        }
    }

    SessionStrand strand_;
    uint32_t stream_id_;
    std::string session_key_;
    std::shared_ptr<ReliableMux> mux_;
    udp::endpoint client_endpoint_;
    TSPConfig config_;
    std::function<void(const std::string&, const ServerSession*)> on_unregister_;

    tcp::socket target_socket_;
    tcp::resolver resolver_;
    udp::resolver udp_resolver_;
    boost::asio::steady_timer backpressure_timer_;

    std::string target_host_;
    uint16_t target_port_ = 0;

    std::mutex state_mutex_;
    bool is_connected_ = false;
    bool is_writing_ = false;
    bool close_after_write_ = false;
    std::atomic<bool> is_closed_{false};

    std::queue<std::vector<uint8_t>> pending_queue_;
    std::queue<std::vector<uint8_t>> write_queue_;
    std::array<uint8_t, 4096> read_buffer_{};

    UdpChannel udp_v4_;
    UdpChannel udp_v6_;
};

std::string ServerEngine::make_session_key(const udp::endpoint& sender, uint32_t stream_id) {
    return sender.address().to_string() + ":" + std::to_string(sender.port()) + "#" + std::to_string(stream_id);
}

ServerEngine::ServerEngine(boost::asio::io_context& io_context, const TSPConfig& config)
    : io_context_(io_context),
      config_(config),
      registry_(std::make_shared<SessionRegistry>()) {

    boost::system::error_code bind_error;
    const auto bind_address = boost::asio::ip::make_address_v4(config_.listen_ip, bind_error);
    if (bind_error) {
        throw std::invalid_argument("Invalid IPv4 server listen address: " + config_.listen_ip);
    }
    mux_ = std::make_shared<ReliableMux>(io_context_, config_.listen_port, config_.key,
                                         MuxRole::SERVER, bind_address);
    if (!config_.short_id.empty() || !config_.reality_dest.empty()) {
        mux_->set_reality_config(config_.short_id, config_.reality_dest);
    }

    std::weak_ptr<SessionRegistry> weak_reg = registry_;
    std::weak_ptr<ReliableMux> weak_mux = mux_;
    TSPConfig cfg_copy = config_;
    boost::asio::io_context* io_ptr = &io_context_;

    mux_->set_on_receive_callback(
        [weak_reg, weak_mux, cfg_copy, io_ptr](
            uint32_t stream_id,
            uint8_t command,
            std::vector<uint8_t> payload,
            const udp::endpoint& sender) {
            auto reg = weak_reg.lock();
            auto mux = weak_mux.lock();
            if (!reg || !mux) return;

            const std::string key = make_session_key(sender, stream_id);

            auto make_unregister_cb = [weak_reg]() {
                return [weak_reg](const std::string& skey, const ServerSession* expected) {
                    auto r = weak_reg.lock();
                    if (!r) return;
                    std::lock_guard<std::mutex> lock(r->mutex);
                    auto it = r->sessions.find(skey);
                    if (it != r->sessions.end() && it->second.get() == expected) {
                        r->sessions.erase(it);
                    }
                };
            };

            if (command == CMD_CONNECT) {
                std::string host;
                uint16_t port = 0;
                size_t data_offset = 0;
                if (!unpack_target_frame_payload(payload, host, port, data_offset) || port == 0) {
                    mux->send_frame_reliably(stream_id, CMD_CLOSE, {}, sender);
                    return;
                }

                auto session = std::make_shared<ServerSession>(
                    *io_ptr,
                    stream_id,
                    key,
                    mux,
                    sender,
                    cfg_copy,
                    make_unregister_cb());

                std::shared_ptr<ServerSession> replaced;
                bool active = false;
                {
                    std::lock_guard<std::mutex> lock(reg->mutex);
                    if (!reg->stopped) {
                        auto it = reg->sessions.find(key);
                        if (it != reg->sessions.end()) {
                            replaced = std::move(it->second);
                        }
                        reg->sessions[key] = session;
                        active = true;
                    }
                }
                if (replaced) {
                    replaced->request_close(false);
                }
                if (active) {
                    session->connect_to_target(host, port);
                } else {
                    session->request_close(false);
                }
            } else if (command == CMD_DATA) {
                std::shared_ptr<ServerSession> session;
                {
                    std::lock_guard<std::mutex> lock(reg->mutex);
                    auto it = reg->sessions.find(key);
                    if (it != reg->sessions.end()) {
                        session = it->second;
                    }
                }
                if (session) {
                    session->write_to_target(std::move(payload));
                }
            } else if (command == CMD_UDP_DATA) {
                std::shared_ptr<ServerSession> session;
                {
                    std::lock_guard<std::mutex> lock(reg->mutex);
                    if (reg->stopped) return;
                    auto it = reg->sessions.find(key);
                    if (it != reg->sessions.end()) {
                        session = it->second;
                    } else {
                        session = std::make_shared<ServerSession>(
                            *io_ptr,
                            stream_id,
                            key,
                            mux,
                            sender,
                            cfg_copy,
                            make_unregister_cb());
                        reg->sessions[key] = session;
                    }
                }
                if (session) {
                    session->handle_udp_data(std::move(payload));
                }
            } else if (command == CMD_CLOSE) {
                std::shared_ptr<ServerSession> session;
                {
                    std::lock_guard<std::mutex> lock(reg->mutex);
                    auto it = reg->sessions.find(key);
                    if (it != reg->sessions.end()) {
                        session = it->second;
                    }
                }
                if (session) {
                    session->handle_remote_close();
                }
            }
        });
}

ServerEngine::~ServerEngine() {
    stop();
}

void ServerEngine::start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) return;

    mux_->start();
    TS_LOG_INFO("[ServerEngine] Listening on UDP port " << get_listen_port());
}

void ServerEngine::stop() {
    running_.store(false);

    std::vector<std::shared_ptr<ServerSession>> to_close;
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

uint16_t ServerEngine::get_listen_port() const {
    return mux_ ? mux_->get_local_port() : 0;
}
