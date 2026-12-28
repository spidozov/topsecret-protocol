#pragma once

#include "ts_core.hpp"
#include "config.hpp"
#include <boost/asio.hpp>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <unordered_map>

class ClientSession;

/**
 * @brief Local SOCKS5 listener and session manager routing traffic through ReliableMux or direct bypass.
 */
class ClientEngine {
public:
    ClientEngine(boost::asio::io_context& io_context, const TSPConfig& config);
    ~ClientEngine();

    void start();
    void stop();

    uint16_t get_listen_port() const;

private:
    struct SessionRegistry {
        std::mutex mutex;
        std::unordered_map<uint32_t, std::shared_ptr<ClientSession>> sessions;
        bool stopped = false;
    };

    uint32_t allocate_stream_id();
    void start_accept();
    void start_stats_timer();

    boost::asio::io_context& io_context_;
    TSPConfig config_;
    boost::asio::ip::tcp::acceptor acceptor_;
    std::shared_ptr<ReliableMux> mux_;
    boost::asio::ip::udp::endpoint server_endpoint_;
    bool has_server_endpoint_ = false;
    boost::asio::steady_timer stats_timer_;
    std::atomic<bool> running_{false};
    std::atomic<uint32_t> next_stream_id_{1000};
    std::shared_ptr<SessionRegistry> registry_;
};
