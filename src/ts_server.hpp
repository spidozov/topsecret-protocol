#pragma once

#include "ts_core.hpp"
#include "config.hpp"
#include <boost/asio.hpp>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

class ServerSession;

/**
 * @brief Server-side tunnel multiplexer dispatching per-client streams to TCP targets or UDP relays.
 */
class ServerEngine {
public:
    ServerEngine(boost::asio::io_context& io_context, const TSPConfig& config);
    ~ServerEngine();

    void start();
    void stop();

    uint16_t get_listen_port() const;

private:
    struct SessionRegistry {
        std::mutex mutex;
        std::unordered_map<std::string, std::shared_ptr<ServerSession>> sessions;
        bool stopped = false;
    };

    static std::string make_session_key(const boost::asio::ip::udp::endpoint& sender, uint32_t stream_id);

    boost::asio::io_context& io_context_;
    TSPConfig config_;
    std::shared_ptr<ReliableMux> mux_;
    std::shared_ptr<SessionRegistry> registry_;
    std::atomic<bool> running_{false};
};
