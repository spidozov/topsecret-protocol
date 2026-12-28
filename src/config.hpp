#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include "ts_logger.hpp"

struct TSPConfig {
    std::string mode = "client";                          // "client" or "server"
    std::string listen_ip = "127.0.0.1";                  // Local bind IP
    uint16_t listen_port = 1080;                          // Local bind Port
    std::string remote_ip = "127.0.0.1";                  // Target TSP server IP (client mode)
    uint16_t remote_port = 4433;                          // Target TSP server Port (client mode)
    std::string upstream_socks_ip = "127.0.0.1";          // Optional upstream SOCKS5 proxy IP (server mode)
    uint16_t upstream_socks_port = 0;                     // Optional upstream SOCKS5 proxy Port (0 = disabled)
    std::string key = "default_secret_key";               // Pre-shared ChaCha20/DTLS key
    std::string profile = "global";                       // Obfuscation profile
    std::string routing_mode = "tunnel-all";              // "tunnel-all", "bypass-ru", "direct"
    bool bypass_ru = false;                               // Bypass RU IPs/domains
    bool allow_private_targets = false;                   // Allow private/loopback targets on server
    std::string reality_dest = "stun.l.google.com:19302"; // Reality fallback STUN destination
    std::string short_id = "0102030405060708";            // Reality ShortID hex string
    std::string ru_ips_path = "ru_ips.json";              // Path to RU IP ranges JSON
    std::string log_level = "info";                       // "debug", "info", "warn", "error"
    size_t threads = 4;                                   // Worker threads for Boost.Asio io_context
    bool show_help = false;

    static std::string normalize_profile(const std::string& p);
    static TSPConfig parse_args(int argc, char* argv[]);
    static TSPConfig load_from_json(const std::string& filepath);
    void print_summary() const;
};
