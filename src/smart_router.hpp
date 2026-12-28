#pragma once

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOGDI
#define NOGDI
#endif
#endif

#include <boost/asio.hpp>
#include <cstddef>
#include <cstdint>
#include <shared_mutex>
#include <string>
#include <utility>
#include <vector>

/**
 * @brief Thread-safe GeoIP/domain router and SSRF address validator.
 */
class SmartRouter {
public:
    static SmartRouter& instance();

    /**
     * @brief Loads and merges RU IPv4 intervals from a JSON array of [start, end] pairs.
     */
    bool load_ru_ips(const std::string& path);

    /**
     * @brief Returns the number of merged IPv4 ranges currently loaded.
     */
    size_t range_count() const;

    /**
     * @brief Checks whether a host-order IPv4 address belongs to any loaded RU range.
     */
    bool is_ru_ip(uint32_t ipv4_host_order) const;

    /**
     * @brief Parses an IP string and checks whether it belongs to any loaded RU range.
     */
    bool is_ru_ip(const std::string& ip_str) const;

    /**
     * @brief Checks whether a hostname matches RU TLDs or whitelisted RU domains.
     */
    bool is_ru_domain(const std::string& host) const;

    /**
     * @brief Determines whether traffic to host_or_ip should bypass the tunnel.
     */
    bool should_bypass(const std::string& host_or_ip,
                       const std::string& routing_mode,
                       bool bypass_ru_flag) const;

    /**
     * @brief Returns true if addr is loopback, private, link-local, unspecified, CGNAT, or multicast.
     */
    static bool is_private_or_loopback(const boost::asio::ip::address& addr);

private:
    SmartRouter() = default;
    ~SmartRouter() = default;
    SmartRouter(const SmartRouter&) = delete;
    SmartRouter& operator=(const SmartRouter&) = delete;

    mutable std::shared_mutex mutex_;
    std::vector<std::pair<uint32_t, uint32_t>> ranges_;
};
