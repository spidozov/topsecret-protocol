#include "smart_router.hpp"
#include "ts_logger.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <fstream>
#include <mutex>

namespace {

uint32_t ipv4_to_host_u32(const boost::asio::ip::address_v4& v4) {
    const auto b = v4.to_bytes();
    return (static_cast<uint32_t>(b[0]) << 24) |
           (static_cast<uint32_t>(b[1]) << 16) |
           (static_cast<uint32_t>(b[2]) << 8) |
           static_cast<uint32_t>(b[3]);
}

boost::asio::ip::address_v4 extract_v4_mapped(const boost::asio::ip::address_v6& v6) {
    const auto b = v6.to_bytes();
    const boost::asio::ip::address_v4::bytes_type b4 = {b[12], b[13], b[14], b[15]};
    return boost::asio::ip::address_v4(b4);
}

std::string to_lower_ascii(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

bool ends_with_domain_label(const std::string& host, const char* domain) {
    const std::string dom(domain);
    if (host.size() == dom.size()) {
        return host == dom;
    }
    if (host.size() > dom.size()) {
        const size_t pos = host.size() - dom.size();
        return host[pos - 1] == '.' && host.compare(pos, dom.size(), dom) == 0;
    }
    return false;
}

bool ends_with_suffix(const std::string& host, const char* suffix) {
    const std::string suf(suffix);
    if (host.size() <= suf.size()) {
        return false;
    }
    return host.compare(host.size() - suf.size(), suf.size(), suf) == 0;
}

} // namespace

SmartRouter& SmartRouter::instance() {
    static SmartRouter router;
    return router;
}

bool SmartRouter::load_ru_ips(const std::string& path) {
    std::vector<std::string> candidates;
    if (!path.empty()) {
        candidates.push_back(path);
    }
    const std::array<const char*, 4> fallbacks = {
        "ru_ips.json",
        "./ru_ips.json",
        "../ru_ips.json",
        "../../ru_ips.json"
    };
    for (const char* fb : fallbacks) {
        if (std::find(candidates.begin(), candidates.end(), fb) == candidates.end()) {
            candidates.emplace_back(fb);
        }
    }

    std::ifstream file;
    std::string opened_path;
    for (const auto& candidate : candidates) {
        file.open(candidate, std::ios::binary);
        if (file.is_open()) {
            opened_path = candidate;
            break;
        }
        file.clear();
    }

    if (!file.is_open()) {
        TS_LOG_WARN("[SmartRouter] Failed to open RU IP list (tried '" << path << "' and fallbacks).");
        return false;
    }

    std::vector<std::pair<uint32_t, uint32_t>> parsed;
    constexpr size_t kBufSize = 65536;
    std::vector<char> buf(kBufSize);

    int depth = 0;
    bool saw_outer_open = false;
    bool in_num = false;
    bool overflow = false;
    bool invalid_pair = false;
    uint64_t cur_val = 0;
    uint32_t pair_vals[2] = {0, 0};
    int num_count = 0;

    auto flush_num = [&]() {
        if (!in_num) {
            return;
        }
        if (overflow) {
            invalid_pair = true;
        } else if (num_count < 2) {
            pair_vals[num_count] = static_cast<uint32_t>(cur_val);
        }
        ++num_count;
        in_num = false;
        cur_val = 0;
        overflow = false;
    };

    while (file) {
        file.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize n = file.gcount();
        for (std::streamsize i = 0; i < n; ++i) {
            const unsigned char uc = static_cast<unsigned char>(buf[i]);
            if (uc >= '0' && uc <= '9') {
                if (depth == 2) {
                    in_num = true;
                    if (!overflow) {
                        cur_val = cur_val * 10ULL + static_cast<uint64_t>(uc - '0');
                        if (cur_val > 0xFFFFFFFFULL) {
                            overflow = true;
                        }
                    }
                }
                continue;
            }

            flush_num();

            if (uc == '[') {
                ++depth;
                if (depth == 1) {
                    saw_outer_open = true;
                } else if (depth == 2) {
                    num_count = 0;
                    invalid_pair = false;
                    cur_val = 0;
                    in_num = false;
                    overflow = false;
                }
            } else if (uc == ']') {
                if (depth == 2) {
                    if (!invalid_pair && num_count == 2 && pair_vals[0] <= pair_vals[1]) {
                        parsed.emplace_back(pair_vals[0], pair_vals[1]);
                    }
                    num_count = 0;
                    invalid_pair = false;
                }
                if (depth > 0) {
                    --depth;
                } else {
                    TS_LOG_WARN("[SmartRouter] Malformed brackets in RU IP file: " << opened_path);
                    return false;
                }
            } else if (uc == '-') {
                if (depth == 2) {
                    invalid_pair = true;
                }
            }
        }
    }

    if (!saw_outer_open || depth != 0) {
        TS_LOG_WARN("[SmartRouter] Invalid or truncated RU IP JSON file: " << opened_path);
        return false;
    }

    std::sort(parsed.begin(), parsed.end());
    std::vector<std::pair<uint32_t, uint32_t>> merged;
    merged.reserve(parsed.size());
    for (const auto& interval : parsed) {
        if (merged.empty() || interval.first > merged.back().second) {
            merged.push_back(interval);
        } else if (interval.second > merged.back().second) {
            merged.back().second = interval.second;
        }
    }

    {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        ranges_ = std::move(merged);
    }

    TS_LOG_INFO("[SmartRouter] Loaded " << range_count() << " RU IP ranges from " << opened_path);
    return true;
}

size_t SmartRouter::range_count() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return ranges_.size();
}

bool SmartRouter::is_ru_ip(uint32_t ipv4_host_order) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    if (ranges_.empty()) {
        return false;
    }

    auto it = std::upper_bound(
        ranges_.begin(),
        ranges_.end(),
        ipv4_host_order,
        [](uint32_t ip, const std::pair<uint32_t, uint32_t>& range) {
            return ip < range.first;
        }
    );

    if (it == ranges_.begin()) {
        return false;
    }
    --it;
    return ipv4_host_order <= it->second;
}

bool SmartRouter::is_ru_ip(const std::string& ip_str) const {
    boost::system::error_code ec;
    const boost::asio::ip::address addr = boost::asio::ip::make_address(ip_str, ec);
    if (ec) {
        return false;
    }
    if (addr.is_v4()) {
        return is_ru_ip(ipv4_to_host_u32(addr.to_v4()));
    }
    if (addr.is_v6() && addr.to_v6().is_v4_mapped()) {
        return is_ru_ip(ipv4_to_host_u32(extract_v4_mapped(addr.to_v6())));
    }
    return false;
}

bool SmartRouter::is_ru_domain(const std::string& host) const {
    if (host.empty()) {
        return false;
    }

    std::string lower = to_lower_ascii(host);
    while (!lower.empty() && lower.back() == '.') {
        lower.pop_back();
    }
    if (lower.empty()) {
        return false;
    }

    static constexpr std::array<const char*, 3> kRuSuffixes = {
        ".ru",
        ".su",
        ".xn--p1ai"
    };
    for (const char* suf : kRuSuffixes) {
        if (ends_with_suffix(lower, suf)) {
            return true;
        }
    }

    static constexpr std::array<const char*, 12> kRuWhitelist = {
        "yandex.ru",
        "yandex.net",
        "ya.ru",
        "sber.ru",
        "sberbank.ru",
        "mts-link.ru",
        "mts.ru",
        "kontur.ru",
        "express.ms",
        "vk.com",
        "mail.ru",
        "gosuslugi.ru"
    };
    for (const char* dom : kRuWhitelist) {
        if (ends_with_domain_label(lower, dom)) {
            return true;
        }
    }

    return false;
}

bool SmartRouter::should_bypass(const std::string& host_or_ip,
                                const std::string& routing_mode,
                                bool bypass_ru_flag) const {
    if (routing_mode == "direct") {
        return true;
    }
    if (!bypass_ru_flag && routing_mode != "bypass-ru") {
        return false;
    }
    if (host_or_ip.empty()) {
        return false;
    }

    std::string candidate = host_or_ip;
    if (candidate.size() >= 2 && candidate.front() == '[' && candidate.back() == ']') {
        candidate = candidate.substr(1, candidate.size() - 2);
    }

    boost::system::error_code ec;
    const boost::asio::ip::address addr = boost::asio::ip::make_address(candidate, ec);
    if (!ec) {
        if (addr.is_v4()) {
            return is_ru_ip(ipv4_to_host_u32(addr.to_v4()));
        }
        if (addr.is_v6() && addr.to_v6().is_v4_mapped()) {
            return is_ru_ip(ipv4_to_host_u32(extract_v4_mapped(addr.to_v6())));
        }
        return false;
    }

    return is_ru_domain(host_or_ip);
}

bool SmartRouter::is_private_or_loopback(const boost::asio::ip::address& addr) {
    if (addr.is_v4()) {
        const uint32_t ip = ipv4_to_host_u32(addr.to_v4());
        if ((ip & 0xFF000000u) == 0x7F000000u) return true; // 127.0.0.0/8
        if ((ip & 0xFF000000u) == 0x0A000000u) return true; // 10.0.0.0/8
        if ((ip & 0xFFF00000u) == 0xAC100000u) return true; // 172.16.0.0/12
        if ((ip & 0xFFFF0000u) == 0xC0A80000u) return true; // 192.168.0.0/16
        if ((ip & 0xFFFF0000u) == 0xA9FE0000u) return true; // 169.254.0.0/16
        if ((ip & 0xFF000000u) == 0x00000000u) return true; // 0.0.0.0/8
        if ((ip & 0xFFC00000u) == 0x64400000u) return true; // 100.64.0.0/10
        if ((ip & 0xF0000000u) == 0xE0000000u) return true; // 224.0.0.0/4 (multicast)
        return false;
    }

    if (addr.is_v6()) {
        const auto v6 = addr.to_v6();
        if (v6.is_loopback() || v6.is_unspecified() || v6.is_link_local() || v6.is_multicast()) {
            return true;
        }
        const auto b = v6.to_bytes();
        // fc00::/7 unique local IPv6
        if ((b[0] & 0xFE) == 0xFC) {
            return true;
        }
        if (v6.is_v4_mapped()) {
            return is_private_or_loopback(extract_v4_mapped(v6));
        }
        return false;
    }

    return false;
}
