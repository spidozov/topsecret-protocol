#include "config.hpp"

#include <boost/json/src.hpp>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <fstream>
#include <iostream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace {

std::string trim_and_lower(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    std::string out;
    out.reserve(end - start);
    for (size_t i = start; i < end; ++i) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i]))));
    }
    return out;
}

bool is_uint_string(const std::string& s) {
    if (s.empty()) {
        return false;
    }
    for (unsigned char c : s) {
        if (!std::isdigit(c)) {
            return false;
        }
    }
    return true;
}

template <typename UInt>
UInt parse_unsigned(const std::string& text, const std::string& field) {
    UInt value = 0;
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    if (result.ec != std::errc{} || result.ptr != end) {
        throw std::invalid_argument("Invalid " + field + ": expected an integer between 0 and "
                                    + std::to_string(std::numeric_limits<UInt>::max()));
    }
    return value;
}

size_t parse_threads(const std::string& text, const std::string& field) {
    return std::max(size_t{1}, parse_unsigned<size_t>(text, field));
}

bool parse_bool_val(const std::string& s, const std::string& field) {
    const std::string low = trim_and_lower(s);
    if (low == "true" || low == "1" || low == "yes") {
        return true;
    }
    if (low == "false" || low == "0" || low == "no") {
        return false;
    }
    throw std::invalid_argument("Invalid " + field + ": expected true or false");
}

void validate_mode(const std::string& mode) {
    if (mode != "client" && mode != "server") {
        throw std::invalid_argument("Invalid mode: expected client or server");
    }
}

bool is_known_profile_or_alias(const std::string& raw) {
    const std::string low = trim_and_lower(raw);
    static const char* const kKnown[] = {
        "yandex", "yandex_telemost",
        "sber", "salute_jazz",
        "mts", "mts_link",
        "kontur", "kontur_talk",
        "teams", "ms_teams",
        "meet", "google_meet",
        "jitsi", "jitsi_meet",
        "express", "discord", "zoom", "global"
    };
    for (const char* name : kKnown) {
        if (low == name) {
            return true;
        }
    }
    return false;
}

void parse_host_port(const std::string& val,
                     std::string& host,
                     uint16_t& port,
                     bool& host_explicit,
                     bool allow_port_only,
                     const std::string& field) {
    if (val.empty()) {
        throw std::invalid_argument("Missing value for " + field);
    }

    if (val.front() == '[') {
        size_t close_pos = val.find(']');
        if (close_pos == std::string::npos || close_pos == 1 ||
            (close_pos + 1 < val.size() && val[close_pos + 1] != ':')) {
            throw std::invalid_argument("Invalid address for " + field);
        }
        host = val.substr(1, close_pos - 1);
        host_explicit = true;
        if (close_pos + 1 < val.size()) {
            port = parse_unsigned<uint16_t>(val.substr(close_pos + 2), field + " port");
        }
        return;
    }

    size_t colon_count = static_cast<size_t>(std::count(val.begin(), val.end(), ':'));
    if (colon_count == 0) {
        if (allow_port_only && is_uint_string(val)) {
            port = parse_unsigned<uint16_t>(val, field + " port");
        } else {
            host = val;
            host_explicit = true;
        }
    } else if (colon_count == 1) {
        size_t pos = val.find(':');
        std::string h = val.substr(0, pos);
        std::string p = val.substr(pos + 1);
        if (!h.empty()) {
            host = h;
            host_explicit = true;
        }
        port = parse_unsigned<uint16_t>(p, field + " port");
    } else {
        // Bare IPv6 literal without brackets
        host = val;
        host_explicit = true;
    }
}

std::string_view next_option_value(int argc, char* argv[], int& index, std::string_view flag) {
    if (index + 1 < argc) {
        const std::string_view next = argv[index + 1];
        // Allow negative numbers here so the numeric validator can report the bad value.
        if (next.empty() || next.front() != '-' || next == "-" ||
            (next.size() > 1 && std::isdigit(static_cast<unsigned char>(next[1])))) {
            ++index;
            return next;
        }
    }
    throw std::invalid_argument("Missing value for " + std::string(flag));
}

} // namespace

std::string TSPConfig::normalize_profile(const std::string& p) {
    const std::string low = trim_and_lower(p);
    if (low.empty()) {
        return "global";
    }
    if (low == "yandex") return "yandex_telemost";
    if (low == "sber") return "salute_jazz";
    if (low == "mts") return "mts_link";
    if (low == "kontur") return "kontur_talk";
    if (low == "teams") return "ms_teams";
    if (low == "meet") return "google_meet";
    if (low == "jitsi") return "jitsi_meet";
    return low;
}

TSPConfig TSPConfig::parse_args(int argc, char* argv[]) {
    TSPConfig config;

    // Positional compatibility modes:
    // - argc == 7 (vpn-pc-client): <socks_port> <server_ip> <server_port> <key> <routing_mode> <profile>
    // - argc == 6 (legacy client): <socks_port> <server_ip> <server_port> <key> <routing_mode>
    // - argc == 5 (TS-UI/3X-UI server): <server_port> <socks_port> <key> <profile>
    // - argc == 4 (legacy server): <server_port> <key> <profile>
    if (argc >= 4 && argc <= 7 && argv[1] != nullptr && is_uint_string(argv[1])) {
        if (argc == 7) {
            config.mode = "client";
            config.listen_ip = "127.0.0.1";
            config.listen_port = parse_unsigned<uint16_t>(argv[1], "listen port");
            config.remote_ip = argv[2];
            config.remote_port = parse_unsigned<uint16_t>(argv[3], "remote port");
            config.key = argv[4];
            config.routing_mode = argv[5];
            config.bypass_ru = (config.routing_mode == "bypass-ru");
            config.profile = normalize_profile(argv[6]);
            return config;
        }
        if (argc == 6) {
            config.mode = "client";
            config.listen_ip = "127.0.0.1";
            config.listen_port = parse_unsigned<uint16_t>(argv[1], "listen port");
            config.remote_ip = argv[2];
            config.remote_port = parse_unsigned<uint16_t>(argv[3], "remote port");
            config.key = argv[4];
            const std::string arg5 = argv[5];
            if (arg5 == "bypass-ru" || arg5 == "tunnel-all" || arg5 == "direct") {
                config.routing_mode = arg5;
                config.bypass_ru = (arg5 == "bypass-ru");
            } else if (is_known_profile_or_alias(arg5)) {
                config.profile = normalize_profile(arg5);
            } else {
                config.routing_mode = arg5;
                config.bypass_ru = false;
            }
            return config;
        }
        if (argc == 5) {
            if (!is_uint_string(argv[2]) && is_uint_string(argv[3])) {
                // Fallback 4-arg client invocation: <socks_port> <server_ip> <server_port> <key>
                config.mode = "client";
                config.listen_ip = "127.0.0.1";
                config.listen_port = parse_unsigned<uint16_t>(argv[1], "listen port");
                config.remote_ip = argv[2];
                config.remote_port = parse_unsigned<uint16_t>(argv[3], "remote port");
                config.key = argv[4];
            } else {
                // TS-UI / 3X-UI server invocation: <ServerPort> <SocksPort> <SecretKey> <ObfuscationProfile>
                config.mode = "server";
                config.listen_ip = "0.0.0.0";
                config.listen_port = parse_unsigned<uint16_t>(argv[1], "listen port");
                config.upstream_socks_port = parse_unsigned<uint16_t>(argv[2], "upstream SOCKS port");
                config.key = argv[3];
                config.profile = normalize_profile(argv[4]);
            }
            return config;
        }
        // argc == 4: legacy server invocation: <ServerPort> <SecretKey> <ObfuscationProfile>
        config.mode = "server";
        config.listen_ip = "0.0.0.0";
        config.listen_port = parse_unsigned<uint16_t>(argv[1], "listen port");
        config.key = argv[2];
        config.profile = normalize_profile(argv[3]);
        return config;
    }

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            config.show_help = true;
            return config;
        }
    }

    bool loaded_from_json = false;
    bool listen_ip_explicit = false;

    // Pass 1: load -c / --config first so CLI flags can override JSON settings
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        std::string_view path;
        if (arg == "-c" || arg == "--config") {
            path = next_option_value(argc, argv, i, arg);
        } else if (arg.rfind("--config=", 0) == 0) {
            path = arg.substr(9);
        } else {
            continue;
        }
        if (path.empty()) {
            throw std::invalid_argument("Missing value for --config");
        }
        config = load_from_json(std::string(path));
        loaded_from_json = true;
    }

    // Pass 2: parse CLI flags
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        const auto eq_pos = arg.rfind("--", 0) == 0 ? arg.find('=') : std::string_view::npos;
        const bool has_eq = eq_pos != std::string_view::npos;
        const std::string flag(arg.substr(0, eq_pos));
        const auto value = [&]() {
            return std::string(has_eq ? arg.substr(eq_pos + 1) : next_option_value(argc, argv, i, flag));
        };

        if (flag == "-c" || flag == "--config") {
            (void)value();
        } else if (flag == "-m" || flag == "--mode") {
            config.mode = value();
            validate_mode(config.mode);
        } else if (flag == "-l" || flag == "--listen") {
            parse_host_port(value(), config.listen_ip, config.listen_port, listen_ip_explicit, true, flag);
        } else if (flag == "-r" || flag == "--remote") {
            bool dummy = false;
            parse_host_port(value(), config.remote_ip, config.remote_port, dummy, false, flag);
        } else if (flag == "-k" || flag == "--key") {
            config.key = value();
        } else if (flag == "-p" || flag == "--profile") {
            config.profile = normalize_profile(value());
        } else if (flag == "-t" || flag == "--threads") {
            config.threads = parse_threads(value(), flag);
        } else if (flag == "--bypass-ru") {
            const bool enabled = !has_eq || parse_bool_val(value(), flag);
            config.bypass_ru = enabled;
            if (enabled && config.routing_mode == "tunnel-all") {
                config.routing_mode = "bypass-ru";
            } else if (!enabled && config.routing_mode == "bypass-ru") {
                config.routing_mode = "tunnel-all";
            }
        } else if (flag == "--routing-mode") {
            config.routing_mode = value();
            config.bypass_ru = (config.routing_mode == "bypass-ru");
        } else if (flag == "--upstream-socks") {
            bool dummy = false;
            parse_host_port(value(), config.upstream_socks_ip, config.upstream_socks_port, dummy, true, flag);
        } else if (flag == "--reality-dest") {
            config.reality_dest = value();
        } else if (flag == "--short-id") {
            config.short_id = value();
        } else if (flag == "--ru-ips") {
            config.ru_ips_path = value();
        } else if (flag == "--allow-private") {
            config.allow_private_targets = !has_eq || parse_bool_val(value(), flag);
        } else if (flag == "--log-level") {
            config.log_level = value();
        } else {
            throw std::invalid_argument("Unknown argument: " + flag);
        }
    }

    config.profile = normalize_profile(config.profile);
    if (config.mode == "server" && !listen_ip_explicit && !loaded_from_json) {
        config.listen_ip = "0.0.0.0";
    }

    return config;
}

TSPConfig TSPConfig::load_from_json(const std::string& filepath) {
    TSPConfig config;
    std::ifstream file(filepath, std::ios::binary);
    if (!file.is_open()) {
        throw std::invalid_argument("Could not open config file: " + filepath);
    }

    std::stringstream buffer;
    buffer << file.rdbuf();
    if (buffer.bad() || file.bad()) {
        throw std::invalid_argument("Could not read config file: " + filepath);
    }
    const std::string content = buffer.str();
    std::string_view json = content;
    if (json.rfind("\xEF\xBB\xBF", 0) == 0) {
        json.remove_prefix(3);
    }

    boost::system::error_code parse_error;
    const auto root = boost::json::parse({json.data(), json.size()}, parse_error);
    if (parse_error || !root.is_object()) {
        const std::string reason = parse_error ? parse_error.message() : "expected a JSON object";
        throw std::invalid_argument("Invalid JSON in config file " + filepath + ": " + reason);
    }

    const auto& fields = root.as_object();
    const auto read_field = [&](const char* key, std::string& dst, bool allow_number, bool allow_bool) {
        const auto* value = fields.if_contains(key);
        if (!value || value->is_null()) {
            return false;
        }
        if (value->is_string()) {
            const auto& text = value->as_string();
            dst.assign(text.data(), text.size());
        } else if ((allow_number && (value->is_int64() || value->is_uint64())) ||
                   (allow_bool && value->is_bool())) {
            dst = boost::json::serialize(*value);
        } else {
            throw std::invalid_argument("Invalid field type in " + filepath + ": " + key);
        }
        return true;
    };
    const auto get_str = [&](const char* key, std::string& dst) {
        return read_field(key, dst, false, false);
    };
    const auto get_port = [&](const char* key, uint16_t& dst) {
        std::string value;
        if (read_field(key, value, true, false)) {
            dst = parse_unsigned<uint16_t>(value, filepath + ": " + key);
        }
    };
    const auto get_bool = [&](const char* key, bool& dst) {
        std::string value;
        if (!read_field(key, value, true, true)) {
            return false;
        }
        dst = parse_bool_val(value, filepath + ": " + key);
        return true;
    };

    get_str("mode", config.mode);
    validate_mode(config.mode);
    get_str("listen_ip", config.listen_ip);
    get_port("listen_port", config.listen_port);
    get_str("remote_ip", config.remote_ip);
    get_port("remote_port", config.remote_port);
    get_str("upstream_socks_ip", config.upstream_socks_ip);
    get_port("upstream_socks_port", config.upstream_socks_port);
    get_str("key", config.key);
    get_str("profile", config.profile);

    const bool saw_routing_mode = get_str("routing_mode", config.routing_mode);
    const bool saw_bypass_ru = get_bool("bypass_ru", config.bypass_ru);
    if (saw_routing_mode && config.routing_mode == "bypass-ru" && !saw_bypass_ru) {
        config.bypass_ru = true;
    } else if (saw_bypass_ru && config.bypass_ru && !saw_routing_mode && config.routing_mode == "tunnel-all") {
        config.routing_mode = "bypass-ru";
    }

    get_bool("allow_private_targets", config.allow_private_targets);
    get_str("reality_dest", config.reality_dest);
    get_str("short_id", config.short_id);
    get_str("ru_ips_path", config.ru_ips_path);
    get_str("log_level", config.log_level);
    std::string threads;
    if (read_field("threads", threads, true, false)) {
        config.threads = parse_threads(threads, filepath + ": threads");
    }

    config.profile = normalize_profile(config.profile);
    return config;
}

void TSPConfig::print_summary() const {
    std::cout << "==========================================================" << std::endl;
    std::cout << "   TopSecret Proxy (TSP) Standalone Node                  " << std::endl;
    std::cout << "==========================================================" << std::endl;
    std::cout << " Execution Mode    : " << mode << std::endl;
    std::cout << " Local Bind        : " << listen_ip << ":" << listen_port << std::endl;
    if (mode == "client") {
        std::cout << " Target TSP Server : " << remote_ip << ":" << remote_port << std::endl;
        std::cout << " Routing Mode      : " << routing_mode << " (bypass_ru=" << (bypass_ru ? "true" : "false") << ")" << std::endl;
        std::cout << " RU IPs Path       : " << ru_ips_path << std::endl;
    } else {
        if (upstream_socks_port > 0) {
            std::cout << " Upstream SOCKS5   : " << upstream_socks_ip << ":" << upstream_socks_port << std::endl;
        }
        std::cout << " Allow Private     : " << (allow_private_targets ? "true" : "false") << std::endl;
    }
    std::cout << " Obfuscation       : " << profile << std::endl;
    std::cout << " Reality Dest      : " << reality_dest << std::endl;
    std::cout << " Short ID          : " << short_id << std::endl;
    std::cout << " IO Threads        : " << threads << std::endl;
    std::cout << "==========================================================" << std::endl;
}
