#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOGDI
#define NOGDI
#endif
#endif

#include "config.hpp"
#include "ts_client.hpp"
#include "ts_server.hpp"
#include <cstdio>
#include <exception>
#include <iostream>
#include <memory>
#include <thread>
#include <vector>

#ifdef ERROR
#undef ERROR
#endif

int main(int argc, char* argv[]) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);

    TSPConfig config;
    try {
        config = TSPConfig::parse_args(argc, argv);
    } catch (const std::exception& error) {
        std::cerr << "tsp: " << error.what() << "\nRun tsp --help for usage.\n";
        return 2;
    }

    if (config.show_help) {
        std::cout << R"(Usage: tsp [options]
       tsp <listen-port> <remote-host> <remote-port> <key> [routing-mode [profile]]
       tsp <server-port> [upstream-socks-port] <key> <profile>

Options:
  -h, --help                       Show this help and exit
  -c, --config <file>              Load a JSON config before applying CLI overrides
  -m, --mode <client|server>        Select the execution mode (default: client)
  -l, --listen <address[:port]>    Set the local bind address or port
  -r, --remote <host[:port]>       Set the remote server address
  -k, --key <key>                  Set the shared key
  -p, --profile <name>             Select the profile
  -t, --threads <count>            Set the number of I/O threads
      --routing-mode <mode>        Set the client routing mode
      --bypass-ru[=true|false]     Set the bypass-ru routing option
      --upstream-socks <endpoint>  Set the upstream SOCKS5 proxy
      --reality-dest <host:port>   Set the fallback endpoint
      --short-id <id>              Set the short ID
      --ru-ips <file>              Set the IP ranges file
      --allow-private[=true|false] Allow private targets
      --log-level <level>          Set debug, info, warn, or error
)";
        return 0;
    }

    if (config.log_level == "debug") {
        TSLogger::instance().set_level(LogLevel::DEBUG);
    } else if (config.log_level == "warn") {
        TSLogger::instance().set_level(LogLevel::WARN);
    } else if (config.log_level == "error") {
        TSLogger::instance().set_level(LogLevel::ERROR);
    } else {
        TSLogger::instance().set_level(LogLevel::INFO);
    }

    g_obfuscate_profile = TSPConfig::normalize_profile(config.profile);
    config.profile = g_obfuscate_profile;

    config.print_summary();

    boost::asio::io_context io_context;

    std::unique_ptr<ClientEngine> client;
    std::unique_ptr<ServerEngine> server;

    try {
        if (config.mode == "client") {
            client = std::make_unique<ClientEngine>(io_context, config);
            client->start();
        } else {
            server = std::make_unique<ServerEngine>(io_context, config);
            server->start();
        }
    } catch (const std::exception& error) {
        std::cerr << "tsp: startup failed: " << error.what() << '\n';
        return 1;
    }

    std::vector<std::thread> threads;
    size_t thread_count = config.threads > 0 ? config.threads : 1;

    for (size_t i = 0; i < thread_count; ++i) {
        threads.emplace_back([&io_context]() {
            io_context.run();
        });
    }

    for (auto& t : threads) {
        if (t.joinable()) {
            t.join();
        }
    }

    return 0;
}
