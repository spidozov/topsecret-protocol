# ClosedAI: follow one packet

[Русский](architecture.md) · [Home](../README.en.md)

## From application to destination

```mermaid
flowchart LR
  A[Application] -->|SOCKS5 TCP / UDP ASSOCIATE| B[TSP client]
  T[Windows TUN] -->|tun2socks| B
  B -->|TS over UDP| C[TSP server]
  C -->|TCP / UDP| D[Destination]
  B -.->|direct route if selected| D
```

1. **Entry.** An application opens local SOCKS5. For TCP the client requests a connection; for UDP it creates an association tied to the control TCP connection. Windows TUN is an optional entry via tun2socks, not a server component.
2. **Route.** `tunnel-all` sends requests through the server. `direct` connects from the client; `bypass-ru` selects a direct path for SmartRouter rule matches. Consider OS routes too.
3. **Transport.** `ReliableMux` multiplexes streams over UDP. The implementation uses OpenSSL components for cryptographic operations; `ts_core` handles frames, acknowledgements and retransmissions. Large UDP messages are split while preserving datagram boundaries; update both peers for these messages.
4. **Exit.** The server opens a TCP connection or UDP relay to the destination and returns data to the client. TCP can use a configured upstream SOCKS5. The server restricts private targets by default; the code has an exception for loopback clients. This is not a substitute for network access rules.

Code map: [client](../src/ts_client.cpp), [server](../src/ts_server.cpp), [transport](../src/ts_core.cpp), [routing](../src/smart_router.cpp), [configuration](../src/config.cpp).

## What the client counts

The original TS concept described a session in terms of a WebRTC video call, taking Discord, Yandex Telemost and SberJazz as reference points. The idea was to scale the number of participants in proportion to the traffic rate and represent interruptions as media noise. Neither the proportional rule nor behavior equivalent to a real WebRTC call has been established. The sections below describe what the current implementation actually does. Those names do not identify external dependencies of TS.

One client can carry several requests at once. One person can run several clients, and one modeled media session can contain several sources. These are different counts.

| Question | Source | What to look for |
|---|---|---|
| How many clients does the server handle? | [`ts_server.cpp`](../src/ts_server.cpp) and `PeerSession` in [`ts_core.hpp`](../src/ts_core.hpp) | Per-peer state and counters |
| Where does `Active SSRC participants` come from? | [`ClientEngine::start_stats_timer`](../src/ts_client.cpp) | The client periodically reads the current value from `ReliableMux` |
| Why does it change? | [`ReliableMux::start_bandwidth_timer`](../src/ts_core.cpp) | The value depends on traffic volume over an interval, not on the number of users or the advertised speed of a connection |

Profile names refer to the transport model. TS needs no Discord account, Telemost invitation or SberJazz meeting. It is a separate protocol, not a WebRTC client that can call someone on those services.

## Configuration and state

| JSON field | Meaning |
|---|---|
| `mode` | `client` or `server` |
| `listen_ip`, `listen_port` | Client SOCKS5 bind or server UDP bind; check the server bind before starting |
| `remote_ip`, `remote_port` | Server address and UDP port for the client |
| `key` | Shared key on both peers; do not commit it to a public repository |
| `routing_mode`, `ru_ips_path` | Default `tunnel-all`, `direct` or `bypass-ru`; JSON range file path for routing rules |
| `profile`, `threads`, `log_level` | Transport profile, I/O thread count, and `debug`, `info`, `warn` or `error` |
| `upstream_socks_ip`, `upstream_socks_port` | Optional server-side upstream SOCKS5; port `0` disables it |
| `allow_private_targets` | Defaults to `false`; enabling it broadens access to private targets |

JSON loads before CLI overrides. Sessions, queues and acknowledgements live in the process; restarting interrupts active connections. The TUN launcher adds temporary routes and DNS for its adapter and removes its additions on stop. It starts the client with `tunnel-all` regardless of the JSON routing mode. `-Check` checks tools and settings without changing the network.

## Verification and diagnostics

### Where one request keeps its state

| Stage | What remains open | What to check in a local test |
|---|---|---|
| TCP input | Application-to-SOCKS5 socket, destination connection and logical TS stream | Compare the response from a TCP echo service with the original bytes. A listening SOCKS5 port does not check the destination path. |
| UDP input | TCP control socket, UDP association and individual messages | Send several datagrams through one association and compare each size and payload. For large messages, check both peers' versions. |
| Close | The TS session can carry the next request after the first one ends | Close the first SOCKS5 socket and open another without restarting either peer. This does not simulate a network switch or process restart. |
| TUN input | Separate local adapter, processes, DNS and temporary Windows routes | Compare adapter and route state before start, during operation and after shutdown. Use a separate test environment for traffic checks. |

```powershell
.\build\Release\tsp.exe --help
ctest --test-dir build -C Release --output-on-failure
.\windows\Start-TspTun.ps1 -Config .\config.json -Check
```

| Symptom | What to check |
|---|---|
| JSON error or exit code 2 | Check syntax, field types and file path; the CLI prints the reason to stderr |
| SOCKS5 unavailable | Check the client process, `listen_ip`/`listen_port` and port availability |
| No response via server | Compare keys, address and UDP port; check authorized access and logs on both peers |
| Private target rejected | Check server policy and destination; do not enable access unnecessarily |
| TUN fails to start | Run `-Check`; check Wintun beside tun2socks and administrator rights for normal startup |
| TUN stops after network change | Restore the route to the server and restart the launcher |

### What the tests cover

| Suite | Checks | Does not check |
|---|---|---|
| `cli` | Arguments, JSON parsing and errors | Remote server availability |
| [`stage1`](../tests/test_stage1.cpp) | Multiple clients, SOCKS5, large datagrams, loss and reordering, access rules | Routes on a real TUN adapter |
| [`stage3`](../tests/test_stage3.cpp) | Individual transport components | Network changes on a client machine |
| [`windows_tun`](../tests/test_windows_tun.ps1) | Startup failure, route loss, cleanup and child exit with mocked system commands | Real Wintun, system DNS, QUIC and elevated operation |

Windows TUN needs a separate elevated run. The [roadmap](../MASTER_PLAN.md) lists the TCP, DNS, QUIC, network change and route cleanup checks.
