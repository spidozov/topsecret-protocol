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

**Checked here:** CTest against the existing Windows Release build passed `cli`, `stage1`, and `stage3` (3/3, exit 0). This ran existing binaries; it does not establish a clean rebuild or correspondence to a specific commit. `cli` checks arguments and JSON errors; `stage1` contains local transport, multi-client, SOCKS5 and access-rule checks; `stage3` contains transport component checks. Inspect fresh CTest output for your own build. The [roadmap](../MASTER_PLAN.md) records historical results and outstanding checks separately. A full elevated TUN run with network changes and DNS/UDP verification is not confirmed here. TUN does not promise coverage of IPv6, ICMP or more specific routes; it is not a kill switch.
