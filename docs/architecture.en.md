# TopSecret Protocol (TS) architecture

[Русский](architecture.md) | **English** · [Architecture in the README](../README.en.md#architecture)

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

## How a TS session starts

`ReliableMux` runs over UDP on both peers. The usual client startup path is `IDLE` → `STUN_HANDSHAKE` → `DTLS_HANDSHAKE` → `CONNECTED`. The TS peers first exchange STUN messages, then complete a DTLS handshake through OpenSSL. Frames queued before the handshake are sent after the transition to `CONNECTED`. In an established session, protected TS frames travel directly in UDP datagrams with RTP-like headers, not as application records inside DTLS. The payload is proxied application data or TS control frames, not voice or video.

One transport session can carry several logical streams. The server keeps transport state by peer UDP address and port (`PeerSession`) and request state by that endpoint and `stream_id` (`ServerSession`). A stream ID alone does not identify a client's request on the server. A change of address or port is not the same as opening another stream in the existing session; seamless migration of established connections has not been verified.

### What each frame does

| Frame | What happens |
|---|---|
| `CMD_CONNECT` / `CMD_CONNECT_OK` | The client supplies the destination address and port. The server confirms that it opened the outgoing TCP connection. Only then does the client report SOCKS5 `CONNECT` success to the application. A transport ACK of the request frame does not confirm that the destination connected. |
| `CMD_DATA` | TCP bytes travel in chunks in both directions. The receiver buffers frames beyond a gap and delivers consecutive frames once the missing one arrives. |
| `CMD_UDP_DATA` / `CMD_UDP_FRAGMENT` | The application keeps the TCP control socket of its SOCKS5 UDP association open. No TCP connection to the destination is created. The server creates stream state on the first datagram; a large message is delivered as one datagram after its pieces are reassembled. |
| `CMD_ACK` | A cumulative acknowledgement and a selective ACK bitmap mark received frames. Unacknowledged frames remain buffered; retransmission may follow a timeout or a gap indicated by SACK. This is reliability between the TS peers, not a guarantee of UDP delivery to the destination application. |
| `CMD_CLOSE` | Closes one logical stream. Other streams can keep using the same transport session. |
| `CMD_KEEPALIVE` | A control frame consumed inside `ReliableMux`, without application delivery. |

In the source: [`MuxState`, `PeerSession`, `TSFrame`](../src/ts_core.hpp), [`do_dtls_handshake`, `send_frame_reliably`, `process_decrypted_packet`, `assemble_udp_frame`](../src/ts_core.cpp), [`initiate_ts_connection`](../src/ts_client.cpp) and the [`ServerEngine` dispatcher](../src/ts_server.cpp).

## Profiles, SSRC and idle packets

`discord`, `yandex_telemost` and `salute_jazz` (SberJazz) are **implemented profile IDs**, not just examples from the design notes. The packet wrapper gets presentation settings from [`ObfuscationProfileManager`](../src/ts_core.cpp), including the RTP payload type and clock rate. A profile does not change the `TSFrame` commands or make TS join a conference. These profiles do not implement the services' media codecs and TS packets do not become playable audio or video.

The original media model called for scaling sources with traffic volume and representing background activity and pauses. **The code implements both mechanisms more specifically:**

* **Sources:** roughly once a second, `start_bandwidth_timer()` sums the transport's receive and transmit byte deltas. `active_participants_` starts at one, adds one per full 10 Mbit/s of combined traffic and is capped at 25. For example, 9 Mbit/s gives one and 25 Mbit/s gives three. This counts transport bytes, not just application data. `pick_ssrc()` uses the value to restrict selection from its local ID pool. `ClientEngine::start_stats_timer()` reports `Active SSRC participants` roughly every five seconds. This is not a count of users, peers or even distinct SSRCs guaranteed to have appeared in the interval.
* **Background activity and pauses:** `on_pacer_tick()` drains queued packets for an established session. If there is nothing to send at that tick and the session is idle, `send_cng_packet()` generates a `CMD_KEEPALIVE` frame. The code calls it CNG: synthetic control traffic during idle, not decoded audio noise, deliberate packet loss or a simulated disconnect. Actual packet loss is handled separately by acknowledgements and retransmission.

[`stage1`](../tests/test_stage1.cpp) checks STUN, DTLS and protected RTP-like datagrams between two TS implementations, as well as delivery under loss and reordering. [`stage3`](../tests/test_stage3.cpp) separately checks for CNG packets during idle. Neither test connects to Discord, Telemost or SberJazz, or establishes interoperability with their clients.

## Configuration and state

| JSON field | Meaning |
|---|---|
| `mode` | `client` or `server` |
| `listen_ip`, `listen_port` | Address and port of the client TCP SOCKS5 listener or the server IPv4 UDP socket |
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
| JSON error or exit code 2 | Check arguments, field types and file path; the CLI prints the reason to stderr |
| Exit code 1, `startup failed` | Settings were read but the process could not start. Check the bind address and whether the TCP or UDP port is free. |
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
| [`windows_child_job`](../tests/test_windows_child_job.ps1) | Termination of a real local child when the Job Object closes and rejection of a missing executable | Route and DNS cleanup after forced launcher termination with a live adapter |

Windows TUN needs a separate elevated run. The [roadmap](../MASTER_PLAN.md) lists the TCP, DNS, QUIC, network change and route cleanup checks.
