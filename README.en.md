<!-- closedai-family -->
<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/docs/closedai-white.png"><img src="assets/docs/closedai-black.png" width="34" alt="ClosedAI"></picture>

# <picture><source media="(prefers-color-scheme: dark)" srcset="assets/docs/closedai-title-dark.png"><img src="assets/docs/closedai-title-light.png" width="538" alt="TopSecret Protocol (TS)"></picture>

[Русский](README.md) | **English**

</div>

<a href="#first-local-run"><img src="assets/docs/closedai-en-1.png" height="54" alt="First run"></a>
<a href="#architecture"><img src="assets/docs/closedai-en-2.png" height="54" alt="Packet path"></a>
<a href="#tun-on-windows-x64"><img src="assets/docs/closedai-en-3.png" height="54" alt="TUN on Windows"></a>

**TopSecret Protocol (TS)** carries multiple streams over UDP. **TopSecret Proxy** (`tsp`) implements TS in C++17 and runs in either client or server mode.

## Architecture

```mermaid
flowchart TD
    A[SOCKS5 application] --> C[Local tsp client]
    W[Application without SOCKS5] --> T[Windows: Wintun and tun2socks]
    T --> C
    C -->|TS over UDP| S[tsp server]
    S -->|TCP or UDP| D[Destination]
```

The diagram shows the request path in `tunnel-all` mode. The client accepts TCP requests through SOCKS5 `CONNECT` and UDP datagrams through `UDP ASSOCIATE`. `ReliableMux` carries logical streams over UDP between client and server. The server connects to the destination or forwards datagrams to it; replies follow the same path back.

**Windows TUN** changes only the entry point: Wintun passes IPv4 packets to tun2socks, which sends TCP and UDP through local SOCKS5. The client and server still speak TS, without VLESS. This mode does not carry IPv6 or ICMP. The [architecture guide](docs/architecture.en.md#from-application-to-destination) covers both entry points, request state and the limits of the tests.

## What TS borrows from video calls

In the running implementation, not just the design notes, TS peers exchange STUN messages, complete a DTLS handshake, then carry their own protected frames in UDP packets with RTP-like headers. The code includes `discord`, `yandex_telemost` and `salute_jazz` (SberJazz) profiles. These set packet presentation parameters; they do not connect to a conferencing service. TS does not encode audio or video, and interoperability with the services' clients has not been tested.

`Active SSRC participants` is the size of the active portion of the source pool. It changes in steps with combined send and receive traffic, not with the number of connected people. When idle, the scheduler emits `CMD_KEEPALIVE`, called CNG in the code, without delivering it to the application. See [profiles, the SSRC counter and idle behavior](docs/architecture.en.md#profiles-ssrc-and-idle-packets).

| Question | Read next |
|---|---|
| How does a request reach its destination? | [Follow one packet](docs/architecture.en.md#from-application-to-destination) |
| What does TUN change? | [Windows system routing](#tun-on-windows-x64) |
| How do I distinguish a bad config from a network problem? | [Diagnostics](docs/architecture.en.md#verification-and-diagnostics) |

> [!NOTE]
> Alpha. For a local test, bind the server explicitly to `127.0.0.1` as shown below. A CLI-only server with no bind address or JSON config listens on all IPv4 interfaces. See the [roadmap](MASTER_PLAN.md) and [security policy](SECURITY.md) for test coverage and limitations.

## Build and test

Requires CMake 3.16+, a C++17 compiler, Boost 1.75+ (including Boost.JSON), and OpenSSL 1.1.1+ development files. Set `BOOST_ROOT` and `OPENSSL_ROOT_DIR` if needed.

```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

For Visual Studio, run `.\build\Release\tsp.exe --help`. CTest contains `cli`, `stage1`, and `stage3`, plus `windows_tun` and `windows_child_job` when Windows PowerShell is available. Historical results and outstanding checks are in the [roadmap](MASTER_PLAN.md).

## First local run

Copy the [client example](config.example.json) to `config.json`, set your own key, and use the same port and key on both peers. The example points to a server on the same machine. Do not publish configuration containing keys.

```powershell
# Terminal 1: replace the key with your own
.\build\Release\tsp.exe --mode server --listen 127.0.0.1:4433 --key "YOUR_SHARED_KEY"
# Terminal 2: the key in config.json must match
.\build\Release\tsp.exe --config .\config.json
```

Point your application at SOCKS5 `127.0.0.1:10800` if you kept the example port. For a remote server, set `remote_ip` to its address and allow only authorized clients to reach its UDP port. CLI flags override JSON fields. `--help` lists options; `--log-level debug` increases log detail. The default routing mode is `tunnel-all`; see [architecture](docs/architecture.en.md) for other modes.

### Check the result

With the client running, use a SOCKS5-capable application to open a page on your test server. Compare the response with a direct request. An open port `10800` only tells you that the client accepts connections. The `stage1` suite also checks UDP payloads and message boundaries at both ends.

**Upgrading:** small UDP datagrams retain the old format. Update both peers for large datagrams. A successful short request after upgrading only the client does not establish compatibility for larger messages.

## TUN on Windows x64

```powershell
.\windows\Install-TunDependencies.ps1
.\windows\Start-TspTun.ps1 -Config .\config.json -Check
# In elevated PowerShell:
.\windows\Start-TspTun.ps1 -Config .\config.json
```

TUN requires a numeric non-loopback IPv4 server address in `remote_ip`; the `127.0.0.1` example is not suitable. The installer checks SHA-256 for tun2socks 2.6.0 and Wintun 0.14.1 archives. `-Check` does not change the network. Stop with `Ctrl+C`; DNS defaults to `1.1.1.1` and can be changed with `-DnsServer`. IPv6 and more specific routes remain outside TUN; this is not a kill switch or a DNS leak guarantee. If the route to the server changes, restart the launcher after the network recovers. A full elevated network run remains a separate check.

### Why TUN does not require a second protocol

TUN handles the local input side for applications that do not support SOCKS5. Wintun and tun2socks provide that path on Windows. The server needs no extra TUN component. Switching to VLESS changes the transport between peers; it does not create a network adapter or manage Windows routes by itself.

### What happens if the connection breaks?

The launcher monitors both child processes and regularly checks the routes to the TS server and configured DNS server. If a child exits, a route changes, or a temporary route disappears, the launcher ends the session. It attempts to clean up each resource independently and reports cleanup failures. Both children are created inside a Windows Job Object that terminates them on close. `windows_child_job` tests that behavior with a real local process, and `windows_tun` tests rollback using mocked network commands. Neither replaces a run with a real Wintun adapter.

## Further reading

- [Follow one packet: architecture, configuration and diagnostics](docs/architecture.en.md)
- [Roadmap to beta](MASTER_PLAN.md)
- [AGPL-3.0 license](LICENSE); Boost and OpenSSL have their own licenses.

---

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/docs/closedai-white.png"><img src="assets/docs/closedai-black.png" width="25" alt="ClosedAI"></picture>

<strong>ClosedAI</strong> · <a href="https://t.me/closedai_news">Project news</a> · <a href="https://t.me/closed_aibot">AI bot</a>

</div>
