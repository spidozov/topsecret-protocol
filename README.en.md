# ClosedAI — TS / TopSecret Proxy

[Русский](README.md) | **English**

<a href="docs/architecture.en.md"><img src="assets/docs/en-architecture.png" height="46" alt="Architecture"></a>
<a href="docs/architecture.en.md#verification-and-diagnostics"><img src="assets/docs/en-diagnostics.png" height="46" alt="Diagnostics"></a>

**TSP** is an experimental C++17 client/server proxy. An application connects to local SOCKS5; the client forwards requests to the server over UDP, and the server connects to the destination. On Windows, a separate TUN launcher can route IPv4 TCP/UDP into SOCKS5.

**Status: alpha.** Test only on networks you own or administer. There has been no independent audit; this is not production-ready. Replace the example key with your own shared key and restrict access to the server UDP port: the default CLI server bind is all IPv4 interfaces. See the [security policy](SECURITY.md).

## Build and test

Requires CMake 3.16+, a C++17 compiler, Boost 1.75+ (including Boost.JSON), and OpenSSL 1.1.1+ development files. Set `BOOST_ROOT` and `OPENSSL_ROOT_DIR` if needed.

```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

For Visual Studio, run `.\build\Release\tsp.exe --help`. CTest contains `cli`, `stage1`, and `stage3`. Check CTest output for your run. Historical results and outstanding checks are in the [roadmap](MASTER_PLAN.md).

## First local run

Copy the [client example](config.example.json) to `config.json`, set your own key, and use the same port and key on both peers. The example points to a server on the same machine. Do not publish configuration containing keys.

```powershell
# Terminal 1: replace the key with your own
.\build\Release\tsp.exe --mode server --listen 127.0.0.1:4433 --key "YOUR_SHARED_KEY"
# Terminal 2: the key in config.json must match
.\build\Release\tsp.exe --config .\config.json
```

Point your application at SOCKS5 `127.0.0.1:10800` if you kept the example port. For a remote server, set `remote_ip` to its address and allow only authorized clients to reach its UDP port. CLI flags override JSON fields. `--help` lists options; `--log-level debug` increases log detail. The default routing mode is `tunnel-all`; see [architecture](docs/architecture.en.md) for other modes.

## TUN on Windows x64

```powershell
.\windows\Install-TunDependencies.ps1
.\windows\Start-TspTun.ps1 -Config .\config.json -Check
# In elevated PowerShell:
.\windows\Start-TspTun.ps1 -Config .\config.json
```

TUN requires a numeric non-loopback IPv4 server address in `remote_ip`; the `127.0.0.1` example is not suitable. The installer checks SHA-256 for tun2socks 2.6.0 and Wintun 0.14.1 archives. `-Check` does not change the network. Stop with `Ctrl+C`; DNS defaults to `1.1.1.1` and can be changed with `-DnsServer`. IPv6 and more specific routes remain outside TUN; this is not a kill switch or a DNS leak guarantee. If the route to the server changes, restart the launcher after the network recovers. A full elevated network run remains a separate check.

## Further reading

- [Follow one packet: architecture, configuration and diagnostics](docs/architecture.en.md)
- [Roadmap to beta](MASTER_PLAN.md)
- [AGPL-3.0 license](LICENSE); Boost and OpenSSL have their own licenses.
