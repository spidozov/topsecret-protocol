# TS protocol and TopSecret Proxy

[Русский](README.md)

**TS** is an experimental network protocol. **TopSecret Proxy (TSP)** is its C++17 client/server implementation. The client exposes a local SOCKS5 listener and forwards traffic to the server over UDP. The transport includes encryption and experimental traffic-shaping and wire-format profiles.

**Status: alpha.** Intended for testing on networks you own or administer. The protocol has not been independently audited and is not production-ready. Replace the example key and restrict access to the server before starting it: this version listens on all IPv4 interfaces.

The client and server can be upgraded separately: small UDP datagrams retain their existing wire format. Update both peers to carry large datagrams. See the [roadmap (Russian)](MASTER_PLAN.md).

## Build and test

Requires CMake 3.16+, a C++17 compiler, Boost 1.75+ headers (including Boost.JSON), and OpenSSL 1.1.1+ development files. The first alpha was tested on Windows x64 with MSVC, Boost 1.86, and OpenSSL 3. If CMake cannot find your dependencies, set `BOOST_ROOT` and `OPENSSL_ROOT_DIR` to their installation paths.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

On Windows with a Visual Studio generator, run `build/Release/tsp.exe --help` for the CLI options. The [example JSON](config.example.json) is a client configuration for a server on the same machine. The optional IPv4 routing data can be supplied with `--ru-ips`; the tests use a small synthetic fixture.

## TUN on Windows x64

The PowerShell launcher routes IPv4 TCP/UDP through the local SOCKS5 proxy and preserves a direct route to the TSP server. No TUN component is required on the server. Use a client JSON configuration with the server's **numeric IPv4 address** in `remote_ip` and your own key. The launcher runs its TSP client in `tunnel-all` mode.

```powershell
.\windows\Install-TunDependencies.ps1
.\windows\Start-TspTun.ps1 -Config .\config.json -Check
# In an elevated PowerShell:
.\windows\Start-TspTun.ps1 -Config .\config.json
```

The installer verifies the pinned tun2socks 2.6.0 and Wintun 0.14.1 archives with SHA-256. Press `Ctrl+C` to stop. The default DNS resolver is `1.1.1.1`; override it with `-DnsServer`. Other adapters are left unchanged. IPv6 and more specific local routes remain outside TUN; the launcher is not a kill switch and does not promise DNS leak protection. If the route to the server changes, restart TUN after the network reconnects.

## License

GNU Affero General Public License v3.0: [LICENSE](LICENSE). Boost and OpenSSL are separate dependencies under their respective licenses.
