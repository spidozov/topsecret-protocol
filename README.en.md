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

## License

GNU Affero General Public License v3.0: [LICENSE](LICENSE). Boost and OpenSSL are separate dependencies under their respective licenses.
