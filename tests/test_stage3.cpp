#include "ts_core.hpp"
#include "config.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>

using boost::asio::ip::udp;

namespace {

int g_failures = 0;

void check_impl(bool cond, const char* expr, int line, const std::string& detail = "") {
    if (!cond) {
        ++g_failures;
        std::cerr << "[FAIL] line " << line << ": " << expr;
        if (!detail.empty()) std::cerr << " (" << detail << ")";
        std::cerr << std::endl;
    }
}

#define CHECK(expr) check_impl((expr), #expr, __LINE__)
#define CHECK_MSG(expr, msg) check_impl((expr), #expr, __LINE__, (msg))

struct IoRunner {
    boost::asio::io_context io;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work;
    std::vector<std::thread> threads;

    explicit IoRunner(size_t n = 2) : work(boost::asio::make_work_guard(io)) {
        for (size_t i = 0; i < n; ++i) {
            threads.emplace_back([this]() { io.run(); });
        }
    }

    void stop() {
        work.reset();
        io.stop();
        for (auto& t : threads) {
            if (t.joinable()) t.join();
        }
        threads.clear();
    }

    ~IoRunner() { stop(); }
};

template <typename Pred>
bool wait_until(Pred&& pred, int timeout_ms = 6000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

double shannon_entropy(const std::vector<uint8_t>& bytes) {
    if (bytes.empty()) return 0.0;
    std::array<size_t, 256> freq{};
    for (uint8_t b : bytes) freq[b]++;
    double h = 0.0;
    const double n = static_cast<double>(bytes.size());
    for (size_t c : freq) {
        if (c > 0) {
            double p = static_cast<double>(c) / n;
            h -= p * std::log2(p);
        }
    }
    return h;
}

// Mock genuine Reality STUN/UDP server for Active Probing deflection test
class MockRealityServer {
public:
    explicit MockRealityServer(boost::asio::io_context& io)
        : sock_(io, udp::endpoint(boost::asio::ip::address_v4::loopback(), 0)) {
        start_recv();
    }

    ~MockRealityServer() { stop(); }

    uint16_t port() const {
        boost::system::error_code ec;
        auto ep = sock_.local_endpoint(ec);
        return ec ? 0 : ep.port();
    }

    size_t received_count() const { return received_.load(); }

    void stop() {
        running_.store(false);
        boost::system::error_code ec;
        sock_.close(ec);
    }

private:
    void start_recv() {
        if (!running_.load()) return;
        sock_.async_receive_from(
            boost::asio::buffer(buf_), sender_ep_,
            [this](const boost::system::error_code& ec, std::size_t bytes) {
                if (!running_.load()) return;
                if (!ec && bytes > 0) {
                    received_.fetch_add(1);
                    std::shared_ptr<std::vector<uint8_t>> resp;
                    if (is_stun_request(buf_.data(), bytes)) {
                        resp = std::make_shared<std::vector<uint8_t>>(
                            make_stun_response(buf_.data() + 8, sender_ep_));
                    } else {
                        // Authentic-looking reality echo/response marker
                        static const char kTag[] = "REALITY_UPSTREAM_REPLY:";
                        resp = std::make_shared<std::vector<uint8_t>>(kTag, kTag + sizeof(kTag) - 1);
                        resp->insert(resp->end(), buf_.begin(), buf_.begin() + std::min<size_t>(bytes, 16));
                    }
                    sock_.async_send_to(
                        boost::asio::buffer(*resp), sender_ep_,
                        [resp](const boost::system::error_code&, std::size_t) {});
                }
                if (!ec || ec != boost::asio::error::operation_aborted) {
                    start_recv();
                }
            });
    }

    udp::socket sock_;
    udp::endpoint sender_ep_;
    std::array<uint8_t, 4096> buf_{};
    std::atomic<bool> running_{true};
    std::atomic<size_t> received_{0};
};

// Simple UDP capture proxy for cross-session entropy and CNG verification
class CaptureProxy {
public:
    CaptureProxy(boost::asio::io_context& io, const udp::endpoint& server_ep)
        : sock_(io, udp::endpoint(boost::asio::ip::address_v4::loopback(), 0)),
          server_ep_(server_ep) {
        start_recv();
    }

    ~CaptureProxy() { stop(); }

    uint16_t port() const {
        boost::system::error_code ec;
        auto ep = sock_.local_endpoint(ec);
        return ec ? 0 : ep.port();
    }

    void stop() {
        running_.store(false);
        boost::system::error_code ec;
        sock_.close(ec);
    }

    std::vector<std::vector<uint8_t>> snapshot() const {
        std::lock_guard<std::mutex> lock(mu_);
        return packets_;
    }

    void clear_captured() {
        std::lock_guard<std::mutex> lock(mu_);
        packets_.clear();
    }

private:
    void start_recv() {
        if (!running_.load()) return;
        sock_.async_receive_from(
            boost::asio::buffer(buf_), sender_ep_,
            [this](const boost::system::error_code& ec, std::size_t bytes) {
                if (!running_.load()) return;
                if (!ec && bytes > 0) {
                    auto pkt = std::make_shared<std::vector<uint8_t>>(buf_.begin(), buf_.begin() + bytes);
                    udp::endpoint dest;
                    bool have_dest = false;
                    {
                        std::lock_guard<std::mutex> lock(mu_);
                        packets_.push_back(*pkt);
                        if (sender_ep_ == server_ep_) {
                            if (has_client_) { dest = client_ep_; have_dest = true; }
                        } else {
                            client_ep_ = sender_ep_;
                            has_client_ = true;
                            dest = server_ep_;
                            have_dest = true;
                        }
                    }
                    if (have_dest) {
                        sock_.async_send_to(
                            boost::asio::buffer(*pkt), dest,
                            [pkt](const boost::system::error_code&, std::size_t) {});
                    }
                }
                if (!ec || ec != boost::asio::error::operation_aborted) {
                    start_recv();
                }
            });
    }

    udp::socket sock_;
    udp::endpoint server_ep_;
    udp::endpoint client_ep_;
    bool has_client_ = false;
    udp::endpoint sender_ep_;
    std::array<uint8_t, 65535> buf_{};
    std::atomic<bool> running_{true};
    mutable std::mutex mu_;
    std::vector<std::vector<uint8_t>> packets_;
};

// Test 3.1: Zero-Knowledge STUN Auth & Anti-Replay
void run_test_3_1_zk_stun_and_replay() {
    std::cout << "[Test 3.1] Zero-Knowledge STUN Auth + Anti-Replay Cache..." << std::endl;
    clear_replay_cache();

    const std::string key = "Stage3_ZK_SecretKey_!@#";
    const std::string short_id = "a1b2c3d4e5f60708";

    std::array<uint8_t, 12> tx1{};
    std::vector<uint8_t> pkt1 = make_stun_request(tx1, key, short_id);

    // 1. Valid auth succeeds once
    CHECK_MSG(verify_stun_auth(pkt1.data(), pkt1.size(), key, short_id), "Valid ZK STUN auth failed");

    // 2. Exact replay MUST be rejected
    CHECK_MSG(!verify_stun_auth(pkt1.data(), pkt1.size(), key, short_id), "Replay attack was not rejected!");

    // 3. Wrong key fails
    std::array<uint8_t, 12> tx2{};
    std::vector<uint8_t> pkt2 = make_stun_request(tx2, "WrongKey_999", short_id);
    CHECK_MSG(!verify_stun_auth(pkt2.data(), pkt2.size(), key, short_id), "Wrong key accepted!");

    // 4. Wrong short_id fails
    std::array<uint8_t, 12> tx3{};
    std::vector<uint8_t> pkt3 = make_stun_request(tx3, key, "deadbeef00001111");
    CHECK_MSG(!verify_stun_auth(pkt3.data(), pkt3.size(), key, short_id), "Wrong short_id accepted!");

    // 5. Expired timestamp (outside +/- 60s window) fails
    std::array<uint8_t, 12> tx4{};
    std::vector<uint8_t> pkt4 = make_stun_request(tx4, key, short_id);
    auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();
    CHECK_MSG(!verify_stun_auth(pkt4.data(), pkt4.size(), key, short_id, now_sec + 300), "Future (+300s) timestamp accepted!");
    CHECK_MSG(!verify_stun_auth(pkt4.data(), pkt4.size(), key, short_id, now_sec - 300), "Past (-300s) timestamp accepted!");

    // 6. Uniqueness & entropy of generated tx_ids (no static bytes)
    std::vector<uint8_t> tx_pool;
    std::array<uint8_t, 12> prev_tx{};
    for (int i = 0; i < 64; ++i) {
        std::array<uint8_t, 12> tx{};
        (void)make_stun_request(tx, key, short_id);
        if (i > 0) CHECK(tx != prev_tx);
        prev_tx = tx;
        tx_pool.insert(tx_pool.end(), tx.begin(), tx.end());
    }
    double h_tx = shannon_entropy(tx_pool);
    CHECK_MSG(h_tx > 7.2, "STUN tx_id entropy too low: " + std::to_string(h_tx));
    std::cout << "[Test 3.1] STUN tx_id Shannon entropy = " << h_tx << " bits/byte. Done." << std::endl;
}

// Test 3.2: Active Probing Immunity (Chameleon Reality Relay)
void run_test_3_2_active_probing_immunity() {
    std::cout << "[Test 3.2] Active Probing Immunity (Chameleon Reality Relay)..." << std::endl;
    clear_replay_cache();

    IoRunner runner(2);
    MockRealityServer mock_reality(runner.io);

    const std::string key = "Stage3_RealityServerKey";
    const std::string short_id = "0102030405060708";
    const std::string reality_dest = "127.0.0.1:" + std::to_string(mock_reality.port());

    auto server = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::SERVER);
    server->set_reality_config(short_id, reality_dest);

    std::atomic<bool> auth_client_received{false};
    const std::vector<uint8_t> secret_msg = {0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99};
    server->set_on_receive_callback(
        [&](uint32_t stream_id, uint8_t cmd, std::vector<uint8_t> payload, const udp::endpoint&) {
            if (stream_id == 77 && cmd == CMD_DATA && payload == secret_msg) {
                auth_client_received.store(true);
            }
        });
    server->start();

    const udp::endpoint srv_ep(boost::asio::ip::address_v4::loopback(), server->get_local_port());

    auto send_probe_and_wait_reply = [&](const std::vector<uint8_t>& probe_pkt) -> std::vector<uint8_t> {
        boost::asio::io_context tmp_io;
        udp::socket probe_sock(tmp_io, udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        probe_sock.non_blocking(true);
        boost::system::error_code ec;
        probe_sock.send_to(boost::asio::buffer(probe_pkt), srv_ep, 0, ec);

        std::array<uint8_t, 2048> rbuf{};
        udp::endpoint from;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
        while (std::chrono::steady_clock::now() < deadline) {
            size_t n = probe_sock.receive_from(boost::asio::buffer(rbuf), from, 0, ec);
            if (!ec && n > 0) {
                return std::vector<uint8_t>(rbuf.begin(), rbuf.begin() + n);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        return {};
    };

    // Probe 1: Unauthenticated STUN Binding Request (random tx_id)
    std::array<uint8_t, 12> bad_tx{};
    std::vector<uint8_t> bad_stun = make_stun_request(bad_tx, "WrongPSK", short_id);
    std::vector<uint8_t> resp1 = send_probe_and_wait_reply(bad_stun);
    CHECK_MSG(is_stun_response(resp1.data(), resp1.size()), "Probe 1 did not receive genuine STUN response from Reality dest");
    if (resp1.size() >= 20) {
        CHECK_MSG(std::memcmp(resp1.data() + 8, bad_tx.data(), 12) == 0, "Probe 1 STUN tx_id mismatch");
    }

    // Probe 2: Replay of an already-used valid STUN Binding Request
    std::array<uint8_t, 12> replay_tx{};
    std::vector<uint8_t> replay_stun = make_stun_request(replay_tx, key, short_id);
    CHECK(verify_stun_auth(replay_stun.data(), replay_stun.size(), key, short_id)); // pre-seed replay cache
    std::vector<uint8_t> resp2 = send_probe_and_wait_reply(replay_stun);
    CHECK_MSG(is_stun_response(resp2.data(), resp2.size()), "Probe 2 (replay) was not deflected to Reality dest");

    // Probe 3: Unsolicited DTLS ClientHello (no prior STUN auth)
    std::vector<uint8_t> fake_dtls(64, 0xAA);
    fake_dtls[0] = 22;   // Handshake
    fake_dtls[1] = 0xFE; // DTLS 1.2
    fake_dtls[2] = 0xFD;
    fake_dtls[3] = 0x00; fake_dtls[4] = 0x00; // Epoch 0
    fake_dtls[13] = 1;   // ClientHello
    std::vector<uint8_t> resp3 = send_probe_and_wait_reply(fake_dtls);
    CHECK_MSG(!resp3.empty(), "Probe 3 (unsolicited DTLS) was not deflected to Reality dest");

    // Probe 4: HTTP / random scanner garbage
    const std::string http_probe = "GET / HTTP/1.1\r\nHost: probe.test\r\n\r\n";
    std::vector<uint8_t> resp4 = send_probe_and_wait_reply(
        std::vector<uint8_t>(http_probe.begin(), http_probe.end()));
    CHECK_MSG(!resp4.empty(), "Probe 4 (HTTP scanner) was not deflected to Reality dest");

    CHECK_MSG(server->get_reality_deflected_probes() >= 4,
              "Expected >= 4 deflected probes, got " + std::to_string(server->get_reality_deflected_probes()));
    CHECK_MSG(mock_reality.received_count() >= 4,
              "Mock reality server received < 4 probes: " + std::to_string(mock_reality.received_count()));

    // Now verify a legitimate authenticated client STILL connects & exchanges data cleanly
    auto client = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::CLIENT);
    client->set_reality_config(short_id, reality_dest);
    client->set_remote_endpoint(srv_ep);
    client->start();
    client->init_stream(77);
    client->send_frame_reliably(77, CMD_DATA, secret_msg, srv_ep, nullptr);

    CHECK_MSG(wait_until([&]() { return client->is_connected() && auth_client_received.load(); }, 6000),
              "Legitimate authenticated client failed to connect after probes");

    client->stop();
    server->stop();
    mock_reality.stop();
    runner.stop();
    std::cout << "[Test 3.2] Deflected probes = " << server->get_reality_deflected_probes() << ". Done." << std::endl;
}

// Test 3.3: Polymorphic Header Protection & Cross-Session Entropy Analysis
void run_test_3_3_polymorphic_entropy_and_cross_session() {
    std::cout << "[Test 3.3] Polymorphic Header Protection & Cross-Session Entropy..." << std::endl;
    g_obfuscate_profile = "global";

    // Unit entropy check on TSCrypto encrypted packets (nonce + protected ext + ciphertext + tag)
    TSCrypto crypto("Stage3_PolymorphicKey");
    std::vector<uint8_t> sample_bytes;
    std::vector<uint8_t> payload(120, 0x00); // all-zero plaintext stress test

    std::array<uint8_t, 4> prev_ext{};
    std::array<uint8_t, 12> prev_nonce{};
    int ext_diffs = 0;
    int nonce_diffs = 0;

    for (uint32_t i = 1; i <= 100; ++i) {
        std::vector<uint8_t> pkt = crypto.encrypt(i, 0x11223344u, payload);
        CHECK(pkt.size() >= 20 + 12 + 120 + 2 + 16);

        // Protected RFC 8285 extension payload bytes [16..19] must mutate per packet
        std::array<uint8_t, 4> cur_ext{};
        std::memcpy(cur_ext.data(), pkt.data() + 16, 4);
        std::array<uint8_t, 12> cur_nonce{};
        std::memcpy(cur_nonce.data(), pkt.data() + 20, 12);

        if (i > 1) {
            if (cur_ext != prev_ext) ext_diffs++;
            if (cur_nonce != prev_nonce) nonce_diffs++;
        }
        prev_ext = cur_ext;
        prev_nonce = cur_nonce;

        // Collect protected extension + nonce + ciphertext + tag
        sample_bytes.insert(sample_bytes.end(), pkt.begin() + 16, pkt.end());

        uint16_t dec_seq = 0;
        uint32_t dec_ssrc = 0;
        std::vector<uint8_t> dec;
        CHECK(crypto.decrypt(pkt.data(), pkt.size(), dec_seq, dec_ssrc, dec));
        CHECK(dec == payload);
    }

    CHECK_MSG(ext_diffs == 99, "Protected header extension bytes repeated!");
    CHECK_MSG(nonce_diffs == 99, "Nonces repeated!");
    double h_pkt = shannon_entropy(sample_bytes);
    CHECK_MSG(h_pkt > 7.5, "Encrypted packet entropy too low: " + std::to_string(h_pkt));

    // Verify real RFC 9001 ChaCha20 Header Protection sensitivity to AEAD tag tamper
    {
        std::vector<uint8_t> tampered = crypto.encrypt(77, 0xAABBCCDDu, payload);
        tampered.back() ^= 0x01; // flip 1 bit in AEAD tag -> changes HP sample & AEAD check
        uint16_t ds = 0; uint32_t dssrc = 0; std::vector<uint8_t> dp;
        CHECK_MSG(!crypto.decrypt(tampered.data(), tampered.size(), ds, dssrc, dp),
                  "Tampered AEAD tag / HP sample was accepted!");
    }

    // Verify real X25519 ECDH PFS per-session key isolation (same PSK, different ephemeral keys)
    {
        std::array<uint8_t, 32> c1_priv{}, c1_pub{}, s1_priv{}, s1_pub{}, pfs1{}, pfs1_check{};
        std::array<uint8_t, 32> c2_priv{}, c2_pub{}, s2_priv{}, s2_pub{}, pfs2{};
        CHECK(x25519_generate_keypair(c1_priv, c1_pub));
        CHECK(x25519_generate_keypair(s1_priv, s1_pub));
        CHECK(x25519_generate_keypair(c2_priv, c2_pub));
        CHECK(x25519_generate_keypair(s2_priv, s2_pub));
        CHECK(x25519_derive_shared(c1_priv.data(), s1_pub.data(), pfs1.data()));
        CHECK(x25519_derive_shared(s1_priv.data(), c1_pub.data(), pfs1_check.data()));
        CHECK_MSG(pfs1 == pfs1_check, "X25519 ECDH shared secret mismatch!");
        CHECK(x25519_derive_shared(c2_priv.data(), s2_pub.data(), pfs2.data()));
        CHECK_MSG(pfs1 != pfs2, "Distinct X25519 sessions produced identical secrets!");

        uint8_t tx1[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
        uint8_t tx2[12] = {12,11,10,9,8,7,6,5,4,3,2,1};
        auto sc1 = TSCrypto::from_session_secrets(pfs1, pfs1, "SamePSK", tx1);
        auto sc2 = TSCrypto::from_session_secrets(pfs2, pfs2, "SamePSK", tx2);
        auto pkt_s1 = sc1->encrypt(1, 0x12345678u, payload);
        uint16_t ds = 0; uint32_t dssrc = 0; std::vector<uint8_t> dp;
        CHECK_MSG(sc1->decrypt(pkt_s1.data(), pkt_s1.size(), ds, dssrc, dp) && dp == payload,
                  "Session 1 failed to decrypt its own X25519 PFS packet");
        CHECK_MSG(!sc2->decrypt(pkt_s1.data(), pkt_s1.size(), ds, dssrc, dp),
                  "Session 2 decrypted Session 1 packet (broken PFS isolation!)");
    }

    // Cross-session wire comparison: Session A vs Session B
    auto run_session_capture = [&]() -> std::vector<std::vector<uint8_t>> {
        clear_replay_cache();
        IoRunner runner(2);
        const std::string key = "CrossSessionKey_123";
        const std::string sid = "1122334455667788";
        auto srv = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::SERVER);
        srv->set_reality_config(sid, "127.0.0.1:19302");
        std::atomic<bool> got{false};
        const std::vector<uint8_t> msg(64, 0x5A);
        srv->set_on_receive_callback([&](uint32_t s, uint8_t c, std::vector<uint8_t> p, const udp::endpoint&) {
            if (s == 1 && c == CMD_DATA && p == msg) got.store(true);
        });
        srv->start();
        udp::endpoint srv_ep(boost::asio::ip::address_v4::loopback(), srv->get_local_port());
        CaptureProxy proxy(runner.io, srv_ep);

        auto cli = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::CLIENT);
        cli->set_reality_config(sid, "127.0.0.1:19302");
        udp::endpoint pep(boost::asio::ip::address_v4::loopback(), proxy.port());
        cli->set_remote_endpoint(pep);
        cli->start();
        cli->init_stream(1);
        cli->send_frame_reliably(1, CMD_DATA, msg, pep, nullptr);

        CHECK(wait_until([&]() { return cli->is_connected() && got.load(); }, 6000));
        auto caps = proxy.snapshot();
        cli->stop();
        srv->stop();
        proxy.stop();
        runner.stop();
        return caps;
    };

    auto capA = run_session_capture();
    auto capB = run_session_capture();

    auto find_first_rtp = [](const std::vector<std::vector<uint8_t>>& pkts) -> std::vector<uint8_t> {
        for (const auto& p : pkts) {
            if (p.size() >= 50 && p[0] == 0x90 && !(p[1] >= 200 && p[1] <= 206)) {
                return p;
            }
        }
        return {};
    };

    auto rtpA = find_first_rtp(capA);
    auto rtpB = find_first_rtp(capB);
    CHECK_MSG(!rtpA.empty() && !rtpB.empty(), "Missing RTP packets in cross-session capture");
    if (rtpA.size() >= 32 && rtpB.size() >= 32) {
        // Sequence [2..3], Timestamp [4..7], SSRC [8..11], Protected Ext [16..19], Nonce [20..31] must differ!
        CHECK_MSG(std::memcmp(rtpA.data() + 2, rtpB.data() + 2, 10) != 0, "RTP seq/ts/ssrc identical across sessions");
        CHECK_MSG(std::memcmp(rtpA.data() + 16, rtpB.data() + 16, 4) != 0, "Protected extension identical across sessions");
        CHECK_MSG(std::memcmp(rtpA.data() + 20, rtpB.data() + 20, 12) != 0, "Nonce identical across sessions");
    }

    std::cout << "[Test 3.3] Polymorphic payload Shannon entropy = " << h_pkt << " bits/byte. Done." << std::endl;
}

// Test 3.4: Behavioral Media Pacer (DTX/CNG Comfort Noise during idle)
void run_test_3_4_media_pacer_cng() {
    std::cout << "[Test 3.4] Behavioral Media Pacer (DTX/CNG Comfort Noise)..." << std::endl;
    clear_replay_cache();
    g_obfuscate_profile = "global";

    IoRunner runner(2);
    const std::string key = "Stage3_PacerKey";
    const std::string sid = "9988776655443322";

    auto srv = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::SERVER);
    srv->set_reality_config(sid, "127.0.0.1:19302");
    srv->start();

    udp::endpoint srv_ep(boost::asio::ip::address_v4::loopback(), srv->get_local_port());
    CaptureProxy proxy(runner.io, srv_ep);

    auto cli = std::make_shared<ReliableMux>(runner.io, 0, key, MuxRole::CLIENT);
    cli->set_reality_config(sid, "127.0.0.1:19302");
    udp::endpoint pep(boost::asio::ip::address_v4::loopback(), proxy.port());
    cli->set_remote_endpoint(pep);
    cli->start();

    CHECK_MSG(wait_until([&]() { return cli->is_connected() && srv->is_connected(); }, 6000),
              "Pacer test handshake failed");

    proxy.clear_captured();
    size_t cng_before = cli->get_cng_packets_sent();

    // Stay completely idle for ~220ms; pacer timer (20-40ms) should emit CNG packets
    std::this_thread::sleep_for(std::chrono::milliseconds(220));
    size_t cng_after = cli->get_cng_packets_sent();
    CHECK_MSG(cng_after > cng_before,
              "Expected CNG comfort noise packets during idle, before=" +
              std::to_string(cng_before) + " after=" + std::to_string(cng_after));

    auto idle_pkts = proxy.snapshot();
    size_t valid_cng_rtp = 0;
    for (const auto& p : idle_pkts) {
        if (p.size() >= 60 && p.size() <= 400 && p[0] == 0x90 && p[12] == 0xBE && p[13] == 0xDE) {
            valid_cng_rtp++;
        }
    }
    CHECK_MSG(valid_cng_rtp > 0, "No valid WebRTC RTP comfort-noise packets observed on wire during idle");

    cli->stop();
    srv->stop();
    proxy.stop();
    runner.stop();
    std::cout << "[Test 3.4] CNG packets emitted = " << (cng_after - cng_before)
              << ", wire RTP CNG = " << valid_cng_rtp << ". Done." << std::endl;
}

} // namespace

int main() {
    try {
        run_test_3_1_zk_stun_and_replay();
        run_test_3_2_active_probing_immunity();
        run_test_3_3_polymorphic_entropy_and_cross_session();
        run_test_3_4_media_pacer_cng();
    } catch (const std::exception& e) {
        std::cerr << "[EXCEPTION] " << e.what() << std::endl;
        return 1;
    }

    if (g_failures > 0) {
        std::cerr << "STAGE 3 TESTS FAILED (" << g_failures << " failures)" << std::endl;
        return 1;
    }
    std::cout << "ALL STAGE 3 TESTS PASSED" << std::endl;
    return 0;
}
