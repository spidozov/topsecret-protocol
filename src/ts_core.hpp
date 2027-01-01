#pragma once

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/srtp.h>
#include <openssl/hmac.h>
#include "ts_logger.hpp"
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/buffer.h>
#include <string>
#include <vector>
#include <array>
#include <deque>
#include <memory>
#include <cstdint>
#include <unordered_map>
#include <unordered_set>
#include <mutex>
#include <functional>
#include <queue>
#include <atomic>
#include <utility>
#include <boost/asio.hpp>

extern std::string g_obfuscate_profile;
double get_current_time_seconds();

struct ObfuscationProfile {
    std::string id;
    std::string name;
    std::string category; // "RU" or "GLOBAL"
    std::string sni;
    uint8_t payload_type;
    size_t min_padding;
    size_t max_padding;
    int max_participants;
    uint8_t audio_payload_type = 111;
    uint32_t clock_rate = 90000;
};

class ObfuscationProfileManager {
public:
    static ObfuscationProfileManager& instance();
    ObfuscationProfile get_profile(const std::string& profile_id) const;
    ObfuscationProfile get_profile_by_pt(uint8_t payload_type) const;
    bool is_valid_payload_type(uint8_t pt) const;
    const std::unordered_map<std::string, ObfuscationProfile>& get_all_profiles() const;

private:
    ObfuscationProfileManager();
    std::unordered_map<std::string, ObfuscationProfile> profiles_;
    std::unordered_map<uint8_t, ObfuscationProfile> pt_map_;
};

bool x25519_generate_keypair(std::array<uint8_t, 32>& out_priv, std::array<uint8_t, 32>& out_pub);
bool x25519_derive_shared(const uint8_t priv[32], const uint8_t peer_pub[32], uint8_t out_shared[32]);
bool derive_static_server_x25519(const std::string& key, const std::string& short_id,
                                 std::array<uint8_t, 32>& out_priv, std::array<uint8_t, 32>& out_pub);

bool is_stun_request(const uint8_t* data, size_t len, const std::string& key = "", const std::string& short_id = "");
bool is_stun_response(const uint8_t* data, size_t len);
std::vector<uint8_t> make_stun_request(std::array<uint8_t, 12>& out_tx_id,
                                       const std::string& key = "",
                                       const std::string& short_id = "",
                                       std::array<uint8_t, 32>* out_eph_priv = nullptr,
                                       std::array<uint8_t, 32>* out_static_shared = nullptr);
std::vector<uint8_t> make_stun_response(const uint8_t* tx_id);
std::vector<uint8_t> make_stun_response(const uint8_t* tx_id,
                                        const boost::asio::ip::udp::endpoint& mapped_ep,
                                        const std::array<uint8_t, 32>* server_eph_pub = nullptr);
bool extract_stun_nonce_pubkey(const uint8_t* data, size_t len, std::array<uint8_t, 32>& out_pub);

bool verify_stun_auth(const uint8_t* data, size_t len, const std::string& key, const std::string& short_id,
                      int64_t timestamp_sec = -1,
                      std::array<uint8_t, 32>* out_client_pub = nullptr,
                      std::array<uint8_t, 32>* out_static_shared = nullptr);
bool check_and_update_replay_cache(const uint8_t* tx_id, size_t len = 12);
void clear_replay_cache();

constexpr uint8_t CMD_CONNECT    = 1;
constexpr uint8_t CMD_DATA       = 2;
constexpr uint8_t CMD_CLOSE      = 3;
constexpr uint8_t CMD_ACK        = 4;
constexpr uint8_t CMD_KEEPALIVE  = 5;
constexpr uint8_t CMD_CONNECT_OK = 6;
constexpr uint8_t CMD_UDP_DATA   = 7;
constexpr uint8_t CMD_UDP_FRAGMENT = 8;

// Upper bound for a UDP receive buffer and the tunnel's framed UDP payload.
constexpr size_t kMaxUdpDatagramBytes = 65535;

enum class MuxRole { AUTO, CLIENT, SERVER };

struct RtpHeader {
    uint8_t version_flags;
    uint8_t payload_type;
    uint16_t seq_num;
    uint32_t timestamp;
    uint32_t ssrc;
};

class TSCrypto {
public:
    explicit TSCrypto(const std::string& passphrase);
    TSCrypto(const std::vector<uint8_t>& raw_aead_key, const std::vector<uint8_t>& raw_hp_key);
    ~TSCrypto() = default;

    static std::shared_ptr<TSCrypto> from_session_secrets(
        const std::array<uint8_t, 32>& pfs_shared,
        const std::array<uint8_t, 32>& static_shared,
        const std::string& psk,
        const uint8_t tx_id[12]);

    std::vector<uint8_t> encrypt(uint32_t seq, uint32_t ssrc, const std::vector<uint8_t>& payload);
    bool decrypt(const uint8_t* packet_data, size_t length, uint16_t& out_seq, uint32_t& out_ssrc, std::vector<uint8_t>& out_payload);

private:
    std::vector<uint8_t> key_;
    std::vector<uint8_t> hp_key_;
};

struct TSFrame {
    uint32_t stream_id;
    uint8_t command;
    uint32_t seq;
    uint32_t sack_mask = 0; // Selective ACK bitmap for fast retransmit
    std::vector<uint8_t> payload;

    std::vector<uint8_t> pack() const;
    static TSFrame unpack(const uint8_t* data, size_t size);
};

struct InFlightFrame {
    std::vector<uint8_t> packed_frame;
    boost::asio::ip::udp::endpoint dest_endpoint;
    double sent_time;
    int attempts;
    uint8_t command;
    uint32_t seq;
};

class ReliableMux : public std::enable_shared_from_this<ReliableMux> {
public:
    using FrameReceivedCallback = std::function<void(uint32_t stream_id, uint8_t command, std::vector<uint8_t> payload, const boost::asio::ip::udp::endpoint& sender)>;

    ReliableMux(boost::asio::io_context& io_context, uint16_t port, const std::string& key,
                MuxRole role = MuxRole::AUTO,
                boost::asio::ip::address_v4 bind_address = boost::asio::ip::address_v4::any());
    ~ReliableMux();

    void start();
    void stop();

    void send_frame_reliably(uint32_t stream_id, uint8_t command, std::vector<uint8_t> payload,
                             const boost::asio::ip::udp::endpoint& dest_endpoint,
                             std::function<void(bool success)> callback = nullptr);

    void set_on_receive_callback(FrameReceivedCallback cb) {
        std::lock_guard<std::mutex> lock(cb_mutex_);
        on_receive_cb_ = std::move(cb);
    }

    void init_stream(uint32_t stream_id);
    void init_stream(uint32_t stream_id, const boost::asio::ip::udp::endpoint& peer);
    void close_stream_locally(uint32_t stream_id);
    void close_stream_locally(uint32_t stream_id, const boost::asio::ip::udp::endpoint& peer);
    bool is_stream_closed(uint32_t stream_id) const;
    bool is_stream_closed(uint32_t stream_id, const boost::asio::ip::udp::endpoint& peer) const;

    boost::asio::ip::udp::socket& get_socket() { return socket_; }
    uint16_t get_local_port() const;

    void set_remote_endpoint(const boost::asio::ip::udp::endpoint& ep);
    void set_reality_config(const std::string& short_id, const std::string& reality_dest);
    bool is_connected(const boost::asio::ip::udp::endpoint& peer = {}) const;
    size_t get_peer_count() const;

    int get_active_participants() const { return active_participants_.load(); }
    const std::string& get_key() const { return key_; }
    size_t get_pending_frames(uint32_t stream_id) const;
    size_t get_pending_frames(uint32_t stream_id, const boost::asio::ip::udp::endpoint& peer) const;

    size_t get_reality_deflected_probes() const;
    size_t get_cng_packets_sent() const;
    size_t get_sack_acks_received() const;
    size_t get_retransmits_sent() const;
    bool has_session_crypto(const boost::asio::ip::udp::endpoint& peer = {}) const;
    const std::string& get_reality_dest() const;
    const std::string& get_reality_short_id() const;
    void trigger_pacer();

private:
    enum class MuxState {
        IDLE,
        STUN_HANDSHAKE,
        DTLS_HANDSHAKE,
        CONNECTED
    };

    struct QueuedPacket {
        std::vector<uint8_t> packet;
        boost::asio::ip::udp::endpoint dest;
        bool is_plaintext_frame = false;
    };

    struct PendingStunX25519 {
        std::array<uint8_t, 12> tx_id{};
        std::array<uint8_t, 32> eph_priv{};
        std::array<uint8_t, 32> static_shared{};
    };

    struct UdpReassembly {
        uint16_t total_size;
        std::vector<uint8_t> payload;
    };

    struct PeerSession {
        std::string key;
        boost::asio::ip::udp::endpoint endpoint;
        MuxState state = MuxState::IDLE;

        std::mutex dtls_mutex;
        SSL_CTX* ssl_ctx = nullptr;
        SSL* ssl = nullptr;
        BIO* read_bio = nullptr;
        BIO* write_bio = nullptr;

        std::mutex session_mutex;
        std::shared_ptr<TSCrypto> session_crypto;
        std::vector<PendingStunX25519> recent_stun_txs;
        std::vector<std::vector<uint8_t>> last_flight4_records;
        bool dtls_failed = false;
        bool received_srtp_data = false;
        double last_srtcp_sent_time = 0.0;
        double last_packet_sent_time = 0.0;
        std::queue<QueuedPacket> queued_packets;
        std::queue<QueuedPacket> paced_send_queue;

        std::unordered_map<uint32_t, uint32_t> send_seqs;
        std::unordered_map<uint32_t, uint32_t> expected_seqs;
        std::unordered_set<uint32_t> closed_streams;

        std::unordered_map<uint32_t, std::unordered_map<uint32_t, InFlightFrame>> send_buffers;
        std::unordered_map<uint32_t, std::unordered_map<uint32_t, TSFrame>> recv_buffers;
        std::unordered_map<uint32_t, UdpReassembly> udp_reassembly;
        std::unordered_map<uint32_t, std::unordered_map<uint32_t, std::function<void(bool)>>> ack_callbacks;
        std::unordered_map<uint32_t, std::pair<uint32_t, int>> sack_dup_counts;

        // Adaptive RTT & Retransmission metrics (Jacobson/Karn algorithm)
        double srtt = 0.050;
        double rttvar = 0.025;
        double rto = 0.090;

        std::atomic<uint64_t> rx_bytes_delta{0};
        std::atomic<uint64_t> tx_bytes_delta{0};
        std::atomic<uint32_t> rtp_seq{0};
        std::atomic<uint32_t> rtp_packets_sent{0};
        std::atomic<uint32_t> rtp_octets_sent{0};

        ~PeerSession();
    };

    static std::string endpoint_to_key(const boost::asio::ip::udp::endpoint& ep);
    std::shared_ptr<PeerSession> get_or_create_peer(const boost::asio::ip::udp::endpoint& ep);
    std::shared_ptr<PeerSession> find_peer(const boost::asio::ip::udp::endpoint& ep) const;
    std::vector<std::shared_ptr<PeerSession>> snapshot_peers() const;

    void start_receive();
    void handle_incoming_packet(const uint8_t* data, size_t length, const boost::asio::ip::udp::endpoint& sender);
    void send_ack(uint32_t stream_id, uint32_t ack_seq, uint32_t sack_mask,
                  const boost::asio::ip::udp::endpoint& dest, const std::shared_ptr<PeerSession>& peer);
    void send_raw_udp(const std::vector<uint8_t>& packet, const boost::asio::ip::udp::endpoint& dest,
                      const std::shared_ptr<PeerSession>& peer);
    void send_direct_udp(const std::vector<uint8_t>& packet, const boost::asio::ip::udp::endpoint& dest,
                         const std::shared_ptr<PeerSession>& peer);

    void start_retransmit_timer();
    void check_retransmissions(const boost::system::error_code& ec);

    void init_dtls_credentials();
    void init_dtls_for_peer(const std::shared_ptr<PeerSession>& peer);
    void do_dtls_handshake(const std::shared_ptr<PeerSession>& peer);
    void drain_dtls_control_locked(const std::shared_ptr<PeerSession>& peer);
    bool flush_write_bio_locked(const std::shared_ptr<PeerSession>& peer,
                                std::vector<std::vector<uint8_t>>* sent_packets_out = nullptr);
    void handle_stun_packet(const uint8_t* data, size_t length, const boost::asio::ip::udp::endpoint& sender,
                            const std::array<uint8_t, 32>* verified_client_pub = nullptr,
                            const std::array<uint8_t, 32>* verified_static_shared = nullptr);
    std::shared_ptr<TSCrypto> get_peer_crypto(const std::shared_ptr<PeerSession>& peer) const;
    void process_decrypted_packet(const uint8_t* data, size_t length, const boost::asio::ip::udp::endpoint& sender,
                                  std::vector<uint8_t> decrypted_payload = {});
    static bool assemble_udp_frame(PeerSession& peer, TSFrame& frame);

    void start_stun_timer();
    void send_stun_request(const std::shared_ptr<PeerSession>& peer);
    void send_srtcp_sender_report(const std::shared_ptr<PeerSession>& peer);

    void start_pacer_timer();
    void on_pacer_tick();
    void send_cng_packet(const std::shared_ptr<PeerSession>& peer);

    void start_reality_relay_receive();
    void handle_reality_response(const uint8_t* data, size_t length);
    void deflect_to_reality(const uint8_t* data, size_t length, const boost::asio::ip::udp::endpoint& sender);
    void ensure_reality_resolved();

    void start_bandwidth_timer();
    uint32_t pick_ssrc();
    static void update_peer_rtt(PeerSession& peer, double measured_rtt);
    static void init_stream_in_peer(PeerSession& peer, uint32_t stream_id);
    static void close_stream_in_peer(PeerSession& peer, uint32_t stream_id);

    FrameReceivedCallback get_receive_callback() const;

    bool is_server_ = false;
    bool has_remote_endpoint_ = false;

    std::string reality_short_id_;
    std::string reality_dest_;
    std::string dtls_session_token_;

    EVP_PKEY* dtls_pkey_ = nullptr;
    X509* dtls_cert_ = nullptr;

    boost::asio::steady_timer stun_timer_;
    boost::asio::steady_timer pacer_timer_;
    std::atomic<size_t> cng_packets_sent_{0};
    std::atomic<size_t> sack_acks_received_{0};
    std::atomic<size_t> retransmits_sent_{0};

    // Reality Active Probing Chameleon Relay
    std::atomic<size_t> reality_deflected_probes_{0};
    boost::asio::ip::udp::endpoint reality_endpoint_;
    boost::asio::ip::udp::socket reality_relay_socket_;
    boost::asio::ip::udp::endpoint reality_relay_sender_endpoint_;
    std::array<uint8_t, 65535> reality_relay_recv_buf_;
    bool reality_resolved_ = false;

    struct StunProbeRecord {
        boost::asio::ip::udp::endpoint prober_ep;
        double timestamp = 0.0;
    };
    mutable std::mutex reality_mutex_;
    std::unordered_map<std::string, StunProbeRecord> stun_probers_by_tx_;
    std::deque<std::pair<boost::asio::ip::udp::endpoint, double>> non_stun_probers_;

    std::vector<uint32_t> ssrc_pool_;
    std::atomic<int> active_participants_{1};
    std::atomic<uint64_t> total_rx_bytes_delta_{0};
    std::atomic<uint64_t> total_tx_bytes_delta_{0};
    boost::asio::steady_timer bandwidth_timer_;

    boost::asio::io_context& io_context_;
    boost::asio::ip::udp::socket socket_;
    boost::asio::ip::udp::endpoint remote_endpoint_;
    boost::asio::ip::udp::endpoint recv_sender_endpoint_;
    std::array<uint8_t, 65535> recv_buffer_;

    TSCrypto crypto_;
    std::string key_;
    uint32_t ssrc_ = 0;

    mutable std::mutex cb_mutex_;
    FrameReceivedCallback on_receive_cb_;

    mutable std::mutex state_mutex_;
    std::unordered_map<std::string, std::shared_ptr<PeerSession>> peers_;

    boost::asio::steady_timer retransmit_timer_;
    std::atomic<bool> is_running_{false};
};
