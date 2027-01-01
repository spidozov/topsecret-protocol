#include "ts_core.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#ifndef _WIN32
#include <sys/time.h>
#endif

std::string g_obfuscate_profile = "global";

namespace {

constexpr size_t kMaxMtuBytes = 1280;
constexpr size_t kMaxFramePayloadBytes = 1150;
constexpr size_t kMaxNonDataPayloadBytes = 1215;
constexpr size_t kUdpFragmentHeaderBytes = 4; // total length and byte offset, each uint16 (network order)
constexpr size_t kUdpFragmentDataBytes = kMaxFramePayloadBytes - kUdpFragmentHeaderBytes;

uint32_t compute_crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

void write_be16(uint8_t* dst, uint16_t val) {
    dst[0] = static_cast<uint8_t>((val >> 8) & 0xFF);
    dst[1] = static_cast<uint8_t>(val & 0xFF);
}

uint16_t read_be16(const uint8_t* src) {
    return (static_cast<uint16_t>(src[0]) << 8) | static_cast<uint16_t>(src[1]);
}

void write_be32(uint8_t* dst, uint32_t val) {
    dst[0] = static_cast<uint8_t>((val >> 24) & 0xFF);
    dst[1] = static_cast<uint8_t>((val >> 16) & 0xFF);
    dst[2] = static_cast<uint8_t>((val >> 8) & 0xFF);
    dst[3] = static_cast<uint8_t>(val & 0xFF);
}

void append_stun_attr(std::vector<uint8_t>& pkt, uint16_t type, const uint8_t* val, uint16_t len) {
    size_t pos = pkt.size();
    size_t padded_len = (static_cast<size_t>(len) + 3u) & ~static_cast<size_t>(3u);
    pkt.resize(pos + 4 + padded_len, 0);
    write_be16(pkt.data() + pos, type);
    write_be16(pkt.data() + pos + 2, len);
    if (len > 0 && val != nullptr) {
        std::memcpy(pkt.data() + pos + 4, val, len);
    }
}

void append_stun_fingerprint(std::vector<uint8_t>& pkt) {
    // RFC 5389 §15.5: Message Length in header MUST include the 8-byte FINGERPRINT attribute before CRC-32.
    uint16_t total_msg_len = static_cast<uint16_t>((pkt.size() + 8) - 20);
    write_be16(pkt.data() + 2, total_msg_len);
    uint32_t crc = compute_crc32(pkt.data(), pkt.size()) ^ 0x5354554Eu;
    uint8_t fp_bytes[4];
    write_be32(fp_bytes, crc);
    append_stun_attr(pkt, 0x8028, fp_bytes, 4);
}

bool hkdf_sha256(const uint8_t* ikm, size_t ikm_len,
                 const uint8_t* salt, size_t salt_len,
                 const uint8_t* info, size_t info_len,
                 uint8_t* okm, size_t okm_len) {
    if (!okm || okm_len == 0 || okm_len > 255 * 32) return false;

    // 1. Extract: PRK = HMAC-SHA256(salt, IKM)
    uint8_t prk[32];
    unsigned int prk_len = 0;
    static const uint8_t default_salt[32] = {0};
    const uint8_t* effective_salt = (salt && salt_len > 0) ? salt : default_salt;
    size_t effective_salt_len = (salt && salt_len > 0) ? salt_len : 32;

    if (!HMAC(EVP_sha256(), effective_salt, static_cast<int>(effective_salt_len),
              ikm, ikm_len, prk, &prk_len)) {
        return false;
    }

    // 2. Expand: T(1) = HMAC-SHA256(PRK, info || 0x01)
    uint8_t t[32];
    unsigned int t_len = 0;
    std::vector<uint8_t> expand_input;
    expand_input.reserve(info_len + 1);
    if (info && info_len > 0) {
        expand_input.insert(expand_input.end(), info, info + info_len);
    }
    expand_input.push_back(0x01);

    if (!HMAC(EVP_sha256(), prk, static_cast<int>(prk_len),
              expand_input.data(), expand_input.size(), t, &t_len)) {
        return false;
    }

    size_t copy_len = std::min(okm_len, static_cast<size_t>(t_len));
    std::memcpy(okm, t, copy_len);
    return true;
}

void derive_stun_auth_token(const std::string& key, const std::string& short_id,
                            uint64_t window, const uint8_t* salt4,
                            const uint8_t* ecdh_shared32, uint8_t* out_token8) {
    std::vector<uint8_t> ikm;
    ikm.reserve((ecdh_shared32 ? 32 : 0) + key.size());
    if (ecdh_shared32) {
        ikm.insert(ikm.end(), ecdh_shared32, ecdh_shared32 + 32);
    }
    ikm.insert(ikm.end(), key.begin(), key.end());

    uint8_t info[27];
    std::memcpy(info, "ts-stun-x25519:", 15);
    for (int i = 0; i < 8; ++i) {
        info[15 + i] = static_cast<uint8_t>((window >> (56 - 8 * i)) & 0xFFu);
    }
    std::memcpy(info + 23, salt4, 4);

    hkdf_sha256(
        ikm.data(), ikm.size(),
        reinterpret_cast<const uint8_t*>(short_id.data()), short_id.size(),
        info, sizeof(info),
        out_token8, 8);
}

bool compute_chacha20_hp_mask(const uint8_t hp_key[32], const uint8_t sample16[16], uint8_t out_mask[4]) {
    std::memset(out_mask, 0, 4);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    static const uint8_t zeros[4] = {0, 0, 0, 0};
    int out_len = 0;
    bool ok = (EVP_EncryptInit_ex(ctx, EVP_chacha20(), nullptr, hp_key, sample16) == 1) &&
              (EVP_EncryptUpdate(ctx, out_mask, &out_len, zeros, 4) == 1);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        ERR_clear_error();
        return false;
    }
    return true;
}

std::string derive_dtls_session_token(const std::string& key) {
    std::string input = key + ":dtls_id";
    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx) {
        if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
            EVP_DigestUpdate(ctx, input.data(), input.size()) == 1 &&
            EVP_DigestFinal_ex(ctx, digest, &digest_len) == 1) {
            EVP_MD_CTX_free(ctx);
            std::ostringstream oss;
            oss << std::hex << std::setfill('0');
            for (int i = 0; i < 4; ++i) {
                oss << std::setw(2) << static_cast<unsigned int>(digest[i]);
            }
            return oss.str();
        }
        EVP_MD_CTX_free(ctx);
    }
    return "00000000";
}

void derive_psk_bytes(const std::string& key, uint8_t* out_buf, unsigned int& out_len) {
    out_len = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx) {
        if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
            EVP_DigestUpdate(ctx, key.data(), key.size()) == 1) {
            EVP_DigestFinal_ex(ctx, out_buf, &out_len);
        }
        EVP_MD_CTX_free(ctx);
    }
}

int ts_sni_server_callback(SSL*, int*, void*) {
    return SSL_TLSEXT_ERR_OK;
}

#if OPENSSL_VERSION_NUMBER >= 0x10101000L
unsigned int ts_dtls_timer_cb(SSL*, unsigned int timer_us) {
    if (timer_us == 0) {
        return 250000; // 250ms initial DTLS retransmit
    }
    unsigned int doubled = timer_us * 2;
    return doubled > 4000000u ? 4000000u : doubled;
}
#endif

EVP_PKEY* generate_ecdsa_p256_key() {
    EVP_PKEY* pkey = nullptr;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    pkey = EVP_EC_gen("P-256");
    if (pkey) return pkey;
    ERR_clear_error();
#endif
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (pctx) {
        if (EVP_PKEY_keygen_init(pctx) > 0 &&
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) > 0) {
            EVP_PKEY_keygen(pctx, &pkey);
        }
        EVP_PKEY_CTX_free(pctx);
    }
    return pkey;
}

X509* generate_ephemeral_webrtc_cert(EVP_PKEY* pkey) {
    if (!pkey) return nullptr;
    X509* cert = X509_new();
    if (!cert) return nullptr;

    X509_set_version(cert, 2);
    uint32_t serial = 1;
    if (RAND_bytes(reinterpret_cast<uint8_t*>(&serial), sizeof(serial)) == 1) {
        serial &= 0x7FFFFFFFu;
        if (serial == 0) serial = 1;
    }
    ASN1_INTEGER_set(X509_get_serialNumber(cert), static_cast<long>(serial));
    X509_gmtime_adj(X509_get_notBefore(cert), -86400L);
    X509_gmtime_adj(X509_get_notAfter(cert), 31536000L);
    X509_set_pubkey(cert, pkey);

    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(
        name, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>("WebRTC"), -1, -1, 0);
    X509_set_issuer_name(cert, name);

    if (!X509_sign(cert, pkey, EVP_sha256())) {
        X509_free(cert);
        return nullptr;
    }
    return cert;
}

void configure_use_srtp(SSL_CTX* ctx) {
    if (SSL_CTX_set_tlsext_use_srtp(ctx, "SRTP_AEAD_CHACHA20_POLY1305:SRTP_AES128_CM_HMAC_SHA1_80") != 0) {
        ERR_clear_error();
        if (SSL_CTX_set_tlsext_use_srtp(ctx, "SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80") != 0) {
            ERR_clear_error();
            SSL_CTX_set_tlsext_use_srtp(ctx, "SRTP_AES128_CM_SHA1_80");
            ERR_clear_error();
        }
    }
}

struct ChunkAckTracker {
    std::atomic<size_t> remaining;
    std::atomic<bool> failed{false};
    std::mutex cb_mutex;
    std::function<void(bool)> user_cb;

    ChunkAckTracker(size_t count, std::function<void(bool)> cb)
        : remaining(count), user_cb(std::move(cb)) {}

    void on_chunk_done(bool ok) {
        if (!ok) {
            failed.store(true);
        }
        if (remaining.fetch_sub(1) == 1) {
            std::function<void(bool)> cb;
            {
                std::lock_guard<std::mutex> lock(cb_mutex);
                cb = std::move(user_cb);
            }
            if (cb) {
                cb(!failed.load());
            }
        }
    }
};

} // namespace

// --- ObfuscationProfileManager Implementation ---

ObfuscationProfileManager& ObfuscationProfileManager::instance() {
    static ObfuscationProfileManager mgr;
    return mgr;
}

ObfuscationProfileManager::ObfuscationProfileManager() {
    std::vector<ObfuscationProfile> list = {
        // --- RU Whitelist Services ---
        { "salute_jazz",      "SaluteJazz (Сбер)",     "RU",     "jazz.sber.ru",        0x61, 32,  256, 25, 111, 90000 },
        { "yandex_telemost",  "Яндекс.Телемост",       "RU",     "telemost.yandex.ru",  0x60, 32,  256, 20, 111, 90000 },
        { "kontur_talk",      "Контур.Толк 4K",        "RU",     "talk.kontur.ru",      0x68, 128, 512, 50, 111, 90000 },
        { "mts_link",         "МТС Линк Встречи",      "RU",     "mts-link.ru",         0x65, 40,  280, 25, 111, 90000 },
        { "express",          "eXpress Корпоративный", "RU",     "express.ms",          0x70, 32,  240, 20, 111, 90000 },

        // --- Global WebRTC / Video Call Services ---
        { "discord",          "Discord Voice/Video",   "GLOBAL", "gateway.discord.gg",  0x78, 64,  350, 40, 111, 90000 },
        { "zoom",             "Zoom Meetings",         "GLOBAL", "zoom.us",             0x62, 48,  300, 30, 111, 90000 },
        { "google_meet",      "Google Meet",           "GLOBAL", "meet.google.com",     0x74, 48,  320, 35, 111, 90000 },
        { "ms_teams",         "Microsoft Teams",       "GLOBAL", "teams.microsoft.com", 0x76, 56,  360, 35, 111, 90000 },
        { "jitsi_meet",       "Jitsi Meet WebRTC",     "GLOBAL", "meet.jit.si",         0x64, 24,  200, 25, 111, 90000 },
        { "global",           "Стандартный RTP",       "GLOBAL", "us-west.ts-node.net", 0x60, 16,  128, 10, 111, 90000 }
    };

    for (const auto& p : list) {
        profiles_[p.id] = p;
        pt_map_[p.payload_type] = p;
    }
}

ObfuscationProfile ObfuscationProfileManager::get_profile(const std::string& profile_id) const {
    auto it = profiles_.find(profile_id);
    if (it != profiles_.end()) return it->second;

    std::string lower;
    lower.reserve(profile_id.size());
    for (unsigned char ch : profile_id) {
        lower.push_back(static_cast<char>(std::tolower(ch)));
    }
    it = profiles_.find(lower);
    if (it != profiles_.end()) return it->second;

    if (lower == "yandex" || lower == "telemost") return profiles_.at("yandex_telemost");
    if (lower == "sber" || lower == "salute" || lower == "sberjazz") return profiles_.at("salute_jazz");
    if (lower == "mts") return profiles_.at("mts_link");
    if (lower == "kontur") return profiles_.at("kontur_talk");
    if (lower == "teams") return profiles_.at("ms_teams");
    if (lower == "meet" || lower == "google") return profiles_.at("google_meet");
    if (lower == "jitsi") return profiles_.at("jitsi_meet");
    return profiles_.at("global");
}

ObfuscationProfile ObfuscationProfileManager::get_profile_by_pt(uint8_t payload_type) const {
    auto it = pt_map_.find(payload_type);
    if (it != pt_map_.end()) return it->second;
    return profiles_.at("global");
}

bool ObfuscationProfileManager::is_valid_payload_type(uint8_t pt) const {
    return pt_map_.find(pt) != pt_map_.end();
}

const std::unordered_map<std::string, ObfuscationProfile>& ObfuscationProfileManager::get_all_profiles() const {
    return profiles_;
}

// --- TSCrypto Implementation ---

TSCrypto::TSCrypto(const std::string& passphrase) {
    key_.resize(32);
    hp_key_.resize(32);
    unsigned int key_len = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx) {
        EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
        EVP_DigestUpdate(ctx, passphrase.data(), passphrase.size());
        EVP_DigestFinal_ex(ctx, key_.data(), &key_len);
        EVP_MD_CTX_free(ctx);
    }

    static const uint8_t hp_info[] = "ts-v2-header-protection";
    hkdf_sha256(key_.data(), 32, nullptr, 0, hp_info, sizeof(hp_info) - 1, hp_key_.data(), 32);
}

TSCrypto::TSCrypto(const std::vector<uint8_t>& raw_aead_key, const std::vector<uint8_t>& raw_hp_key)
    : key_(raw_aead_key), hp_key_(raw_hp_key) {
    if (key_.size() != 32) key_.resize(32, 0);
    if (hp_key_.size() != 32) hp_key_.resize(32, 0);
}

std::shared_ptr<TSCrypto> TSCrypto::from_session_secrets(
    const std::array<uint8_t, 32>& pfs_shared,
    const std::array<uint8_t, 32>& static_shared,
    const std::string& psk,
    const uint8_t tx_id[12]) {
    std::vector<uint8_t> ikm;
    ikm.reserve(64 + psk.size());
    ikm.insert(ikm.end(), pfs_shared.begin(), pfs_shared.end());
    ikm.insert(ikm.end(), static_shared.begin(), static_shared.end());
    ikm.insert(ikm.end(), psk.begin(), psk.end());

    std::vector<uint8_t> aead_key(32, 0);
    std::vector<uint8_t> hp_key(32, 0);
    static const uint8_t kAeadInfo[] = "ts-v2-session-aead-key";
    static const uint8_t kHpInfo[] = "ts-v2-session-hp-key";

    hkdf_sha256(ikm.data(), ikm.size(), tx_id, 12, kAeadInfo, sizeof(kAeadInfo) - 1, aead_key.data(), 32);
    hkdf_sha256(ikm.data(), ikm.size(), tx_id, 12, kHpInfo, sizeof(kHpInfo) - 1, hp_key.data(), 32);
    return std::make_shared<TSCrypto>(aead_key, hp_key);
}

std::vector<uint8_t> TSCrypto::encrypt(uint32_t seq, uint32_t ssrc, const std::vector<uint8_t>& payload) {
    std::array<uint8_t, 12> nonce{};
    RAND_bytes(nonce.data(), static_cast<int>(nonce.size()));

    ObfuscationProfile prof = ObfuscationProfileManager::instance().get_profile(g_obfuscate_profile);

    // 20-byte WebRTC RTP header: 12B base RTP (V=2,P=0,X=1,CC=0 -> 0x90) + 8B RFC 8285 One-Byte Extension
    std::array<uint8_t, 20> rtp_hdr{};
    rtp_hdr[0] = 0x90;
    rtp_hdr[1] = prof.payload_type;

    uint16_t seq_short = static_cast<uint16_t>(seq & 0xFFFFu);
    write_be16(rtp_hdr.data() + 2, seq_short);

    uint32_t ts_step = (prof.clock_rate >= 50u) ? (prof.clock_rate / 50u) : 1800u;
    uint32_t timestamp = static_cast<uint32_t>(seq) * ts_step;
    write_be32(rtp_hdr.data() + 4, timestamp);
    write_be32(rtp_hdr.data() + 8, ssrc);

    // RFC 8285 One-Byte Header Extension: 0xBE, 0xDE, 0x00, 0x01, 0x10, 0x7F, 0x00, 0x00
    rtp_hdr[12] = 0xBE;
    rtp_hdr[13] = 0xDE;
    rtp_hdr[14] = 0x00;
    rtp_hdr[15] = 0x01;
    rtp_hdr[16] = 0x10;
    rtp_hdr[17] = 0x7F;
    rtp_hdr[18] = 0x00;
    rtp_hdr[19] = 0x00;

    // Packet overhead = 20B RTP+Ext + 12B Nonce + 2B padding_size + 16B AEAD Tag = 50B
    constexpr size_t kPacketFixedOverhead = 20 + 12 + 2 + 16;
    uint16_t padding_size = 0;
    if (kPacketFixedOverhead + payload.size() < kMaxMtuBytes) {
        size_t max_allowed = kMaxMtuBytes - (kPacketFixedOverhead + payload.size());
        size_t min_pad = std::min(prof.min_padding, max_allowed);
        size_t max_pad = std::min(prof.max_padding, max_allowed);
        if (max_pad < min_pad) {
            max_pad = min_pad;
        }
        thread_local std::mt19937 gen([]() {
            std::random_device rd;
            return rd();
        }());
        std::uniform_int_distribution<size_t> dis(min_pad, max_pad);
        padding_size = static_cast<uint16_t>(dis(gen));
    }

    std::vector<uint8_t> padded_payload;
    padded_payload.resize(payload.size() + padding_size + 2);
    if (!payload.empty()) {
        std::memcpy(padded_payload.data(), payload.data(), payload.size());
    }
    if (padding_size > 0) {
        RAND_bytes(padded_payload.data() + payload.size(), padding_size);
    }
    write_be16(padded_payload.data() + payload.size() + padding_size, padding_size);

    std::vector<uint8_t> ciphertext(padded_payload.size());
    std::array<uint8_t, 16> tag{};

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return {};

    int out_len = 0;
    bool ok = (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1) &&
              (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1) &&
              (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key_.data(), nonce.data()) == 1) &&
              (EVP_EncryptUpdate(ctx, nullptr, &out_len, rtp_hdr.data(), static_cast<int>(rtp_hdr.size())) == 1);

    if (ok && !padded_payload.empty()) {
        ok = (EVP_EncryptUpdate(ctx, ciphertext.data(), &out_len, padded_payload.data(), static_cast<int>(padded_payload.size())) == 1);
    }

    if (ok) {
        ok = (EVP_EncryptFinal_ex(ctx, nullptr, &out_len) == 1) &&
             (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag.data()) == 1);
    }

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        ERR_clear_error();
        return {};
    }

    // RFC 9001 §5.4.4 / RFC 6904 Polymorphic ChaCha20 Header Protection:
    // Sample 16 bytes from AEAD tag (counter[0..3] || nonce[4..15]) and XOR-mask RFC 8285 extension payload
    uint8_t hp_mask[4] = {0, 0, 0, 0};
    compute_chacha20_hp_mask(hp_key_.data(), tag.data(), hp_mask);
    for (size_t i = 0; i < 4; ++i) {
        rtp_hdr[16 + i] ^= hp_mask[i];
    }

    std::vector<uint8_t> packet;
    packet.reserve(rtp_hdr.size() + nonce.size() + ciphertext.size() + tag.size());
    packet.insert(packet.end(), rtp_hdr.begin(), rtp_hdr.end());
    packet.insert(packet.end(), nonce.begin(), nonce.end());
    packet.insert(packet.end(), ciphertext.begin(), ciphertext.end());
    packet.insert(packet.end(), tag.begin(), tag.end());

    return packet;
}

bool TSCrypto::decrypt(const uint8_t* packet_data, size_t length, uint16_t& out_seq, uint32_t& out_ssrc, std::vector<uint8_t>& out_payload) {
    out_payload.clear();
    if (!packet_data || length < 12) return false;

    if ((packet_data[0] & 0xC0u) != 0x80u) {
        return false;
    }

    uint8_t pt = packet_data[1] & 0x7Fu;
    if (!ObfuscationProfileManager::instance().is_valid_payload_type(pt)) {
        return false;
    }

    size_t csrc_count = static_cast<size_t>(packet_data[0] & 0x0Fu);
    size_t hdr_len = 12 + csrc_count * 4;
    if (length < hdr_len) return false;

    bool has_ext = (packet_data[0] & 0x10u) != 0;
    if (has_ext) {
        if (length < hdr_len + 4) return false;
        if (packet_data[hdr_len] != 0xBE || packet_data[hdr_len + 1] != 0xDE) {
            return false;
        }
        uint16_t ext_words = (static_cast<uint16_t>(packet_data[hdr_len + 2]) << 8) |
                              static_cast<uint16_t>(packet_data[hdr_len + 3]);
        hdr_len += 4 + static_cast<size_t>(ext_words) * 4;
    }

    // Need at least hdr_len + 12B nonce + 2B padding_size + 16B tag
    if (length < hdr_len + 12 + 2 + 16) {
        return false;
    }

    out_seq = (static_cast<uint16_t>(packet_data[2]) << 8) | static_cast<uint16_t>(packet_data[3]);
    out_ssrc = (static_cast<uint32_t>(packet_data[8]) << 24) |
               (static_cast<uint32_t>(packet_data[9]) << 16) |
               (static_cast<uint32_t>(packet_data[10]) << 8) |
               static_cast<uint32_t>(packet_data[11]);

    const uint8_t* nonce = packet_data + hdr_len;
    size_t ciphertext_len = length - hdr_len - 12 - 16;
    const uint8_t* ciphertext = packet_data + hdr_len + 12;
    const uint8_t* tag = packet_data + hdr_len + 12 + ciphertext_len;

    // Unmask RFC 9001 §5.4.4 ChaCha20 Header Protection before AEAD AAD check
    std::vector<uint8_t> unmasked_hdr(packet_data, packet_data + hdr_len);
    if (has_ext && hdr_len >= 20) {
        uint8_t hp_mask[4] = {0, 0, 0, 0};
        compute_chacha20_hp_mask(hp_key_.data(), tag, hp_mask);
        for (size_t i = 0; i < 4; ++i) {
            unmasked_hdr[hdr_len - 4 + i] ^= hp_mask[i];
        }
    }

    out_payload.resize(ciphertext_len);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        out_payload.clear();
        return false;
    }

    int out_len = 0;
    int success =
        (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1) &&
        (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1) &&
        (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key_.data(), nonce) == 1) &&
        (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, const_cast<uint8_t*>(tag)) == 1) &&
        (EVP_DecryptUpdate(ctx, nullptr, &out_len, unmasked_hdr.data(), static_cast<int>(unmasked_hdr.size())) == 1)
            ? 1 : 0;

    int total_plain_len = 0;
    if (success > 0 && ciphertext_len > 0) {
        success = EVP_DecryptUpdate(ctx, out_payload.data(), &out_len, ciphertext, static_cast<int>(ciphertext_len));
        total_plain_len += out_len;
    }

    if (success > 0) {
        success = EVP_DecryptFinal_ex(ctx, out_payload.data() + total_plain_len, &out_len);
        total_plain_len += out_len;
    }

    EVP_CIPHER_CTX_free(ctx);

    if (success <= 0) {
        ERR_clear_error();
        out_payload.clear();
        return false;
    }

    out_payload.resize(static_cast<size_t>(total_plain_len));
    if (out_payload.size() < 2) {
        out_payload.clear();
        return false;
    }

    size_t n = out_payload.size();
    uint16_t padding_size = (static_cast<uint16_t>(out_payload[n - 2]) << 8) |
                             static_cast<uint16_t>(out_payload[n - 1]);
    if (n < static_cast<size_t>(padding_size) + 2) {
        out_payload.clear();
        return false;
    }

    out_payload.resize(n - static_cast<size_t>(padding_size) - 2);
    return true;
}

// --- TSFrame Implementation ---

std::vector<uint8_t> TSFrame::pack() const {
    if (payload.size() > 65535u) {
        throw std::length_error("TSFrame payload exceeds 65535 bytes");
    }
    std::vector<uint8_t> data(15 + payload.size());

    write_be32(data.data(), stream_id);
    data[4] = command;
    write_be32(data.data() + 5, seq);
    write_be32(data.data() + 9, sack_mask);
    write_be16(data.data() + 13, static_cast<uint16_t>(payload.size()));

    if (!payload.empty()) {
        std::memcpy(data.data() + 15, payload.data(), payload.size());
    }
    return data;
}

TSFrame TSFrame::unpack(const uint8_t* data, size_t size) {
    if (!data || size < 15) {
        throw std::invalid_argument("Frame header too short or null data");
    }

    TSFrame f;
    f.stream_id = (static_cast<uint32_t>(data[0]) << 24) |
                  (static_cast<uint32_t>(data[1]) << 16) |
                  (static_cast<uint32_t>(data[2]) << 8)  |
                  static_cast<uint32_t>(data[3]);
    f.command = data[4];
    f.seq = (static_cast<uint32_t>(data[5]) << 24) |
            (static_cast<uint32_t>(data[6]) << 16) |
            (static_cast<uint32_t>(data[7]) << 8)  |
            static_cast<uint32_t>(data[8]);

    f.sack_mask = (static_cast<uint32_t>(data[9]) << 24)  |
                  (static_cast<uint32_t>(data[10]) << 16) |
                  (static_cast<uint32_t>(data[11]) << 8)  |
                  static_cast<uint32_t>(data[12]);

    uint16_t len = read_be16(data + 13);
    if (size < static_cast<size_t>(15) + len) {
        throw std::invalid_argument("Frame payload truncated");
    }

    f.payload.assign(data + 15, data + 15 + len);
    return f;
}

// --- Time & RFC 5389 STUN Helpers ---

double get_current_time_seconds() {
    auto now = std::chrono::steady_clock::now();
    return std::chrono::duration<double>(now.time_since_epoch()).count();
}

static bool has_valid_stun_header(const uint8_t* data, size_t len) {
    if (!data || len < 20) return false;
    if (data[4] != 0x21 || data[5] != 0x12 || data[6] != 0xA4 || data[7] != 0x42) {
        return false;
    }
    uint16_t msg_len = (static_cast<uint16_t>(data[2]) << 8) | static_cast<uint16_t>(data[3]);
    if ((msg_len & 0x03u) != 0) return false;
    return static_cast<size_t>(20) + msg_len <= len;
}

struct ReplayCacheEntry {
    std::array<uint8_t, 12> tx_id;
    double expire_time;
};

static std::mutex g_replay_mutex;
static std::vector<ReplayCacheEntry> g_replay_cache;

bool check_and_update_replay_cache(const uint8_t* tx_id, size_t len) {
    if (!tx_id || len < 12) return false;
    double now = get_current_time_seconds();
    std::lock_guard<std::mutex> lock(g_replay_mutex);

    // Evict expired entries (TTL 120s)
    g_replay_cache.erase(
        std::remove_if(g_replay_cache.begin(), g_replay_cache.end(),
                       [now](const ReplayCacheEntry& e) { return e.expire_time <= now; }),
        g_replay_cache.end());

    for (const auto& e : g_replay_cache) {
        if (std::memcmp(e.tx_id.data(), tx_id, 12) == 0) {
            return false; // Replay detected!
        }
    }

    ReplayCacheEntry entry;
    std::memcpy(entry.tx_id.data(), tx_id, 12);
    entry.expire_time = now + 120.0;
    g_replay_cache.push_back(entry);
    return true;
}

void clear_replay_cache() {
    std::lock_guard<std::mutex> lock(g_replay_mutex);
    g_replay_cache.clear();
}

bool x25519_generate_keypair(std::array<uint8_t, 32>& out_priv, std::array<uint8_t, 32>& out_pub) {
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    if (!pctx) return false;
    EVP_PKEY* pkey = nullptr;
    bool ok = (EVP_PKEY_keygen_init(pctx) > 0) && (EVP_PKEY_keygen(pctx, &pkey) > 0) && pkey != nullptr;
    EVP_PKEY_CTX_free(pctx);
    if (!ok) {
        ERR_clear_error();
        return false;
    }
    size_t priv_len = 32;
    size_t pub_len = 32;
    ok = (EVP_PKEY_get_raw_private_key(pkey, out_priv.data(), &priv_len) == 1 && priv_len == 32) &&
         (EVP_PKEY_get_raw_public_key(pkey, out_pub.data(), &pub_len) == 1 && pub_len == 32);
    EVP_PKEY_free(pkey);
    if (!ok) ERR_clear_error();
    return ok;
}

bool x25519_derive_shared(const uint8_t priv[32], const uint8_t peer_pub[32], uint8_t out_shared[32]) {
    if (!priv || !peer_pub || !out_shared) return false;
    EVP_PKEY* my_key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv, 32);
    EVP_PKEY* their_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_pub, 32);
    if (!my_key || !their_key) {
        if (my_key) EVP_PKEY_free(my_key);
        if (their_key) EVP_PKEY_free(their_key);
        ERR_clear_error();
        return false;
    }
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(my_key, nullptr);
    size_t secret_len = 32;
    bool ok = ctx &&
              (EVP_PKEY_derive_init(ctx) > 0) &&
              (EVP_PKEY_derive_set_peer(ctx, their_key) > 0) &&
              (EVP_PKEY_derive(ctx, out_shared, &secret_len) > 0) &&
              (secret_len == 32);
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(my_key);
    EVP_PKEY_free(their_key);
    if (!ok) ERR_clear_error();
    return ok;
}

bool derive_static_server_x25519(const std::string& key, const std::string& short_id,
                                 std::array<uint8_t, 32>& out_priv, std::array<uint8_t, 32>& out_pub) {
    static const uint8_t kInfo[] = "ts-v2-x25519-server-static";
    if (!hkdf_sha256(
            reinterpret_cast<const uint8_t*>(key.data()), key.size(),
            reinterpret_cast<const uint8_t*>(short_id.data()), short_id.size(),
            kInfo, sizeof(kInfo) - 1, out_priv.data(), 32)) {
        return false;
    }
    // RFC 7748 X25519 scalar clamping
    out_priv[0] &= 248;
    out_priv[31] &= 127;
    out_priv[31] |= 64;

    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, out_priv.data(), 32);
    if (!pkey) {
        ERR_clear_error();
        return false;
    }
    size_t pub_len = 32;
    bool ok = (EVP_PKEY_get_raw_public_key(pkey, out_pub.data(), &pub_len) == 1 && pub_len == 32);
    EVP_PKEY_free(pkey);
    if (!ok) ERR_clear_error();
    return ok;
}

bool extract_stun_nonce_pubkey(const uint8_t* data, size_t len, std::array<uint8_t, 32>& out_pub) {
    if (!has_valid_stun_header(data, len)) return false;
    uint16_t msg_len = (static_cast<uint16_t>(data[2]) << 8) | static_cast<uint16_t>(data[3]);
    size_t end = static_cast<size_t>(20) + msg_len;
    if (end > len) return false;

    size_t pos = 20;
    while (pos + 4 <= end) {
        uint16_t attr_type = (static_cast<uint16_t>(data[pos]) << 8) | static_cast<uint16_t>(data[pos + 1]);
        uint16_t attr_len = (static_cast<uint16_t>(data[pos + 2]) << 8) | static_cast<uint16_t>(data[pos + 3]);
        pos += 4;
        size_t padded = (static_cast<size_t>(attr_len) + 3u) & ~static_cast<size_t>(3u);
        if (pos + padded > end) break;
        if (attr_type == 0x0015 && attr_len == 32) { // RFC 5389 NONCE carrying 32B X25519 ephemeral pubkey
            std::memcpy(out_pub.data(), data + pos, 32);
            return true;
        }
        pos += padded;
    }
    return false;
}

bool verify_stun_auth(const uint8_t* data, size_t len, const std::string& key, const std::string& short_id,
                      int64_t timestamp_sec,
                      std::array<uint8_t, 32>* out_client_pub,
                      std::array<uint8_t, 32>* out_static_shared) {
    if (!has_valid_stun_header(data, len) || len < 20) return false;
    if (data[0] != 0x00 || data[1] != 0x01) return false; // Binding Request

    if (key.empty()) return true;

    std::array<uint8_t, 32> client_pub{};
    if (!extract_stun_nonce_pubkey(data, len, client_pub)) {
        return false;
    }

    std::array<uint8_t, 32> srv_priv{}, srv_pub{};
    if (!derive_static_server_x25519(key, short_id, srv_priv, srv_pub)) {
        return false;
    }

    std::array<uint8_t, 32> ecdh_shared{};
    if (!x25519_derive_shared(srv_priv.data(), client_pub.data(), ecdh_shared.data())) {
        return false;
    }

    const uint8_t* tx_id = data + 8;
    const uint8_t* salt = tx_id;
    const uint8_t* received_token = tx_id + 4;

    uint64_t now_sec = 0;
    if (timestamp_sec >= 0) {
        now_sec = static_cast<uint64_t>(timestamp_sec);
    } else {
        auto now_sys = std::chrono::system_clock::now().time_since_epoch();
        now_sec = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(now_sys).count());
    }

    uint64_t w_curr = now_sec / 30u;
    bool match = false;

    // Check window [-60s, +60s] (5 candidate windows: w_curr - 2 .. w_curr + 2)
    for (int64_t delta = -2; delta <= 2; ++delta) {
        int64_t w_cand = static_cast<int64_t>(w_curr) + delta;
        if (w_cand < 0) continue;
        uint8_t expected_token[8];
        derive_stun_auth_token(key, short_id, static_cast<uint64_t>(w_cand), salt, ecdh_shared.data(), expected_token);
        if (CRYPTO_memcmp(received_token, expected_token, 8) == 0) {
            match = true;
            break;
        }
    }

    if (!match) return false;

    // Check anti-replay cache
    if (!check_and_update_replay_cache(tx_id, 12)) {
        return false;
    }

    if (out_client_pub) *out_client_pub = client_pub;
    if (out_static_shared) *out_static_shared = ecdh_shared;
    return true;
}

bool is_stun_request(const uint8_t* data, size_t len, const std::string& key, const std::string& short_id) {
    if (!has_valid_stun_header(data, len) || data[0] != 0x00 || data[1] != 0x01) {
        return false;
    }
    if (!key.empty()) {
        return verify_stun_auth(data, len, key, short_id);
    }
    return true;
}

bool is_stun_response(const uint8_t* data, size_t len) {
    return has_valid_stun_header(data, len) && data[0] == 0x01 && data[1] == 0x01;
}

std::vector<uint8_t> make_stun_request(std::array<uint8_t, 12>& out_tx_id,
                                       const std::string& key,
                                       const std::string& short_id,
                                       std::array<uint8_t, 32>* out_eph_priv,
                                       std::array<uint8_t, 32>* out_static_shared) {
    std::vector<uint8_t> pkt(20, 0);
    pkt[0] = 0x00; pkt[1] = 0x01; // Binding Request
    pkt[2] = 0x00; pkt[3] = 0x00; // Message Length (populated before FINGERPRINT)
    pkt[4] = 0x21; pkt[5] = 0x12; pkt[6] = 0xA4; pkt[7] = 0x42; // Magic Cookie

    std::array<uint8_t, 32> eph_priv{}, eph_pub{};
    bool have_x25519 = false;

    if (!key.empty()) {
        std::array<uint8_t, 32> srv_priv{}, srv_pub{}, ecdh_shared{};
        if (x25519_generate_keypair(eph_priv, eph_pub) &&
            derive_static_server_x25519(key, short_id, srv_priv, srv_pub) &&
            x25519_derive_shared(eph_priv.data(), srv_pub.data(), ecdh_shared.data())) {
            have_x25519 = true;
            uint8_t salt[4];
            RAND_bytes(salt, 4);
            std::memcpy(out_tx_id.data(), salt, 4);

            auto now_sys = std::chrono::system_clock::now().time_since_epoch();
            uint64_t now_sec = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(now_sys).count());
            uint64_t window = now_sec / 30u;

            derive_stun_auth_token(key, short_id, window, salt, ecdh_shared.data(), out_tx_id.data() + 4);
            if (out_eph_priv) *out_eph_priv = eph_priv;
            if (out_static_shared) *out_static_shared = ecdh_shared;
        } else {
            RAND_bytes(out_tx_id.data(), 12);
        }
    } else {
        RAND_bytes(out_tx_id.data(), 12);
    }
    std::memcpy(pkt.data() + 8, out_tx_id.data(), 12);

    // USERNAME (0x0006): authentic WebRTC ICE ufrag pair "<4chars>:<4chars>"
    static constexpr char kAlphaNum[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    uint8_t rand_ufrag[8];
    RAND_bytes(rand_ufrag, sizeof(rand_ufrag));
    char username[9];
    for (int i = 0; i < 4; ++i) {
        username[i] = kAlphaNum[rand_ufrag[i] % (sizeof(kAlphaNum) - 1)];
        username[5 + i] = kAlphaNum[rand_ufrag[4 + i] % (sizeof(kAlphaNum) - 1)];
    }
    username[4] = ':';
    append_stun_attr(pkt, 0x0006, reinterpret_cast<const uint8_t*>(username), 9);

    if (have_x25519) {
        // RFC 5389 NONCE (0x0015): 32-byte ephemeral X25519 public key (indistinguishable from random nonce)
        append_stun_attr(pkt, 0x0015, eph_pub.data(), 32);
    }

    // ICE-CONTROLLED (0x8029): 8-byte random tie-breaker
    uint8_t tie_breaker[8];
    RAND_bytes(tie_breaker, sizeof(tie_breaker));
    append_stun_attr(pkt, 0x8029, tie_breaker, 8);

    // SOFTWARE (0x8022)
    static constexpr char kSoftware[] = "WebRTC";
    append_stun_attr(pkt, 0x8022, reinterpret_cast<const uint8_t*>(kSoftware), 6);

    // FINGERPRINT (0x8028): CRC32 ^ 0x5354554E
    append_stun_fingerprint(pkt);
    return pkt;
}

std::vector<uint8_t> make_stun_response(const uint8_t* tx_id) {
    return make_stun_response(tx_id, boost::asio::ip::udp::endpoint{}, nullptr);
}

std::vector<uint8_t> make_stun_response(const uint8_t* tx_id,
                                        const boost::asio::ip::udp::endpoint& mapped_ep,
                                        const std::array<uint8_t, 32>* server_eph_pub) {
    std::vector<uint8_t> pkt(20, 0);
    pkt[0] = 0x01; pkt[1] = 0x01; // Binding Success Response
    pkt[2] = 0x00; pkt[3] = 0x00; // Message Length (populated before FINGERPRINT)
    pkt[4] = 0x21; pkt[5] = 0x12; pkt[6] = 0xA4; pkt[7] = 0x42; // Magic Cookie
    if (tx_id) {
        std::memcpy(pkt.data() + 8, tx_id, 12);
    }

    // XOR-MAPPED-ADDRESS (0x0020)
    uint16_t port = mapped_ep.port() != 0 ? mapped_ep.port() : 19302;
    uint16_t xor_port = port ^ 0x2112u;

    if (mapped_ep.address().is_v6()) {
        std::array<uint8_t, 20> xaddr{};
        xaddr[0] = 0x00;
        xaddr[1] = 0x02; // IPv6
        write_be16(xaddr.data() + 2, xor_port);
        auto v6_bytes = mapped_ep.address().to_v6().to_bytes();
        for (size_t i = 0; i < 4; ++i) {
            xaddr[4 + i] = v6_bytes[i] ^ pkt[4 + i];
        }
        for (size_t i = 0; i < 12; ++i) {
            xaddr[8 + i] = v6_bytes[4 + i] ^ pkt[8 + i];
        }
        append_stun_attr(pkt, 0x0020, xaddr.data(), static_cast<uint16_t>(xaddr.size()));
    } else {
        std::array<uint8_t, 8> xaddr{};
        xaddr[0] = 0x00;
        xaddr[1] = 0x01; // IPv4
        write_be16(xaddr.data() + 2, xor_port);
        boost::asio::ip::address_v4::bytes_type v4_bytes{ 127, 0, 0, 1 };
        if (!mapped_ep.address().is_unspecified()) {
            v4_bytes = mapped_ep.address().to_v4().to_bytes();
        }
        xaddr[4] = v4_bytes[0] ^ 0x21;
        xaddr[5] = v4_bytes[1] ^ 0x12;
        xaddr[6] = v4_bytes[2] ^ 0xA4;
        xaddr[7] = v4_bytes[3] ^ 0x42;
        append_stun_attr(pkt, 0x0020, xaddr.data(), static_cast<uint16_t>(xaddr.size()));
    }

    if (server_eph_pub) {
        // RFC 5389 NONCE (0x0015): 32-byte server ephemeral X25519 public key for PFS
        append_stun_attr(pkt, 0x0015, server_eph_pub->data(), 32);
    }

    // SOFTWARE (0x8022)
    static constexpr char kSoftware[] = "WebRTC";
    append_stun_attr(pkt, 0x8022, reinterpret_cast<const uint8_t*>(kSoftware), 6);

    // FINGERPRINT (0x8028): CRC32 ^ 0x5354554E
    append_stun_fingerprint(pkt);
    return pkt;
}

// --- PSK Callbacks (Fallback only, zero plaintext signatures) ---

static unsigned int ts_psk_client_callback(
    SSL* ssl, const char*, char* identity, unsigned int max_identity_len,
    unsigned char* psk, unsigned int max_psk_len) {
    ReliableMux* mux = static_cast<ReliableMux*>(SSL_get_app_data(ssl));
    if (!mux) return 0;

    std::string token = derive_dtls_session_token(mux->get_key());
    if (token.length() >= max_identity_len) return 0;
    std::memcpy(identity, token.c_str(), token.length() + 1);

    uint8_t psk_bytes[EVP_MAX_MD_SIZE];
    unsigned int key_len = 0;
    derive_psk_bytes(mux->get_key(), psk_bytes, key_len);
    if (key_len == 0 || key_len > max_psk_len) return 0;
    std::memcpy(psk, psk_bytes, key_len);
    return key_len;
}

static unsigned int ts_psk_server_callback(
    SSL* ssl, const char* identity, unsigned char* psk, unsigned int max_psk_len) {
    ReliableMux* mux = static_cast<ReliableMux*>(SSL_get_app_data(ssl));
    if (!mux || !identity) return 0;

    std::string expected_token = derive_dtls_session_token(mux->get_key());
    if (std::strcmp(identity, expected_token.c_str()) != 0) {
        return 0;
    }

    uint8_t psk_bytes[EVP_MAX_MD_SIZE];
    unsigned int key_len = 0;
    derive_psk_bytes(mux->get_key(), psk_bytes, key_len);
    if (key_len == 0 || key_len > max_psk_len) return 0;
    std::memcpy(psk, psk_bytes, key_len);
    return key_len;
}

// --- PeerSession Destructor ---

ReliableMux::PeerSession::~PeerSession() {
    std::lock_guard<std::mutex> lock(dtls_mutex);
    if (ssl) {
        SSL_free(ssl);
        ssl = nullptr;
        read_bio = nullptr;
        write_bio = nullptr;
    }
    if (ssl_ctx) {
        SSL_CTX_free(ssl_ctx);
        ssl_ctx = nullptr;
    }
}

// --- ReliableMux Implementation ---

ReliableMux::ReliableMux(boost::asio::io_context& io_context, uint16_t port, const std::string& key,
                         MuxRole role, boost::asio::ip::address_v4 bind_address)
    : stun_timer_(io_context),
      pacer_timer_(io_context),
      bandwidth_timer_(io_context),
      io_context_(io_context),
      socket_(io_context, boost::asio::ip::udp::endpoint(bind_address, port)),
      reality_relay_socket_(io_context),
      crypto_(key),
      key_(key),
      retransmit_timer_(io_context) {

    reality_short_id_ = "0102030405060708";
    reality_dest_ = "stun.l.google.com:19302";

    boost::system::error_code ec;
    socket_.set_option(boost::asio::socket_base::receive_buffer_size(8 * 1024 * 1024), ec);
    socket_.set_option(boost::asio::socket_base::send_buffer_size(8 * 1024 * 1024), ec);

    reality_relay_socket_.open(boost::asio::ip::udp::v4(), ec);
    if (!ec) {
        reality_relay_socket_.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::udp::v4(), 0), ec);
    }

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint32_t> dis(1, 0xFFFFFFFFu);
    ssrc_ = dis(gen);
    ssrc_pool_.push_back(ssrc_);
    for (int i = 0; i < 24; ++i) {
        ssrc_pool_.push_back(dis(gen));
    }

    if (role == MuxRole::AUTO) {
        is_server_ = (port != 0);
    } else {
        is_server_ = (role == MuxRole::SERVER);
    }

#if OPENSSL_VERSION_NUMBER < 0x10100000L
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();
#else
    OPENSSL_init_ssl(0, nullptr);
#endif

    dtls_session_token_ = derive_dtls_session_token(key_);
    init_dtls_credentials();
}

ReliableMux::~ReliableMux() {
    stop();
    boost::system::error_code ec;
    reality_relay_socket_.close(ec);
    std::unordered_map<std::string, std::shared_ptr<PeerSession>> local_peers;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        local_peers.swap(peers_);
    }
    local_peers.clear();
    if (dtls_cert_) {
        X509_free(dtls_cert_);
        dtls_cert_ = nullptr;
    }
    if (dtls_pkey_) {
        EVP_PKEY_free(dtls_pkey_);
        dtls_pkey_ = nullptr;
    }
}

void ReliableMux::init_dtls_credentials() {
    dtls_pkey_ = generate_ecdsa_p256_key();
    if (dtls_pkey_) {
        dtls_cert_ = generate_ephemeral_webrtc_cert(dtls_pkey_);
    }
}

uint16_t ReliableMux::get_local_port() const {
    boost::system::error_code ec;
    auto ep = socket_.local_endpoint(ec);
    return ec ? 0 : ep.port();
}

std::string ReliableMux::endpoint_to_key(const boost::asio::ip::udp::endpoint& ep) {
    if (ep.address().is_v6()) {
        return "[" + ep.address().to_string() + "]:" + std::to_string(ep.port());
    }
    return ep.address().to_string() + ":" + std::to_string(ep.port());
}

std::shared_ptr<ReliableMux::PeerSession> ReliableMux::get_or_create_peer(const boost::asio::ip::udp::endpoint& ep) {
    std::string k = endpoint_to_key(ep);
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = peers_.find(k);
    if (it != peers_.end()) {
        return it->second;
    }
    auto peer = std::make_shared<PeerSession>();
    peer->key = k;
    peer->endpoint = ep;
    uint32_t init_rtp_seq = 0;
    RAND_bytes(reinterpret_cast<uint8_t*>(&init_rtp_seq), sizeof(init_rtp_seq));
    peer->rtp_seq.store(init_rtp_seq & 0x7FFFFFFFu);
    peers_[k] = peer;
    return peer;
}

std::shared_ptr<ReliableMux::PeerSession> ReliableMux::find_peer(const boost::asio::ip::udp::endpoint& ep) const {
    std::string k = endpoint_to_key(ep);
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = peers_.find(k);
    if (it != peers_.end()) {
        return it->second;
    }
    return nullptr;
}

std::vector<std::shared_ptr<ReliableMux::PeerSession>> ReliableMux::snapshot_peers() const {
    std::vector<std::shared_ptr<PeerSession>> result;
    std::lock_guard<std::mutex> lock(state_mutex_);
    result.reserve(peers_.size());
    for (const auto& kv : peers_) {
        result.push_back(kv.second);
    }
    return result;
}

ReliableMux::FrameReceivedCallback ReliableMux::get_receive_callback() const {
    std::lock_guard<std::mutex> lock(cb_mutex_);
    return on_receive_cb_;
}

uint32_t ReliableMux::pick_ssrc() {
    int pool_size = active_participants_.load();
    int max_pool = static_cast<int>(ssrc_pool_.empty() ? 1 : ssrc_pool_.size());
    if (pool_size < 1) pool_size = 1;
    if (pool_size > max_pool) pool_size = max_pool;

    thread_local std::mt19937 ssrc_gen([]() {
        std::random_device rd;
        return rd();
    }());
    std::uniform_int_distribution<int> ssrc_dis(0, pool_size - 1);
    return ssrc_pool_.empty() ? ssrc_ : ssrc_pool_[ssrc_dis(ssrc_gen)];
}

void ReliableMux::set_remote_endpoint(const boost::asio::ip::udp::endpoint& ep) {
    std::shared_ptr<PeerSession> peer;
    bool start_stun = false;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        remote_endpoint_ = ep;
        has_remote_endpoint_ = true;
        std::string k = endpoint_to_key(ep);
        auto it = peers_.find(k);
        if (it == peers_.end()) {
            peer = std::make_shared<PeerSession>();
            peer->key = k;
            peer->endpoint = ep;
            peers_[k] = peer;
        } else {
            peer = it->second;
        }
    }
    if (peer && is_running_.load() && !is_server_) {
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        if (peer->state == MuxState::IDLE) {
            peer->state = MuxState::STUN_HANDSHAKE;
            start_stun = true;
        }
    }
    if (start_stun) {
        start_stun_timer();
    }
}

void ReliableMux::set_reality_config(const std::string& short_id, const std::string& reality_dest) {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!short_id.empty()) {
        reality_short_id_ = short_id;
    }
    if (!reality_dest.empty()) {
        reality_dest_ = reality_dest;
        reality_resolved_ = false;
        reality_endpoint_ = boost::asio::ip::udp::endpoint{};
    }
}

size_t ReliableMux::get_reality_deflected_probes() const {
    return reality_deflected_probes_.load();
}

size_t ReliableMux::get_cng_packets_sent() const {
    return cng_packets_sent_.load();
}

size_t ReliableMux::get_sack_acks_received() const {
    return sack_acks_received_.load();
}

size_t ReliableMux::get_retransmits_sent() const {
    return retransmits_sent_.load();
}

bool ReliableMux::has_session_crypto(const boost::asio::ip::udp::endpoint& peer_ep) const {
    bool has_specific = (peer_ep.port() != 0 || !peer_ep.address().is_unspecified());
    if (has_specific) {
        auto peer = find_peer(peer_ep);
        if (!peer) return false;
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        return peer->session_crypto != nullptr;
    }
    auto all_peers = snapshot_peers();
    for (const auto& p : all_peers) {
        std::lock_guard<std::mutex> slock(p->session_mutex);
        if (p->session_crypto != nullptr) return true;
    }
    return false;
}

std::shared_ptr<TSCrypto> ReliableMux::get_peer_crypto(const std::shared_ptr<PeerSession>& peer) const {
    if (!peer) return nullptr;
    std::lock_guard<std::mutex> slock(peer->session_mutex);
    return peer->session_crypto;
}

const std::string& ReliableMux::get_reality_dest() const {
    std::lock_guard<std::mutex> lock(state_mutex_);
    return reality_dest_;
}

const std::string& ReliableMux::get_reality_short_id() const {
    std::lock_guard<std::mutex> lock(state_mutex_);
    return reality_short_id_;
}

void ReliableMux::trigger_pacer() {
    on_pacer_tick();
}

bool ReliableMux::is_connected(const boost::asio::ip::udp::endpoint& peer_ep) const {
    bool has_specific = (peer_ep.port() != 0 || !peer_ep.address().is_unspecified());
    if (has_specific) {
        auto peer = find_peer(peer_ep);
        if (!peer) return false;
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        return peer->state == MuxState::CONNECTED;
    }

    boost::asio::ip::udp::endpoint target_ep;
    bool has_remote = false;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        has_remote = has_remote_endpoint_;
        target_ep = remote_endpoint_;
    }

    if (has_remote) {
        auto peer = find_peer(target_ep);
        if (!peer) return false;
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        return peer->state == MuxState::CONNECTED;
    }

    auto all_peers = snapshot_peers();
    for (const auto& p : all_peers) {
        std::lock_guard<std::mutex> slock(p->session_mutex);
        if (p->state == MuxState::CONNECTED) {
            return true;
        }
    }
    return false;
}

size_t ReliableMux::get_peer_count() const {
    std::lock_guard<std::mutex> lock(state_mutex_);
    return peers_.size();
}

void ReliableMux::start() {
    is_running_.store(true);
    start_receive();
    start_retransmit_timer();
    start_bandwidth_timer();
    start_pacer_timer();
    start_reality_relay_receive();

    if (!is_server_) {
        boost::asio::ip::udp::endpoint target_ep;
        bool has_remote = false;
        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            has_remote = has_remote_endpoint_;
            target_ep = remote_endpoint_;
        }
        if (has_remote) {
            auto peer = get_or_create_peer(target_ep);
            bool need_stun = false;
            {
                std::lock_guard<std::mutex> slock(peer->session_mutex);
                if (peer->state == MuxState::IDLE) {
                    peer->state = MuxState::STUN_HANDSHAKE;
                    need_stun = true;
                }
            }
            if (need_stun) {
                start_stun_timer();
            }
        }
    }
}

void ReliableMux::stop() {
    is_running_.store(false);
    boost::system::error_code ec;
    socket_.close(ec);
    reality_relay_socket_.close(ec);
    try { stun_timer_.cancel(); } catch (...) {}
    try { pacer_timer_.cancel(); } catch (...) {}
    try { bandwidth_timer_.cancel(); } catch (...) {}
    try { retransmit_timer_.cancel(); } catch (...) {}

    // Release pending ack_callbacks outside locks to break any shared_ptr cycles cleanly.
    auto all_peers = snapshot_peers();
    for (const auto& peer : all_peers) {
        std::unordered_map<uint32_t, std::unordered_map<uint32_t, std::function<void(bool)>>> dropped_cbs;
        {
            std::lock_guard<std::mutex> slock(peer->session_mutex);
            dropped_cbs.swap(peer->ack_callbacks);
        }
        dropped_cbs.clear();
    }
}

void ReliableMux::start_receive() {
    if (!is_running_.load()) return;

    auto maybe_self = weak_from_this().lock();

    socket_.async_receive_from(
        boost::asio::buffer(recv_buffer_), recv_sender_endpoint_,
        [this, maybe_self](const boost::system::error_code& ec, std::size_t bytes_transferred) {
            if (!is_running_.load()) return;
            if (!ec) {
                boost::asio::ip::udp::endpoint sender = recv_sender_endpoint_;
                handle_incoming_packet(recv_buffer_.data(), bytes_transferred, sender);
                start_receive();
            } else if (ec != boost::asio::error::operation_aborted) {
                start_receive();
            }
        });
}

void ReliableMux::handle_incoming_packet(const uint8_t* data, size_t length, const boost::asio::ip::udp::endpoint& sender) {
    if (!data || length == 0) return;

    uint8_t first_byte = data[0];

    // RFC 7983 Demux:
    //   [0..3]     -> STUN
    //   [20..63]   -> DTLS
    //   [128..191] -> SRTP/RTP / SRTCP
    if (first_byte <= 3) {
        if (is_stun_request(data, length)) {
            std::array<uint8_t, 32> client_pub{};
            std::array<uint8_t, 32> static_shared{};
            bool has_x25519 = false;
            if (is_server_) {
                if (!verify_stun_auth(data, length, key_, reality_short_id_, -1, &client_pub, &static_shared)) {
                    // STUN auth failed or replay detected -> Deflect to reality!
                    deflect_to_reality(data, length, sender);
                    return;
                }
                has_x25519 = !key_.empty();
            }
            handle_stun_packet(data, length, sender,
                               has_x25519 ? &client_pub : nullptr,
                               has_x25519 ? &static_shared : nullptr);
            return;
        } else if (!is_server_ && is_stun_response(data, length)) {
            handle_stun_packet(data, length, sender);
            return;
        }
        if (is_server_) {
            deflect_to_reality(data, length, sender);
        }
        return;
    }

    if (first_byte >= 20 && first_byte <= 63) {
        if (length < 13 || data[0] > 23 || data[1] != 0xFE) {
            if (is_server_) deflect_to_reality(data, length, sender);
            return;
        }

        auto peer = find_peer(sender);
        bool is_client_hello = (length >= 14 && data[0] == 22 && data[3] == 0 && data[4] == 0 && data[13] == 1);
        if (is_server_ && !peer) {
            deflect_to_reality(data, length, sender);
            return;
        }
        if (!peer) return;

        total_rx_bytes_delta_ += length;
        peer->rx_bytes_delta += length;

        bool need_init = false;
        bool in_handshake = false;
        bool is_connected_state = false;
        std::unordered_map<uint32_t, std::unordered_map<uint32_t, std::function<void(bool)>>> dropped_cbs;

        {
            std::lock_guard<std::mutex> slock(peer->session_mutex);
            if (is_server_ && (peer->state == MuxState::IDLE || peer->state == MuxState::STUN_HANDSHAKE)) {
                peer->state = MuxState::DTLS_HANDSHAKE;
                peer->dtls_failed = false;
                need_init = true;
            } else if (is_server_ && peer->state == MuxState::CONNECTED && is_client_hello) {
                // Fresh epoch-0 ClientHello from same endpoint (client process restart)
                peer->state = MuxState::DTLS_HANDSHAKE;
                peer->dtls_failed = false;
                peer->received_srtp_data = false;
                peer->last_flight4_records.clear();
                peer->send_seqs.clear();
                peer->expected_seqs.clear();
                peer->closed_streams.clear();
                peer->send_buffers.clear();
                peer->recv_buffers.clear();
                peer->udp_reassembly.clear();
                peer->sack_dup_counts.clear();
                while (!peer->queued_packets.empty()) {
                    peer->queued_packets.pop();
                }
                dropped_cbs.swap(peer->ack_callbacks);
                need_init = true;
            } else if (is_server_ && peer->state == MuxState::DTLS_HANDSHAKE && peer->dtls_failed && is_client_hello) {
                peer->dtls_failed = false;
                need_init = true;
            }
            in_handshake = (peer->state == MuxState::DTLS_HANDSHAKE);
            is_connected_state = (peer->state == MuxState::CONNECTED);
        }
        dropped_cbs.clear();

        if (!need_init) {
            std::lock_guard<std::mutex> dlock(peer->dtls_mutex);
            need_init = (peer->ssl == nullptr);
        }
        if (need_init) {
            init_dtls_for_peer(peer);
        }

        {
            std::lock_guard<std::mutex> dlock(peer->dtls_mutex);
            if (!peer->read_bio) return;
            BIO_write(peer->read_bio, data, static_cast<int>(length));
        }

        if (in_handshake) {
            do_dtls_handshake(peer);
        } else if (is_connected_state) {
            bool sent_reply = false;
            {
                std::lock_guard<std::mutex> dlock(peer->dtls_mutex);
                drain_dtls_control_locked(peer);
                sent_reply = flush_write_bio_locked(peer);
            }
            if (!sent_reply && is_server_ && data[0] == 22) {
                std::vector<std::vector<uint8_t>> flight4;
                {
                    std::lock_guard<std::mutex> slock(peer->session_mutex);
                    if (!peer->received_srtp_data && !peer->last_flight4_records.empty()) {
                        flight4 = peer->last_flight4_records;
                    }
                }
                for (const auto& pkt_bytes : flight4) {
                    auto shared_pkt = std::make_shared<std::vector<uint8_t>>(pkt_bytes);
                    peer->tx_bytes_delta += shared_pkt->size();
                    total_tx_bytes_delta_ += shared_pkt->size();
                    socket_.async_send_to(
                        boost::asio::buffer(*shared_pkt), peer->endpoint,
                        [shared_pkt](const boost::system::error_code&, std::size_t) {});
                }
            }
        }
        return;
    }

    if (first_byte >= 128 && first_byte <= 191) {
        if (length >= 2 && data[1] >= 200 && data[1] <= 206) {
            // SRTCP Sender/Receiver Report / SDES / BYE: ignore cleanly
            total_rx_bytes_delta_ += length;
            if (auto known_peer = find_peer(sender)) {
                known_peer->rx_bytes_delta += length;
            }
            return;
        }

        uint16_t rtp_seq = 0;
        uint32_t ssrc = 0;
        std::vector<uint8_t> payload;
        auto known_peer = find_peer(sender);
        auto peer_crypto = get_peer_crypto(known_peer);
        bool decrypted = false;
        if (peer_crypto) {
            decrypted = peer_crypto->decrypt(data, length, rtp_seq, ssrc, payload);
        } else {
            decrypted = crypto_.decrypt(data, length, rtp_seq, ssrc, payload);
        }
        if (!decrypted) {
            if (is_server_) {
                deflect_to_reality(data, length, sender);
            }
            return;
        }

        total_rx_bytes_delta_ += length;
        if (known_peer) {
            known_peer->rx_bytes_delta += length;
        }
        process_decrypted_packet(data, length, sender, std::move(payload));
        return;
    }

    // Any other first byte (scanners, HTTP probes, DNS, random garbage)
    if (is_server_) {
        deflect_to_reality(data, length, sender);
    }
}

void ReliableMux::init_dtls_for_peer(const std::shared_ptr<PeerSession>& peer) {
    if (!peer) return;
    std::lock_guard<std::mutex> dlock(peer->dtls_mutex);

    if (peer->ssl) {
        SSL_free(peer->ssl);
        peer->ssl = nullptr;
        peer->read_bio = nullptr;
        peer->write_bio = nullptr;
    }
    if (peer->ssl_ctx) {
        SSL_CTX_free(peer->ssl_ctx);
        peer->ssl_ctx = nullptr;
    }

    peer->ssl_ctx = SSL_CTX_new(is_server_ ? DTLS_server_method() : DTLS_client_method());
    if (!peer->ssl_ctx) return;

    SSL_CTX_set_min_proto_version(peer->ssl_ctx, DTLS1_2_VERSION);
    SSL_CTX_set_options(peer->ssl_ctx, SSL_OP_NO_QUERY_MTU);
    SSL_CTX_set_verify(peer->ssl_ctx, SSL_VERIFY_NONE, nullptr);

    SSL_CTX_set_cipher_list(
        peer->ssl_ctx,
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:"
        "ECDHE-PSK-CHACHA20-POLY1305:ECDHE-PSK-AES128-GCM-SHA256:PSK-AES128-GCM-SHA256");

    if (dtls_cert_ && dtls_pkey_) {
        SSL_CTX_use_certificate(peer->ssl_ctx, dtls_cert_);
        SSL_CTX_use_PrivateKey(peer->ssl_ctx, dtls_pkey_);
    }

    configure_use_srtp(peer->ssl_ctx);

    if (is_server_) {
        SSL_CTX_set_tlsext_servername_callback(peer->ssl_ctx, ts_sni_server_callback);
        SSL_CTX_set_psk_server_callback(peer->ssl_ctx, ts_psk_server_callback);
        SSL_CTX_use_psk_identity_hint(peer->ssl_ctx, dtls_session_token_.c_str());
        SSL_CTX_set_session_id_context(
            peer->ssl_ctx,
            reinterpret_cast<const unsigned char*>(dtls_session_token_.data()),
            static_cast<unsigned int>(dtls_session_token_.size()));
    } else {
        SSL_CTX_set_psk_client_callback(peer->ssl_ctx, ts_psk_client_callback);
    }

    peer->read_bio = BIO_new(BIO_s_mem());
    peer->write_bio = BIO_new(BIO_s_mem());
    if (!peer->read_bio || !peer->write_bio) {
        if (peer->read_bio) BIO_free(peer->read_bio);
        if (peer->write_bio) BIO_free(peer->write_bio);
        peer->read_bio = nullptr;
        peer->write_bio = nullptr;
        SSL_CTX_free(peer->ssl_ctx);
        peer->ssl_ctx = nullptr;
        return;
    }
    BIO_set_mem_eof_return(peer->read_bio, -1);
    BIO_set_mem_eof_return(peer->write_bio, -1);

    peer->ssl = SSL_new(peer->ssl_ctx);
    if (!peer->ssl) {
        BIO_free(peer->read_bio);
        BIO_free(peer->write_bio);
        peer->read_bio = nullptr;
        peer->write_bio = nullptr;
        SSL_CTX_free(peer->ssl_ctx);
        peer->ssl_ctx = nullptr;
        return;
    }

    SSL_set_app_data(peer->ssl, this);
    SSL_set_bio(peer->ssl, peer->read_bio, peer->write_bio);
    SSL_set_options(peer->ssl, SSL_OP_NO_QUERY_MTU);
    DTLS_set_link_mtu(peer->ssl, 1200);

#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    DTLS_set_timer_cb(peer->ssl, ts_dtls_timer_cb);
#endif

    if (is_server_) {
        SSL_set_accept_state(peer->ssl);
    } else {
        SSL_set_connect_state(peer->ssl);
        ObfuscationProfile prof = ObfuscationProfileManager::instance().get_profile(g_obfuscate_profile);
        SSL_set_tlsext_host_name(peer->ssl, prof.sni.c_str());
    }
}

void ReliableMux::do_dtls_handshake(const std::shared_ptr<PeerSession>& peer) {
    if (!peer) return;

    bool handshake_just_completed = false;
    bool fatal_ssl_error = false;
    std::vector<std::vector<uint8_t>> flight_packets;
    {
        std::lock_guard<std::mutex> dlock(peer->dtls_mutex);
        if (!peer->ssl) return;

        int ret = SSL_do_handshake(peer->ssl);
        if (ret <= 0) {
            int err = SSL_get_error(peer->ssl, ret);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                if (err == SSL_ERROR_SSL) {
                    fatal_ssl_error = true;
                }
                unsigned long ssl_err = ERR_get_error();
                if (ssl_err != 0) {
                    char buf[256];
                    ERR_error_string_n(ssl_err, buf, sizeof(buf));
                    TS_LOG_WARN("[DTLS] Handshake error (" << peer->key << "): " << buf);
                }
                ERR_clear_error();
            }
        }

        flush_write_bio_locked(peer, (ret == 1 && is_server_) ? &flight_packets : nullptr);

        if (ret == 1) {
            handshake_just_completed = true;
        }
    }

    if (fatal_ssl_error && !handshake_just_completed) {
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        if (peer->state == MuxState::DTLS_HANDSHAKE) {
            peer->dtls_failed = true;
        }
    }

    if (handshake_just_completed) {
        std::vector<QueuedPacket> to_send;
        {
            std::lock_guard<std::mutex> slock(peer->session_mutex);
            double now = get_current_time_seconds();
            if (peer->state != MuxState::CONNECTED) {
                peer->state = MuxState::CONNECTED;
                peer->dtls_failed = false;
                peer->last_srtcp_sent_time = now;
                if (is_server_ && !flight_packets.empty()) {
                    peer->last_flight4_records = std::move(flight_packets);
                }
                TS_LOG_INFO("[DTLS] Handshake completed successfully for " << peer->key);
            }
            for (auto& sp : peer->send_buffers) {
                for (auto& fp : sp.second) {
                    fp.second.sent_time = now;
                }
            }
            while (!peer->queued_packets.empty()) {
                to_send.push_back(std::move(peer->queued_packets.front()));
                peer->queued_packets.pop();
            }
        }

        for (const auto& qp : to_send) {
            if (qp.is_plaintext_frame) {
                uint32_t next_rtp = ++peer->rtp_seq;
                auto pc = get_peer_crypto(peer);
                std::vector<uint8_t> enc = pc ? pc->encrypt(next_rtp, pick_ssrc(), qp.packet)
                                              : crypto_.encrypt(next_rtp, pick_ssrc(), qp.packet);
                send_direct_udp(enc, qp.dest, peer);
            } else {
                send_direct_udp(qp.packet, qp.dest, peer);
            }
        }
    }
}

void ReliableMux::drain_dtls_control_locked(const std::shared_ptr<PeerSession>& peer) {
    if (!peer || !peer->ssl) return;
    std::array<uint8_t, 512> discard_buf{};
    while (true) {
        int r = SSL_read(peer->ssl, discard_buf.data(), static_cast<int>(discard_buf.size()));
        if (r <= 0) {
            ERR_clear_error();
            break;
        }
    }
}

bool ReliableMux::flush_write_bio_locked(const std::shared_ptr<PeerSession>& peer,
                                         std::vector<std::vector<uint8_t>>* sent_packets_out) {
    if (!peer || !peer->write_bio) return false;
    bool sent_any = false;
    constexpr size_t kMaxDtlsDatagramBytes = 1200;

    while (static_cast<size_t>(BIO_pending(peer->write_bio)) >= 13) {
        auto datagram = std::make_shared<std::vector<uint8_t>>();

        while (static_cast<size_t>(BIO_pending(peer->write_bio)) >= 13) {
            BUF_MEM* mem_ptr = nullptr;
            BIO_get_mem_ptr(peer->write_bio, &mem_ptr);
            if (!mem_ptr || mem_ptr->length < 13) break;

            uint8_t* data_ptr = reinterpret_cast<uint8_t*>(mem_ptr->data);
            uint8_t type = data_ptr[0];
            uint16_t version = (static_cast<uint16_t>(data_ptr[1]) << 8) | static_cast<uint16_t>(data_ptr[2]);

            if ((type >= 20 && type <= 63) && ((version & 0xFF00u) == 0xFE00u)) {
                uint16_t payload_len = (static_cast<uint16_t>(data_ptr[11]) << 8) | static_cast<uint16_t>(data_ptr[12]);
                size_t record_len = 13 + static_cast<size_t>(payload_len);
                if (mem_ptr->length < record_len) break;
                if (!datagram->empty() && datagram->size() + record_len > kMaxDtlsDatagramBytes) {
                    break;
                }
                size_t old_size = datagram->size();
                datagram->resize(old_size + record_len);
                int read_bytes = BIO_read(peer->write_bio, datagram->data() + old_size, static_cast<int>(record_len));
                if (read_bytes > 0) {
                    datagram->resize(old_size + static_cast<size_t>(read_bytes));
                } else {
                    datagram->resize(old_size);
                    break;
                }
            } else {
                if (!datagram->empty()) break;
                datagram->resize(4096);
                int read_bytes = BIO_read(peer->write_bio, datagram->data(), static_cast<int>(datagram->size()));
                if (read_bytes > 0) {
                    datagram->resize(static_cast<size_t>(read_bytes));
                } else {
                    datagram->clear();
                }
                break;
            }
        }

        if (datagram->empty()) break;
        sent_any = true;
        peer->tx_bytes_delta += datagram->size();
        total_tx_bytes_delta_ += datagram->size();
        if (sent_packets_out) {
            sent_packets_out->push_back(*datagram);
        }
        socket_.async_send_to(
            boost::asio::buffer(*datagram), peer->endpoint,
            [datagram](const boost::system::error_code&, std::size_t) {});
    }

    return sent_any;
}

void ReliableMux::handle_stun_packet(const uint8_t* data, size_t length, const boost::asio::ip::udp::endpoint& sender,
                                     const std::array<uint8_t, 32>* verified_client_pub,
                                     const std::array<uint8_t, 32>* verified_static_shared) {
    if (is_stun_request(data, length)) {
        auto peer = get_or_create_peer(sender);
        total_rx_bytes_delta_ += length;
        peer->rx_bytes_delta += length;

        std::array<uint8_t, 32> srv_eph_priv{}, srv_eph_pub{};
        bool have_pfs = false;
        if (is_server_ && verified_client_pub && verified_static_shared && !key_.empty()) {
            std::array<uint8_t, 32> pfs_shared{};
            if (x25519_generate_keypair(srv_eph_priv, srv_eph_pub) &&
                x25519_derive_shared(srv_eph_priv.data(), verified_client_pub->data(), pfs_shared.data())) {
                auto sc = TSCrypto::from_session_secrets(pfs_shared, *verified_static_shared, key_, data + 8);
                {
                    std::lock_guard<std::mutex> slock(peer->session_mutex);
                    peer->session_crypto = std::move(sc);
                }
                have_pfs = true;
            }
        }

        auto resp = std::make_shared<std::vector<uint8_t>>(
            make_stun_response(data + 8, sender, have_pfs ? &srv_eph_pub : nullptr));
        peer->tx_bytes_delta += resp->size();
        total_tx_bytes_delta_ += resp->size();
        socket_.async_send_to(
            boost::asio::buffer(*resp), sender,
            [resp](const boost::system::error_code&, std::size_t) {});

        if (is_server_) {
            bool need_dtls_init = false;
            {
                std::lock_guard<std::mutex> slock(peer->session_mutex);
                if (peer->state == MuxState::IDLE || peer->state == MuxState::STUN_HANDSHAKE) {
                    peer->state = MuxState::DTLS_HANDSHAKE;
                    peer->dtls_failed = false;
                    need_dtls_init = true;
                }
            }
            if (need_dtls_init) {
                init_dtls_for_peer(peer);
                do_dtls_handshake(peer);
            }
        }
    } else if (!is_server_ && is_stun_response(data, length)) {
        auto peer = find_peer(sender);
        if (!peer) return;
        total_rx_bytes_delta_ += length;
        peer->rx_bytes_delta += length;

        bool start_dtls = false;
        std::array<uint8_t, 32> srv_eph_pub{};
        bool has_srv_pub = extract_stun_nonce_pubkey(data, length, srv_eph_pub);
        {
            std::lock_guard<std::mutex> slock(peer->session_mutex);
            if (peer->state == MuxState::STUN_HANDSHAKE) {
                for (const auto& entry : peer->recent_stun_txs) {
                    if (std::memcmp(data + 8, entry.tx_id.data(), 12) == 0) {
                        if (has_srv_pub && !key_.empty()) {
                            std::array<uint8_t, 32> pfs_shared{};
                            if (x25519_derive_shared(entry.eph_priv.data(), srv_eph_pub.data(), pfs_shared.data())) {
                                peer->session_crypto = TSCrypto::from_session_secrets(
                                    pfs_shared, entry.static_shared, key_, data + 8);
                            }
                        }
                        peer->state = MuxState::DTLS_HANDSHAKE;
                        peer->recent_stun_txs.clear();
                        start_dtls = true;
                        break;
                    }
                }
            }
        }
        if (start_dtls) {
            try { stun_timer_.cancel(); } catch (...) {}
            init_dtls_for_peer(peer);
            do_dtls_handshake(peer);
        }
    }
}

void ReliableMux::start_stun_timer() {
    if (!is_running_.load() || is_server_) return;

    boost::asio::ip::udp::endpoint target_ep;
    bool has_remote = false;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        has_remote = has_remote_endpoint_;
        target_ep = remote_endpoint_;
    }
    if (!has_remote) return;

    auto peer = get_or_create_peer(target_ep);
    bool should_send = false;
    {
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        should_send = (peer->state == MuxState::STUN_HANDSHAKE);
    }
    if (!should_send) return;

    send_stun_request(peer);

    auto maybe_self = weak_from_this().lock();

    stun_timer_.expires_after(std::chrono::milliseconds(250));
    stun_timer_.async_wait([this, maybe_self](const boost::system::error_code& ec) {
        if (!ec && is_running_.load()) {
            start_stun_timer();
        }
    });
}

void ReliableMux::send_stun_request(const std::shared_ptr<PeerSession>& peer) {
    if (!peer) return;
    PendingStunX25519 entry{};
    std::vector<uint8_t> pkt = make_stun_request(
        entry.tx_id, key_, reality_short_id_, &entry.eph_priv, &entry.static_shared);
    boost::asio::ip::udp::endpoint dest;
    {
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        peer->recent_stun_txs.push_back(entry);
        if (peer->recent_stun_txs.size() > 16) {
            peer->recent_stun_txs.erase(peer->recent_stun_txs.begin());
        }
        dest = peer->endpoint;
    }
    auto shared_pkt = std::make_shared<std::vector<uint8_t>>(std::move(pkt));
    peer->tx_bytes_delta += shared_pkt->size();
    total_tx_bytes_delta_ += shared_pkt->size();
    socket_.async_send_to(
        boost::asio::buffer(*shared_pkt), dest,
        [shared_pkt](const boost::system::error_code&, std::size_t) {});
}

void ReliableMux::send_srtcp_sender_report(const std::shared_ptr<PeerSession>& peer) {
    if (!peer) return;

    // 28-byte Compound SRTCP Sender Report (V=2, P=0, RC=0, PT=200, length=6 -> 28 bytes)
    auto report = std::make_shared<std::vector<uint8_t>>(28, 0);
    uint8_t* buf = report->data();
    buf[0] = 0x80;
    buf[1] = 200;
    write_be16(buf + 2, 6);
    write_be32(buf + 4, ssrc_);

    auto now_sys = std::chrono::system_clock::now().time_since_epoch();
    auto secs = std::chrono::duration_cast<std::chrono::seconds>(now_sys).count();
    auto rem_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(now_sys).count() % 1000000000LL;
    uint32_t ntp_msw = static_cast<uint32_t>(static_cast<uint64_t>(secs) + 2208988800ULL);
    uint32_t ntp_lsw = static_cast<uint32_t>((static_cast<uint64_t>(rem_ns) << 32) / 1000000000ULL);
    write_be32(buf + 8, ntp_msw);
    write_be32(buf + 12, ntp_lsw);

    ObfuscationProfile prof = ObfuscationProfileManager::instance().get_profile(g_obfuscate_profile);
    uint32_t ts_step = (prof.clock_rate >= 50u) ? (prof.clock_rate / 50u) : 1800u;
    uint32_t rtp_ts = peer->rtp_seq.load() * ts_step;
    write_be32(buf + 16, rtp_ts);
    write_be32(buf + 20, peer->rtp_packets_sent.load());
    write_be32(buf + 24, peer->rtp_octets_sent.load());

    peer->tx_bytes_delta += report->size();
    total_tx_bytes_delta_ += report->size();
    socket_.async_send_to(
        boost::asio::buffer(*report), peer->endpoint,
        [report](const boost::system::error_code&, std::size_t) {});
}

void ReliableMux::process_decrypted_packet(const uint8_t* data, size_t length, const boost::asio::ip::udp::endpoint& sender,
                                          std::vector<uint8_t> decrypted_payload) {
    uint16_t rtp_seq = 0;
    uint32_t ssrc = 0;
    std::vector<uint8_t> payload = std::move(decrypted_payload);

    if (payload.empty()) {
        if (!crypto_.decrypt(data, length, rtp_seq, ssrc, payload)) {
            return;
        }
    }

    auto peer = get_or_create_peer(sender);

    try {
        TSFrame frame = TSFrame::unpack(payload.data(), payload.size());
        uint32_t stream_id = frame.stream_id;

        if (frame.command == CMD_KEEPALIVE) {
            // Behavioral comfort noise (CNG) / keepalive frame consumed cleanly
            std::lock_guard<std::mutex> slock(peer->session_mutex);
            if (!peer->received_srtp_data) {
                peer->received_srtp_data = true;
                peer->last_flight4_records.clear();
            }
            return;
        }

        if (frame.command == CMD_ACK) {
            std::vector<std::function<void(bool)>> callbacks_to_run;
            bool trigger_fast_retransmit = false;
            std::vector<uint8_t> fast_retransmit_bytes;
            boost::asio::ip::udp::endpoint fast_retransmit_dest;

            {
                std::lock_guard<std::mutex> slock(peer->session_mutex);
                if (!peer->received_srtp_data) {
                    peer->received_srtp_data = true;
                    peer->last_flight4_records.clear();
                }
                double now = get_current_time_seconds();

                auto sb_it = peer->send_buffers.find(stream_id);
                auto cb_it = peer->ack_callbacks.find(stream_id);

                // 1. Cumulative ACK (handle ack_seq == 0xFFFFFFFF cleanly: means nothing acked cumulatively yet)
                if (frame.seq != 0xFFFFFFFFu) {
                    if (sb_it != peer->send_buffers.end()) {
                        for (auto it = sb_it->second.begin(); it != sb_it->second.end(); ) {
                            if (it->first <= frame.seq) {
                                if (it->second.attempts == 1) {
                                    update_peer_rtt(*peer, now - it->second.sent_time);
                                }
                                it = sb_it->second.erase(it);
                            } else {
                                ++it;
                            }
                        }
                    }
                    if (cb_it != peer->ack_callbacks.end()) {
                        for (auto it = cb_it->second.begin(); it != cb_it->second.end(); ) {
                            if (it->first <= frame.seq) {
                                if (it->second) callbacks_to_run.push_back(std::move(it->second));
                                it = cb_it->second.erase(it);
                            } else {
                                ++it;
                            }
                        }
                    }
                }

                // 2. Selective ACK (32-bit SACK bitmap anchored at cur_expected = frame.seq + 1)
                uint32_t cur_expected = frame.seq + 1u;
                if (frame.sack_mask != 0) {
                    sack_acks_received_.fetch_add(1);
                    for (uint32_t bit = 0; bit < 32; ++bit) {
                        if ((frame.sack_mask & (1u << bit)) != 0) {
                            uint32_t sacked_seq = cur_expected + 1u + bit;
                            if (sb_it != peer->send_buffers.end()) {
                                auto sit = sb_it->second.find(sacked_seq);
                                if (sit != sb_it->second.end()) {
                                    if (sit->second.attempts == 1) {
                                        update_peer_rtt(*peer, now - sit->second.sent_time);
                                    }
                                    sb_it->second.erase(sit);
                                }
                            }
                            if (cb_it != peer->ack_callbacks.end()) {
                                auto cit = cb_it->second.find(sacked_seq);
                                if (cit != cb_it->second.end()) {
                                    if (cit->second) callbacks_to_run.push_back(std::move(cit->second));
                                    cb_it->second.erase(cit);
                                }
                            }
                        }
                    }

                    // 3. Duplicate ACK tracking on cur_expected (frame.seq + 1) -> Fast Retransmit at >= 3
                    if (sb_it != peer->send_buffers.end()) {
                        auto miss_it = sb_it->second.find(cur_expected);
                        if (miss_it != sb_it->second.end()) {
                            auto& dup_entry = peer->sack_dup_counts[stream_id];
                            if (dup_entry.first == cur_expected) {
                                dup_entry.second++;
                            } else {
                                dup_entry.first = cur_expected;
                                dup_entry.second = 1;
                            }
                            if (dup_entry.second >= 3) {
                                dup_entry.second = 0;
                                miss_it->second.attempts++;
                                miss_it->second.sent_time = now;
                                fast_retransmit_bytes = miss_it->second.packed_frame;
                                fast_retransmit_dest = miss_it->second.dest_endpoint;
                                trigger_fast_retransmit = true;
                            }
                        }
                    }
                } else {
                    peer->sack_dup_counts.erase(stream_id);
                }
            }

            if (trigger_fast_retransmit) {
                retransmits_sent_.fetch_add(1);
                uint32_t next_rtp = ++peer->rtp_seq;
                auto pc = get_peer_crypto(peer);
                std::vector<uint8_t> pkt = pc ? pc->encrypt(next_rtp, pick_ssrc(), fast_retransmit_bytes)
                                              : crypto_.encrypt(next_rtp, pick_ssrc(), fast_retransmit_bytes);
                send_raw_udp(pkt, fast_retransmit_dest, peer);
            }

            for (auto& cb : callbacks_to_run) {
                if (cb) cb(true);
            }
            return;
        }

        // Non-ACK frame arrival
        uint32_t ack_seq = 0;
        uint32_t sack_mask = 0;
        bool stream_closed = false;
        std::vector<TSFrame> frames_to_deliver;

        {
            std::lock_guard<std::mutex> slock(peer->session_mutex);
            if (!peer->received_srtp_data) {
                peer->received_srtp_data = true;
                peer->last_flight4_records.clear();
            }

            stream_closed = (peer->closed_streams.count(stream_id) > 0 && frame.command != CMD_CONNECT);
            if (stream_closed) {
                ack_seq = frame.seq;
                sack_mask = 0;
            } else {
                if (frame.command == CMD_CONNECT && peer->closed_streams.count(stream_id) > 0 &&
                    peer->expected_seqs.count(stream_id) == 0) {
                    peer->closed_streams.erase(stream_id);
                }

                uint32_t expected = peer->expected_seqs[stream_id];
                auto& buf = peer->recv_buffers[stream_id];

                if (frame.seq == expected) {
                    peer->expected_seqs[stream_id] = expected + 1u;
                    if (assemble_udp_frame(*peer, frame)) {
                        frames_to_deliver.push_back(std::move(frame));
                    }

                    uint32_t cur_expected = peer->expected_seqs[stream_id];
                    while (true) {
                        auto it = buf.find(cur_expected);
                        if (it == buf.end()) break;
                        if (assemble_udp_frame(*peer, it->second)) {
                            frames_to_deliver.push_back(std::move(it->second));
                        }
                        buf.erase(it);
                        cur_expected++;
                        peer->expected_seqs[stream_id] = cur_expected;
                    }
                } else if (frame.seq > expected) {
                    if (buf.size() < 4096 && (frame.seq - expected) < 4096) {
                        buf[frame.seq] = std::move(frame);
                    }
                }

                uint32_t cur_expected = peer->expected_seqs[stream_id];
                ack_seq = cur_expected - 1u;
                auto buf_it = peer->recv_buffers.find(stream_id);
                if (buf_it != peer->recv_buffers.end() && !buf_it->second.empty()) {
                    for (uint32_t bit = 0; bit < 32; ++bit) {
                        if (buf_it->second.count(cur_expected + 1u + bit) > 0) {
                            sack_mask |= (1u << bit);
                        }
                    }
                }
            }
        }

        // Send cumulative + 32-bit SACK ACK outside locks
        send_ack(stream_id, ack_seq, sack_mask, sender, peer);

        if (!stream_closed && !frames_to_deliver.empty()) {
            auto cb = get_receive_callback();
            if (cb) {
                for (auto& df : frames_to_deliver) {
                    cb(stream_id, df.command, std::move(df.payload), sender);
                }
            }
        }
    } catch (...) {
    }
}

bool ReliableMux::assemble_udp_frame(PeerSession& peer, TSFrame& frame) {
    auto& pending = peer.udp_reassembly;
    if (frame.command != CMD_UDP_FRAGMENT) {
        pending.erase(frame.stream_id);
        return true;
    }

    if (frame.payload.size() <= kUdpFragmentHeaderBytes || frame.payload.size() > kMaxFramePayloadBytes) {
        pending.erase(frame.stream_id);
        return false;
    }

    const uint16_t total = read_be16(frame.payload.data());
    const uint16_t offset = read_be16(frame.payload.data() + 2);
    const size_t size = frame.payload.size() - kUdpFragmentHeaderBytes;
    if (total <= kMaxNonDataPayloadBytes || offset >= total ||
        size != std::min(kUdpFragmentDataBytes, static_cast<size_t>(total - offset))) {
        pending.erase(frame.stream_id);
        return false;
    }

    if (offset == 0) {
        pending.insert_or_assign(frame.stream_id, UdpReassembly{total, {}});
    }
    const auto it = pending.find(frame.stream_id);
    if (it == pending.end()) return false;

    auto& datagram = it->second;
    if (datagram.total_size != total || datagram.payload.size() != offset) {
        pending.erase(it);
        return false;
    }

    datagram.payload.insert(datagram.payload.end(), frame.payload.begin() + kUdpFragmentHeaderBytes,
                            frame.payload.end());
    if (datagram.payload.size() != total) return false;

    frame.command = CMD_UDP_DATA;
    frame.payload = std::move(datagram.payload);
    pending.erase(it);
    return true;
}

void ReliableMux::send_frame_reliably(uint32_t stream_id, uint8_t command, std::vector<uint8_t> payload,
                                      const boost::asio::ip::udp::endpoint& dest_endpoint,
                                      std::function<void(bool success)> callback) {
    if (command == CMD_UDP_DATA && payload.size() > kMaxUdpDatagramBytes) {
        if (callback) callback(false);
        return;
    }

    std::vector<std::vector<uint8_t>> chunks;
    if (command == CMD_DATA && payload.size() > kMaxFramePayloadBytes) {
        for (size_t offset = 0; offset < payload.size(); offset += kMaxFramePayloadBytes) {
            size_t len = std::min(kMaxFramePayloadBytes, payload.size() - offset);
            chunks.emplace_back(
                payload.begin() + static_cast<std::ptrdiff_t>(offset),
                payload.begin() + static_cast<std::ptrdiff_t>(offset + len));
        }
    } else if (command == CMD_UDP_DATA && payload.size() > kMaxNonDataPayloadBytes) {
        command = CMD_UDP_FRAGMENT;
        for (size_t offset = 0; offset < payload.size(); offset += kUdpFragmentDataBytes) {
            const size_t len = std::min(kUdpFragmentDataBytes, payload.size() - offset);
            auto& fragment = chunks.emplace_back(kUdpFragmentHeaderBytes + len);
            write_be16(fragment.data(), static_cast<uint16_t>(payload.size()));
            write_be16(fragment.data() + 2, static_cast<uint16_t>(offset));
            std::memcpy(fragment.data() + kUdpFragmentHeaderBytes, payload.data() + offset, len);
        }
    } else {
        if (payload.size() > kMaxNonDataPayloadBytes) {
            payload.resize(kMaxNonDataPayloadBytes);
        }
        chunks.push_back(std::move(payload));
    }

    auto peer = get_or_create_peer(dest_endpoint);
    std::vector<std::vector<uint8_t>> packets_to_send;
    packets_to_send.reserve(chunks.size());

    bool should_start_stun = false;
    bool rejected = false;
    bool send_now = false;

    {
        std::lock_guard<std::mutex> slock(peer->session_mutex);

        bool is_closed = (peer->closed_streams.count(stream_id) > 0);
        size_t existing_pending = 0;
        if (!is_closed) {
            auto sb_it = peer->send_buffers.find(stream_id);
            if (sb_it != peer->send_buffers.end()) {
                existing_pending = sb_it->second.size();
            }
        }

        if (is_closed || existing_pending + chunks.size() > 16384) {
            rejected = true;
        } else {
            if (!is_server_ && is_running_.load() && peer->state == MuxState::IDLE) {
                peer->state = MuxState::STUN_HANDSHAKE;
                should_start_stun = true;
            }

            std::shared_ptr<ChunkAckTracker> tracker;
            if (chunks.size() > 1 && callback) {
                tracker = std::make_shared<ChunkAckTracker>(chunks.size(), std::move(callback));
            }

            double now = get_current_time_seconds();
            for (size_t i = 0; i < chunks.size(); ++i) {
                uint32_t seq = peer->send_seqs[stream_id]++;
                TSFrame frame{ stream_id, command, seq, 0, std::move(chunks[i]) };
                std::vector<uint8_t> frame_bytes = frame.pack();

                InFlightFrame in_flight{
                    frame_bytes,
                    dest_endpoint,
                    now,
                    1,
                    command,
                    seq
                };
                peer->send_buffers[stream_id][seq] = std::move(in_flight);

                if (tracker) {
                    peer->ack_callbacks[stream_id][seq] = [tracker](bool ok) {
                        tracker->on_chunk_done(ok);
                    };
                } else if (callback) {
                    peer->ack_callbacks[stream_id][seq] = std::move(callback);
                }

                send_now = (peer->state == MuxState::CONNECTED);
                if (send_now) {
                    uint32_t next_rtp = ++peer->rtp_seq;
                    std::vector<uint8_t> enc = peer->session_crypto
                        ? peer->session_crypto->encrypt(next_rtp, pick_ssrc(), frame_bytes)
                        : crypto_.encrypt(next_rtp, pick_ssrc(), frame_bytes);
                    packets_to_send.push_back(std::move(enc));
                } else {
                    peer->queued_packets.push({ std::move(frame_bytes), dest_endpoint, true });
                }
            }
        }
    }

    if (rejected) {
        if (callback) callback(false);
        return;
    }

    if (should_start_stun) {
        start_stun_timer();
    }

    if (send_now) {
        std::vector<std::vector<uint8_t>> immediate_packets;
        {
            std::lock_guard<std::mutex> slock(peer->session_mutex);
            size_t immediate_count = std::min<size_t>(4, packets_to_send.size());
            for (size_t i = 0; i < immediate_count; ++i) {
                immediate_packets.push_back(std::move(packets_to_send[i]));
            }
            for (size_t i = immediate_count; i < packets_to_send.size(); ++i) {
                peer->paced_send_queue.push({ std::move(packets_to_send[i]), dest_endpoint });
            }
        }
        for (const auto& pkt : immediate_packets) {
            send_direct_udp(pkt, dest_endpoint, peer);
        }
    }
}

void ReliableMux::send_ack(uint32_t stream_id, uint32_t ack_seq, uint32_t sack_mask,
                           const boost::asio::ip::udp::endpoint& dest,
                           const std::shared_ptr<PeerSession>& peer) {
    TSFrame ack_frame{ stream_id, CMD_ACK, ack_seq, sack_mask, {} };
    std::vector<uint8_t> frame_bytes = ack_frame.pack();
    uint32_t next_rtp = ++peer->rtp_seq;
    auto pc = get_peer_crypto(peer);
    std::vector<uint8_t> packet = pc ? pc->encrypt(next_rtp, pick_ssrc(), frame_bytes)
                                     : crypto_.encrypt(next_rtp, pick_ssrc(), frame_bytes);
    send_raw_udp(packet, dest, peer);
}

void ReliableMux::send_direct_udp(const std::vector<uint8_t>& packet, const boost::asio::ip::udp::endpoint& dest,
                                  const std::shared_ptr<PeerSession>& peer) {
    auto shared_packet = std::make_shared<std::vector<uint8_t>>(packet);
    if (peer) {
        peer->tx_bytes_delta += shared_packet->size();
        peer->rtp_packets_sent += 1;
        peer->rtp_octets_sent += static_cast<uint32_t>(shared_packet->size());
        peer->last_packet_sent_time = get_current_time_seconds();
    }
    total_tx_bytes_delta_ += shared_packet->size();
    socket_.async_send_to(
        boost::asio::buffer(*shared_packet), dest,
        [shared_packet](const boost::system::error_code&, std::size_t) {});
}

void ReliableMux::send_raw_udp(const std::vector<uint8_t>& packet, const boost::asio::ip::udp::endpoint& dest,
                               const std::shared_ptr<PeerSession>& peer) {
    bool connected = false;
    {
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        connected = (peer->state == MuxState::CONNECTED);
        if (!connected) {
            peer->queued_packets.push({ packet, dest });
        }
    }

    if (connected) {
        send_direct_udp(packet, dest, peer);
    }
}

void ReliableMux::start_retransmit_timer() {
    if (!is_running_.load()) return;

    auto maybe_self = weak_from_this().lock();

    retransmit_timer_.expires_after(std::chrono::milliseconds(40));
    retransmit_timer_.async_wait([this, maybe_self](const boost::system::error_code& ec) {
        if (!ec && is_running_.load()) {
            check_retransmissions(ec);
            start_retransmit_timer();
        }
    });
}

void ReliableMux::update_peer_rtt(PeerSession& peer, double measured_rtt) {
    if (measured_rtt <= 0.001 || measured_rtt > 3.0) return;
    double err = measured_rtt - peer.srtt;
    peer.srtt += 0.125 * err;
    peer.rttvar += 0.250 * (std::abs(err) - peer.rttvar);
    peer.rto = peer.srtt + 4.0 * peer.rttvar;
    if (peer.rto < 0.035) peer.rto = 0.035;
    if (peer.rto > 1.500) peer.rto = 1.500;
}

void ReliableMux::check_retransmissions(const boost::system::error_code&) {
    auto all_peers = snapshot_peers();
    double now = get_current_time_seconds();
    constexpr int kMaxAttempts = 15;

    auto on_receive = get_receive_callback();

    for (const auto& peer : all_peers) {
        MuxState cur_state = MuxState::IDLE;
        bool need_srtcp = false;
        std::vector<std::pair<std::vector<uint8_t>, boost::asio::ip::udp::endpoint>> to_retransmit;
        std::vector<std::function<void(bool)>> failed_callbacks;
        std::vector<std::pair<uint32_t, boost::asio::ip::udp::endpoint>> timed_out_streams;
        std::unordered_set<uint32_t> seen_timed_out;

        {
            std::lock_guard<std::mutex> slock(peer->session_mutex);
            cur_state = peer->state;

            if (cur_state == MuxState::CONNECTED) {
                if (now - peer->last_srtcp_sent_time >= 3.0) {
                    peer->last_srtcp_sent_time = now;
                    need_srtcp = true;
                }

                double retry_timeout = peer->rto;
                for (auto& stream_pair : peer->send_buffers) {
                    uint32_t stream_id = stream_pair.first;
                    if (peer->closed_streams.count(stream_id)) continue;

                    auto& buffer = stream_pair.second;
                    for (auto it = buffer.begin(); it != buffer.end(); ) {
                        InFlightFrame& item = it->second;
                        if (now - item.sent_time > retry_timeout) {
                            if (item.attempts >= kMaxAttempts) {
                                auto cb_it = peer->ack_callbacks.find(stream_id);
                                if (cb_it != peer->ack_callbacks.end()) {
                                    auto cb = cb_it->second.find(item.seq);
                                    if (cb != cb_it->second.end()) {
                                        if (cb->second) failed_callbacks.push_back(std::move(cb->second));
                                        cb_it->second.erase(cb);
                                    }
                                }
                                if (seen_timed_out.insert(stream_id).second) {
                                    timed_out_streams.emplace_back(stream_id, item.dest_endpoint);
                                }
                                it = buffer.erase(it);
                                continue;
                            }

                            item.attempts++;
                            item.sent_time = now;
                            to_retransmit.emplace_back(item.packed_frame, item.dest_endpoint);
                        }
                        ++it;
                    }
                }
            }
        }

        if (cur_state == MuxState::DTLS_HANDSHAKE) {
            std::lock_guard<std::mutex> dlock(peer->dtls_mutex);
            if (peer->ssl) {
                struct timeval tv{};
                if (DTLSv1_get_timeout(peer->ssl, &tv) == 1 && tv.tv_sec == 0 && tv.tv_usec == 0) {
                    DTLSv1_handle_timeout(peer->ssl);
                    ERR_clear_error();
                    flush_write_bio_locked(peer);
                }
            }
        }

        if (need_srtcp) {
            send_srtcp_sender_report(peer);
        }

        for (const auto& item : to_retransmit) {
            retransmits_sent_.fetch_add(1);
            uint32_t next_rtp = ++peer->rtp_seq;
            auto pc = get_peer_crypto(peer);
            std::vector<uint8_t> pkt = pc ? pc->encrypt(next_rtp, pick_ssrc(), item.first)
                                          : crypto_.encrypt(next_rtp, pick_ssrc(), item.first);
            send_raw_udp(pkt, item.second, peer);
        }

        for (auto& cb : failed_callbacks) {
            if (cb) cb(false);
        }

        if (on_receive) {
            for (const auto& st : timed_out_streams) {
                on_receive(st.first, CMD_CLOSE, {}, st.second);
            }
        }
    }
}

void ReliableMux::init_stream_in_peer(PeerSession& peer, uint32_t stream_id) {
    std::lock_guard<std::mutex> slock(peer.session_mutex);
    peer.closed_streams.erase(stream_id);
    peer.send_seqs[stream_id] = 0;
    peer.expected_seqs[stream_id] = 0;
    peer.send_buffers[stream_id].clear();
    peer.recv_buffers[stream_id].clear();
    peer.udp_reassembly.erase(stream_id);
    peer.ack_callbacks[stream_id].clear();
    peer.sack_dup_counts.erase(stream_id);
}

void ReliableMux::close_stream_in_peer(PeerSession& peer, uint32_t stream_id) {
    std::unordered_map<uint32_t, std::function<void(bool)>> dropped_cbs;
    {
        std::lock_guard<std::mutex> slock(peer.session_mutex);
        peer.closed_streams.insert(stream_id);
        peer.send_seqs.erase(stream_id);
        peer.expected_seqs.erase(stream_id);
        peer.send_buffers.erase(stream_id);
        peer.recv_buffers.erase(stream_id);
        peer.udp_reassembly.erase(stream_id);
        auto cb_it = peer.ack_callbacks.find(stream_id);
        if (cb_it != peer.ack_callbacks.end()) {
            dropped_cbs.swap(cb_it->second);
            peer.ack_callbacks.erase(cb_it);
        }
        peer.sack_dup_counts.erase(stream_id);
    }
    dropped_cbs.clear();
}

void ReliableMux::init_stream(uint32_t stream_id) {
    boost::asio::ip::udp::endpoint target_ep;
    bool has_remote = false;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        has_remote = has_remote_endpoint_;
        target_ep = remote_endpoint_;
    }

    if (has_remote) {
        auto peer = get_or_create_peer(target_ep);
        init_stream_in_peer(*peer, stream_id);
        return;
    }

    auto all_peers = snapshot_peers();
    for (const auto& peer : all_peers) {
        init_stream_in_peer(*peer, stream_id);
    }
}

void ReliableMux::init_stream(uint32_t stream_id, const boost::asio::ip::udp::endpoint& peer_ep) {
    auto peer = get_or_create_peer(peer_ep);
    init_stream_in_peer(*peer, stream_id);
}

void ReliableMux::close_stream_locally(uint32_t stream_id) {
    boost::asio::ip::udp::endpoint target_ep;
    bool has_remote = false;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        has_remote = has_remote_endpoint_;
        target_ep = remote_endpoint_;
    }

    if (has_remote) {
        auto peer = find_peer(target_ep);
        if (peer) {
            close_stream_in_peer(*peer, stream_id);
        }
        return;
    }

    auto all_peers = snapshot_peers();
    for (const auto& peer : all_peers) {
        bool has_stream = false;
        {
            std::lock_guard<std::mutex> slock(peer->session_mutex);
            has_stream = peer->send_seqs.count(stream_id) > 0 ||
                         peer->expected_seqs.count(stream_id) > 0 ||
                         peer->send_buffers.count(stream_id) > 0 ||
                         peer->recv_buffers.count(stream_id) > 0 ||
                         peer->ack_callbacks.count(stream_id) > 0;
        }
        if (has_stream || all_peers.size() == 1) {
            close_stream_in_peer(*peer, stream_id);
        }
    }
}

void ReliableMux::close_stream_locally(uint32_t stream_id, const boost::asio::ip::udp::endpoint& peer_ep) {
    auto peer = get_or_create_peer(peer_ep);
    close_stream_in_peer(*peer, stream_id);
}

bool ReliableMux::is_stream_closed(uint32_t stream_id) const {
    boost::asio::ip::udp::endpoint target_ep;
    bool has_remote = false;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        has_remote = has_remote_endpoint_;
        target_ep = remote_endpoint_;
    }

    if (has_remote) {
        auto peer = find_peer(target_ep);
        if (!peer) return false;
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        return peer->closed_streams.count(stream_id) > 0;
    }

    auto all_peers = snapshot_peers();
    for (const auto& peer : all_peers) {
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        if (peer->closed_streams.count(stream_id) > 0) {
            return true;
        }
    }
    return false;
}

bool ReliableMux::is_stream_closed(uint32_t stream_id, const boost::asio::ip::udp::endpoint& peer_ep) const {
    auto peer = find_peer(peer_ep);
    if (!peer) return false;
    std::lock_guard<std::mutex> slock(peer->session_mutex);
    return peer->closed_streams.count(stream_id) > 0;
}

size_t ReliableMux::get_pending_frames(uint32_t stream_id) const {
    boost::asio::ip::udp::endpoint target_ep;
    bool has_remote = false;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        has_remote = has_remote_endpoint_;
        target_ep = remote_endpoint_;
    }

    if (has_remote) {
        auto peer = find_peer(target_ep);
        if (!peer) return 0;
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        auto it = peer->send_buffers.find(stream_id);
        return (it != peer->send_buffers.end()) ? it->second.size() : 0;
    }

    size_t total = 0;
    auto all_peers = snapshot_peers();
    for (const auto& peer : all_peers) {
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        auto it = peer->send_buffers.find(stream_id);
        if (it != peer->send_buffers.end()) {
            total += it->second.size();
        }
    }
    return total;
}

size_t ReliableMux::get_pending_frames(uint32_t stream_id, const boost::asio::ip::udp::endpoint& peer_ep) const {
    auto peer = find_peer(peer_ep);
    if (!peer) return 0;
    std::lock_guard<std::mutex> slock(peer->session_mutex);
    auto it = peer->send_buffers.find(stream_id);
    return (it != peer->send_buffers.end()) ? it->second.size() : 0;
}

void ReliableMux::start_bandwidth_timer() {
    if (!is_running_.load()) return;

    auto maybe_self = weak_from_this().lock();

    bandwidth_timer_.expires_after(std::chrono::seconds(1));
    bandwidth_timer_.async_wait([this, maybe_self](const boost::system::error_code& ec) {
        if (!ec && is_running_.load()) {
            uint64_t delta_rx = total_rx_bytes_delta_.exchange(0);
            uint64_t delta_tx = total_tx_bytes_delta_.exchange(0);

            double mbps = (static_cast<double>(delta_rx + delta_tx) * 8.0) / 1'000'000.0;
            int count = static_cast<int>(mbps / 10.0) + 1;
            if (count > 25) count = 25;
            if (count < 1) count = 1;
            active_participants_ = count;

            auto all_peers = snapshot_peers();
            struct PeerStatLine {
                std::string key;
                uint64_t rx;
                uint64_t tx;
            };
            std::vector<PeerStatLine> peer_stats;
            peer_stats.reserve(all_peers.size());

            for (const auto& peer : all_peers) {
                uint64_t p_rx = peer->rx_bytes_delta.exchange(0);
                uint64_t p_tx = peer->tx_bytes_delta.exchange(0);
                bool connected = false;
                {
                    std::lock_guard<std::mutex> slock(peer->session_mutex);
                    connected = (peer->state == MuxState::CONNECTED);
                }
                if (connected || p_rx > 0 || p_tx > 0) {
                    peer_stats.push_back({ peer->key, p_rx, p_tx });
                }
            }

            std::ostringstream oss;
            oss << "STATS rx:" << delta_rx << ", tx:" << delta_tx << "\n";
            for (const auto& ps : peer_stats) {
                oss << "STATS client:" << ps.key << " rx:" << ps.rx << ", tx:" << ps.tx << "\n";
            }
            std::cout << oss.str() << std::flush;

            start_bandwidth_timer();
        }
    });
}


// --- Stage 3: Behavioral Media Pacer (DTX/CNG) & Reality Chameleon Relay ---

void ReliableMux::start_pacer_timer() {
    if (!is_running_.load()) return;

    auto maybe_self = weak_from_this().lock();

    thread_local std::mt19937 pacer_gen([]() {
        std::random_device rd;
        return rd();
    }());
    std::uniform_int_distribution<int> jitter_dis(20, 40);
    int delay_ms = jitter_dis(pacer_gen);

    pacer_timer_.expires_after(std::chrono::milliseconds(delay_ms));
    pacer_timer_.async_wait([this, maybe_self](const boost::system::error_code& ec) {
        if (!ec && is_running_.load()) {
            on_pacer_tick();
            start_pacer_timer();
        }
    });
}

void ReliableMux::on_pacer_tick() {
    if (!is_running_.load()) return;

    double now = get_current_time_seconds();
    auto all_peers = snapshot_peers();

    for (const auto& peer : all_peers) {
        std::vector<QueuedPacket> batch;
        bool should_send_cng = false;
        {
            std::lock_guard<std::mutex> slock(peer->session_mutex);
            if (peer->state != MuxState::CONNECTED) continue;

            // Drain up to 4 paced packets per 20-40ms tick (smooth video-frame cadence)
            while (!peer->paced_send_queue.empty() && batch.size() < 4) {
                batch.push_back(std::move(peer->paced_send_queue.front()));
                peer->paced_send_queue.pop();
            }

            // If idle for >= 20ms and no queued data, emit Opus-like DTX/CNG comfort noise
            if (batch.empty() && (now - peer->last_packet_sent_time) >= 0.020) {
                should_send_cng = true;
            }
        }

        if (!batch.empty()) {
            for (const auto& qp : batch) {
                send_direct_udp(qp.packet, qp.dest, peer);
            }
        } else if (should_send_cng) {
            send_cng_packet(peer);
        }
    }
}

void ReliableMux::send_cng_packet(const std::shared_ptr<PeerSession>& peer) {
    if (!peer || !is_running_.load()) return;

    thread_local std::mt19937 cng_gen([]() {
        std::random_device rd;
        return rd();
    }());
    std::uniform_int_distribution<size_t> cng_len_dis(8, 44);
    size_t cng_len = cng_len_dis(cng_gen);

    std::vector<uint8_t> cng_payload(cng_len);
    RAND_bytes(cng_payload.data(), static_cast<int>(cng_len));

    TSFrame keepalive_frame{ 0, CMD_KEEPALIVE, 0, 0, std::move(cng_payload) };
    std::vector<uint8_t> frame_bytes = keepalive_frame.pack();

    uint32_t next_rtp = ++peer->rtp_seq;
    auto pc = get_peer_crypto(peer);
    std::vector<uint8_t> pkt = pc ? pc->encrypt(next_rtp, pick_ssrc(), frame_bytes)
                                  : crypto_.encrypt(next_rtp, pick_ssrc(), frame_bytes);

    boost::asio::ip::udp::endpoint dest;
    {
        std::lock_guard<std::mutex> slock(peer->session_mutex);
        if (peer->state != MuxState::CONNECTED) return;
        dest = peer->endpoint;
    }

    cng_packets_sent_.fetch_add(1);
    send_direct_udp(pkt, dest, peer);
}

void ReliableMux::ensure_reality_resolved() {
    std::string dest_str;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (reality_resolved_ && reality_endpoint_.port() != 0) return;
        dest_str = reality_dest_;
    }
    if (dest_str.empty()) return;

    std::string host = dest_str;
    std::string port_str = "19302";
    auto colon = dest_str.rfind(':');
    if (colon != std::string::npos && colon + 1 < dest_str.size()) {
        host = dest_str.substr(0, colon);
        port_str = dest_str.substr(colon + 1);
    }

    boost::system::error_code ec;
    auto addr = boost::asio::ip::make_address(host, ec);
    if (!ec) {
        uint16_t port = static_cast<uint16_t>(std::atoi(port_str.c_str()));
        if (port == 0) port = 19302;
        std::lock_guard<std::mutex> lock(state_mutex_);
        reality_endpoint_ = boost::asio::ip::udp::endpoint(addr, port);
        reality_resolved_ = true;
        return;
    }

    try {
        boost::asio::ip::udp::resolver resolver(io_context_);
        auto results = resolver.resolve(boost::asio::ip::udp::v4(), host, port_str, ec);
        if (!ec && results.begin() != results.end()) {
            std::lock_guard<std::mutex> lock(state_mutex_);
            reality_endpoint_ = results.begin()->endpoint();
            reality_resolved_ = true;
        }
    } catch (...) {
    }
}

void ReliableMux::start_reality_relay_receive() {
    if (!is_server_ || !is_running_.load() || !reality_relay_socket_.is_open()) return;

    auto maybe_self = weak_from_this().lock();

    reality_relay_socket_.async_receive_from(
        boost::asio::buffer(reality_relay_recv_buf_), reality_relay_sender_endpoint_,
        [this, maybe_self](const boost::system::error_code& ec, std::size_t bytes_transferred) {
            if (!is_running_.load()) return;
            if (!ec && bytes_transferred > 0) {
                handle_reality_response(reality_relay_recv_buf_.data(), bytes_transferred);
                start_reality_relay_receive();
            } else if (ec != boost::asio::error::operation_aborted) {
                start_reality_relay_receive();
            }
        });
}

void ReliableMux::deflect_to_reality(const uint8_t* data, size_t length, const boost::asio::ip::udp::endpoint& sender) {
    reality_deflected_probes_.fetch_add(1);
    if (!data || length == 0 || !is_running_.load() || !reality_relay_socket_.is_open()) return;

    ensure_reality_resolved();

    boost::asio::ip::udp::endpoint target_ep;
    bool resolved = false;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        resolved = reality_resolved_;
        target_ep = reality_endpoint_;
    }
    if (!resolved || target_ep.port() == 0) return;

    double now = get_current_time_seconds();
    {
        std::lock_guard<std::mutex> rlock(reality_mutex_);
        // Prune stale prober entries (> 10s old)
        for (auto it = stun_probers_by_tx_.begin(); it != stun_probers_by_tx_.end(); ) {
            if (now - it->second.timestamp > 10.0) {
                it = stun_probers_by_tx_.erase(it);
            } else {
                ++it;
            }
        }
        while (!non_stun_probers_.empty() && (now - non_stun_probers_.front().second > 10.0)) {
            non_stun_probers_.pop_front();
        }

        if (has_valid_stun_header(data, length)) {
            std::string tx_key(reinterpret_cast<const char*>(data + 8), 12);
            stun_probers_by_tx_[tx_key] = StunProbeRecord{ sender, now };
        } else {
            if (non_stun_probers_.size() >= 256) {
                non_stun_probers_.pop_front();
            }
            non_stun_probers_.emplace_back(sender, now);
        }
    }

    auto shared_pkt = std::make_shared<std::vector<uint8_t>>(data, data + length);
    reality_relay_socket_.async_send_to(
        boost::asio::buffer(*shared_pkt), target_ep,
        [shared_pkt](const boost::system::error_code&, std::size_t) {});
}

void ReliableMux::handle_reality_response(const uint8_t* data, size_t length) {
    if (!data || length == 0 || !is_running_.load()) return;

    boost::asio::ip::udp::endpoint prober_ep;
    bool found = false;

    {
        std::lock_guard<std::mutex> rlock(reality_mutex_);
        if (has_valid_stun_header(data, length)) {
            std::string tx_key(reinterpret_cast<const char*>(data + 8), 12);
            auto it = stun_probers_by_tx_.find(tx_key);
            if (it != stun_probers_by_tx_.end()) {
                prober_ep = it->second.prober_ep;
                stun_probers_by_tx_.erase(it);
                found = true;
            }
        }
        if (!found && !non_stun_probers_.empty()) {
            prober_ep = non_stun_probers_.front().first;
            non_stun_probers_.pop_front();
            found = true;
        }
    }

    if (!found) return;

    auto shared_resp = std::make_shared<std::vector<uint8_t>>(data, data + length);
    socket_.async_send_to(
        boost::asio::buffer(*shared_resp), prober_ep,
        [shared_resp](const boost::system::error_code&, std::size_t) {});
}
