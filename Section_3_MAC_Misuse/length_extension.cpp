// length_extension.cpp
// CIS4360 final project - Section 3 (MAC misuse)
// Demo: secret-prefix MD5 "MAC" is forgeable by a length-extension attack,
// the same bug Duong and Rizzo found in Flickr's API request signing in 2009.
// The fix (HMAC-SHA256) is also demonstrated and shown to resist the attack.
//
// This program implements MD5 FROM SCRATCH (RFC 1321). That is necessary
// because the length-extension attack requires restarting a Merkle-Damgard
// hash from an arbitrary internal state, which OpenSSL's EVP_MD API does not
// expose. The MD5 implementation below is for this demonstration only; it is
// not meant for any real security use (MD5 itself is broken for other
// reasons and should never be used to protect real data).
//
// Build:  g++ -std=c++17 -Wall -Wextra -O2 length_extension.cpp -o length_extension -lcrypto
// Run:    ./length_extension

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using Bytes = std::vector<uint8_t>;

static std::string hex(const Bytes& b) {
    std::ostringstream o;
    for (uint8_t c : b) o << std::hex << std::setw(2) << std::setfill('0') << (int)c;
    return o.str();
}


// =====================================================================
// Minimal MD5 (RFC 1321), written to expose two things a library normally
// hides: the raw padding bytes, and the ability to resume hashing from an
// arbitrary 128-bit state. Both are exactly what a length-extension attack
// needs.
// =====================================================================
namespace md5impl {

struct State {
    uint32_t a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
};

static inline uint32_t rotl(uint32_t x, int c) { return (x << c) | (x >> (32 - c)); }

// Processes exactly one 64-byte block, updating st in place.
static void process_block(State& st, const uint8_t* block) {
    static const uint32_t K[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};
    static const int S[64] = {
        7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
        5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
        4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
        6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21};

    uint32_t M[16];
    for (int i = 0; i < 16; ++i)
        M[i] = (uint32_t)block[i*4] | (uint32_t)block[i*4+1] << 8 |
               (uint32_t)block[i*4+2] << 16 | (uint32_t)block[i*4+3] << 24;

    uint32_t A = st.a, B = st.b, C = st.c, D = st.d;
    for (int i = 0; i < 64; ++i) {
        uint32_t F; int g;
        if (i < 16)      { F = (B & C) | (~B & D);         g = i; }
        else if (i < 32) { F = (D & B) | (~D & C);         g = (5*i + 1) % 16; }
        else if (i < 48) { F = B ^ C ^ D;                  g = (3*i + 5) % 16; }
        else             { F = C ^ (B | ~D);                g = (7*i) % 16; }
        uint32_t tmp = D;
        D = C; C = B;
        B = B + rotl(A + F + K[i] + M[g], S[i]);
        A = tmp;
    }
    st.a += A; st.b += B; st.c += C; st.d += D;
}

// Standard MD5 padding for a message of total length `msgLenBytes`.
static Bytes padding_for_length(uint64_t msgLenBytes) {
    Bytes pad;
    pad.push_back(0x80);
    while ((msgLenBytes + pad.size()) % 64 != 56) pad.push_back(0x00);
    uint64_t bitLen = msgLenBytes * 8;
    for (int i = 0; i < 8; ++i) pad.push_back((uint8_t)(bitLen >> (8 * i)));
    return pad;
}

// Ordinary MD5 over a full message (used to play the role of the "server").
static Bytes md5(const Bytes& msg) {
    State st;
    Bytes data = msg;
    Bytes pad = padding_for_length(msg.size());
    data.insert(data.end(), pad.begin(), pad.end());
    for (size_t off = 0; off < data.size(); off += 64) process_block(st, &data[off]);
    Bytes out(16);
    uint32_t words[4] = {st.a, st.b, st.c, st.d};
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j) out[i*4+j] = (uint8_t)(words[i] >> (8*j));
    return out;
}

// Resume MD5 from a given 16-byte digest, treating it as the internal state
// after `priorLenBytes` bytes have already been processed, then hash
// `suffix` onward (with correct padding for the TOTAL length). This is the
// attacker's move: it requires no knowledge of the original message.
static Bytes md5_resume(const Bytes& priorDigest, uint64_t priorLenBytes, const Bytes& suffix) {
    State st;
    st.a = (uint32_t)priorDigest[0] | (uint32_t)priorDigest[1] << 8 |
           (uint32_t)priorDigest[2] << 16 | (uint32_t)priorDigest[3] << 24;
    st.b = (uint32_t)priorDigest[4] | (uint32_t)priorDigest[5] << 8 |
           (uint32_t)priorDigest[6] << 16 | (uint32_t)priorDigest[7] << 24;
    st.c = (uint32_t)priorDigest[8] | (uint32_t)priorDigest[9] << 8 |
           (uint32_t)priorDigest[10] << 16 | (uint32_t)priorDigest[11] << 24;
    st.d = (uint32_t)priorDigest[12] | (uint32_t)priorDigest[13] << 8 |
           (uint32_t)priorDigest[14] << 16 | (uint32_t)priorDigest[15] << 24;

    // The attacker does not know the original bytes, only their length, so
    // it reconstructs what the padding for THAT length looked like, then
    // appends its own suffix. The hash function will, in total, have
    // processed: original || padding(priorLen) || suffix.
    Bytes glue = padding_for_length(priorLenBytes);
    uint64_t totalLen = priorLenBytes + glue.size();

    Bytes data = suffix;
    Bytes finalPad = padding_for_length(totalLen + suffix.size());
    data.insert(data.end(), finalPad.begin(), finalPad.end());
    for (size_t off = 0; off < data.size(); off += 64) process_block(st, &data[off]);

    Bytes out(16);
    uint32_t words[4] = {st.a, st.b, st.c, st.d};
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j) out[i*4+j] = (uint8_t)(words[i] >> (8*j));
    return out;
}

} // namespace md5impl

// =====================================================================
// The vulnerable scheme: secret-prefix MAC = MD5(secret || message).
// This mirrors Flickr's api_sig = md5(SECRET || sorted_params), which
// Duong and Rizzo (2009) showed is forgeable this way.
// =====================================================================
static Bytes insecure_sign(const std::string& secret, const Bytes& message) {
    Bytes combined(secret.begin(), secret.end());
    combined.insert(combined.end(), message.begin(), message.end());
    return md5impl::md5(combined);
}
static bool insecure_verify(const std::string& secret, const Bytes& message, const Bytes& tag) {
    Bytes expected = insecure_sign(secret, message);
    return CRYPTO_memcmp(expected.data(), tag.data(), 16) == 0;
}

// =====================================================================
// The fix: HMAC-SHA256(key, message). The outer hash application masks the
// inner chaining value, so an attacker who sees a tag cannot resume hashing
// from it the way MD5's bare Merkle-Damgard state allows.
// =====================================================================
static Bytes fixed_sign(const std::string& key, const Bytes& message) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int outLen = 0;
    HMAC(EVP_sha256(), key.data(), (int)key.size(), message.data(), message.size(), out, &outLen);
    return Bytes(out, out + outLen);
}
static bool fixed_verify(const std::string& key, const Bytes& message, const Bytes& tag) {
    Bytes expected = fixed_sign(key, message);
    if (expected.size() != tag.size()) return false;
    return CRYPTO_memcmp(expected.data(), tag.data(), tag.size()) == 0;
}

static Bytes to_bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

int main() {
    // The server's secret. The attacker never learns this value directly;
    // it only ever sees (message, tag) pairs, the way a Flickr login URL
    // and its api_sig would be visible on the wire.
    const std::string SECRET = "s3cr3t_flickr_style_key"; // attacker must know/guess this length, not its contents
    const size_t SECRET_LEN = SECRET.size();

    std::cout << "=== Length-extension forgery on a secret-prefix MD5 MAC ===\n";
    std::cout << "(mirrors the 2009 Flickr API signature forgery by Duong & Rizzo)\n\n";

    // A signed request the attacker can observe, analogous to a Flickr
    // login URL: api_key=...&perms=read, signed as MD5(SECRET || params).
    std::string original = "api_key=44fefa05permsread";
    Bytes originalMsg = to_bytes(original);
    Bytes tag = insecure_sign(SECRET, originalMsg);

    std::cout << "[Observed] message = \"" << original << "\"\n";
    std::cout << "           tag     = " << hex(tag) << "   (api_sig the attacker sees on the wire)\n\n";

    // The attacker's goal: get the server to accept
    //   original || MD5-padding(SECRET || original) || "&perms=delete"
    // as validly signed, without ever learning SECRET.
    std::string extra = "&perms=delete";
    Bytes extraBytes = to_bytes(extra);

    uint64_t priorLen = SECRET_LEN + originalMsg.size(); // attacker only needs this LENGTH, not the secret itself
    Bytes forgedTag = md5impl::md5_resume(tag, priorLen, extraBytes);

    // Reconstruct the glue (secret-length padding) purely to show the full
    // forged message; the attacker can compute this because MD5 padding
    // depends only on length, not on secret content.
    Bytes glue = md5impl::padding_for_length(priorLen);
    Bytes forgedMessage = originalMsg;              // the attacker does not need the secret to build this...
    forgedMessage.insert(forgedMessage.end(), glue.begin(), glue.end()); // ...only its LENGTH
    forgedMessage.insert(forgedMessage.end(), extraBytes.begin(), extraBytes.end());

    std::cout << "[Attacker] knows only: the message above, its tag, and the SECRET's length (" << SECRET_LEN << " bytes)\n";
    std::cout << "[Attacker] wants to append: \"" << extra << "\"\n";
    std::cout << "[Attacker] builds forged message = original || MD5_padding || \"" << extra << "\"\n";
    std::cout << "           forged message (hex)  = " << hex(forgedMessage) << "\n";
    std::cout << "           forged tag             = " << hex(forgedTag) << "\n\n";

    bool insecureAccepted = insecure_verify(SECRET, forgedMessage, forgedTag);
    std::cout << "[Server]   verifying forged request with the secret-prefix MD5 MAC:\n";
    std::cout << "           result: " << (insecureAccepted ? "ACCEPTED  <-- forgery succeeded! (no knowledge of SECRET was used)"
                                                              : "rejected") << "\n\n";

    // ---- Now show the fix: HMAC-SHA256 ----
    std::cout << "=== Same idea, but signed with HMAC-SHA256 (the fix) ===\n\n";
    Bytes hmacTag = fixed_sign(SECRET, originalMsg);
    std::cout << "[Observed] message = \"" << original << "\"\n";
    std::cout << "           tag     = " << hex(hmacTag) << "\n\n";

    // The attacker tries the SAME trick: splice padding-looking bytes and
    // extra data onto the message, keeping the same HMAC tag. There is no
    // way to "resume" HMAC from a tag, because the tag is H(key||H(key||m)),
    // not a raw chaining value, so we simply show the forged message is
    // rejected under the real HMAC verification.
    Bytes hmacForgedMessage = originalMsg;
    hmacForgedMessage.insert(hmacForgedMessage.end(), glue.begin(), glue.end());
    hmacForgedMessage.insert(hmacForgedMessage.end(), extraBytes.begin(), extraBytes.end());

    bool hmacAccepted = fixed_verify(SECRET, hmacForgedMessage, hmacTag);
    std::cout << "[Attacker] tries the identical splice against the HMAC tag.\n";
    std::cout << "[Server]   verifying forged request with HMAC-SHA256:\n";
    std::cout << "           result: " << (hmacAccepted ? "ACCEPTED (unexpected!)" : "rejected  <-- forgery fails") << "\n";
    std::cout << "           Why: HMAC's outer hash application, H(key || H(key || m)),\n"
              << "                masks the inner chaining value, so there is no raw\n"
              << "                Merkle-Damgard state for the attacker to resume from.\n";

    return (insecureAccepted && !hmacAccepted) ? 0 : 2;
}
