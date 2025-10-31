#include "key_derivation.hpp"

#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#include <fstream>
#include <iostream>
#include <cstring>
#include <cmath>

namespace cryptobench {

using Bytes = std::vector<unsigned char>;

static void print_openssl_errors(const char *label) {
    std::cerr << label << ": ";
    ERR_print_errors_fp(stderr);
}

Bytes generate_master_key(std::size_t length) {
    Bytes key(length);
    if (1 != RAND_bytes(key.data(), static_cast<int>(length))) {
        print_openssl_errors("RAND_bytes failed");
        return Bytes{};
    }
    return key;
}

bool save_master_key(const std::string &path, const Bytes &key) {
    std::ofstream f(path, std::ios::binary);
    if (!f) {
        std::cerr << "Failed to open file for writing: " << path << "\n";
        return false;
    }
    f.write(reinterpret_cast<const char*>(key.data()), static_cast<std::streamsize>(key.size()));
    return f.good();
}

bool load_master_key(const std::string &path, Bytes &out_key) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        std::cerr << "Failed to open key file: " << path << "\n";
        return false;
    }
    std::streamsize sz = f.tellg();
    f.seekg(0, std::ios::beg);
    if (sz <= 0) {
        std::cerr << "Key file empty or unreadable: " << path << "\n";
        return false;
    }
    out_key.resize(static_cast<std::size_t>(sz));
    if (!f.read(reinterpret_cast<char*>(out_key.data()), sz)) {
        std::cerr << "Failed to read key file: " << path << "\n";
        return false;
    }
    return true;
}

// HKDF-SHA256 (RFC 5869) implemented using HMAC(SHA256).
// - ikm = input keying material (master key)
// - info = optional context & application specific information
// - out_len = desired length of output keying material
static bool hkdf_sha256(const Bytes &ikm, const unsigned char *info, std::size_t info_len,
                        std::size_t out_len, Bytes &out) {
    const size_t hash_len = 32; // SHA256
    if (out_len > 255 * hash_len) {
        std::cerr << "hkdf: requested length too large\n";
        return false;
    }

    // If salt is not provided, use a zero-filled salt of HashLen per RFC 5869
    unsigned char zero_salt[32];
    std::memset(zero_salt, 0, hash_len);

    unsigned int prk_len = 0;
    unsigned char prk[32];

    // HKDF-Extract: PRK = HMAC-Hash(salt, IKM)
    if (!HMAC(EVP_sha256(), zero_salt, static_cast<int>(hash_len),
              ikm.data(), static_cast<int>(ikm.size()), prk, &prk_len) || prk_len != hash_len) {
        print_openssl_errors("HMAC (HKDF-Extract) failed");
        return false;
    }

    // HKDF-Expand
    out.clear();
    out.reserve(out_len);

    unsigned char previous[32];
    size_t previous_len = 0;

    size_t n = (out_len + hash_len - 1) / hash_len;
    for (unsigned i = 1; i <= n; ++i) {
        // data = previous || info || counter
        // prepare a buffer: previous_len + info_len + 1
        std::vector<unsigned char> buf;
        if (previous_len > 0) {
            buf.insert(buf.end(), previous, previous + previous_len);
        }
        if (info && info_len > 0) {
            buf.insert(buf.end(), info, info + info_len);
        }
        buf.push_back(static_cast<unsigned char>(i));

        unsigned int t_len = 0;
        unsigned char t[32];
        if (!HMAC(EVP_sha256(), prk, static_cast<int>(prk_len),
                  buf.data(), static_cast<int>(buf.size()), t, &t_len) || t_len != hash_len) {
            print_openssl_errors("HMAC (HKDF-Expand) failed");
            return false;
        }

        // append T to out (or partial chunk for last block)
        size_t need = out_len - out.size();
        size_t to_copy = std::min<size_t>(need, hash_len);
        out.insert(out.end(), t, t + to_copy);

        // set previous = t
        std::memcpy(previous, t, hash_len);
        previous_len = hash_len;
    }

    return out.size() == out_len;
}

bool derive_keys(const Bytes &master_key, DerivedKeys &out) {
    if (master_key.empty()) return false;

    const unsigned char info_aes_ctr[] = "aes-128-ctr";
    const unsigned char info_chacha[] = "chacha20";
    const unsigned char info_hmac[] = "hmac-sha256";
    const unsigned char info_aes_gcm[] = "aes-128-gcm";
    const unsigned char info_chacha_poly[] = "chacha20-poly1305";

    bool ok = true;
    ok &= hkdf_sha256(master_key, info_aes_ctr, sizeof(info_aes_ctr) - 1, 16, out.aes_ctr);
    ok &= hkdf_sha256(master_key, info_chacha, sizeof(info_chacha) - 1, 32, out.chacha20);
    ok &= hkdf_sha256(master_key, info_hmac, sizeof(info_hmac) - 1, 32, out.hmac);
    ok &= hkdf_sha256(master_key, info_aes_gcm, sizeof(info_aes_gcm) - 1, 16, out.aes_gcm);
    ok &= hkdf_sha256(master_key, info_chacha_poly, sizeof(info_chacha_poly) - 1, 32, out.chacha20_poly);

    return ok;
}

} // namespace cryptobench
