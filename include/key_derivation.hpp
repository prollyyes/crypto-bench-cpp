#pragma once

// key_derivation.hpp - declarations for master key generation and HKDF-based derivation

#include <string>
#include <vector>
#include <cstddef>

namespace cryptobench {

using Bytes = std::vector<unsigned char>;

struct DerivedKeys {
    Bytes aes_ctr; // AES-128-CTR key, 16 bytes
    Bytes chacha20; // ChaCha20 key, 32 bytes
    Bytes hmac; // HMAC-SHA256 key, 32 bytes
    Bytes aes_gcm; // AES-128-GCM key, 16 bytes
    Bytes chacha20_poly; // ChaCha20-Poly1305 key, 32 bytes
};

// generate a cryptographically secure master key, defaults to 32 bytes
Bytes generate_master_key(std::size_t length = 32);

// save/load the master key to/from a binary file. Returns true on success.
bool save_master_key(const std::string &path, const Bytes &key);
bool load_master_key(const std::string &path, Bytes &out_key);

// derive alel working keys from a single master key using HKDF-SHA256
// returns true on success and fills `out`.
bool derive_keys(const Bytes &master_key, DerivedKeys &out);

} // namespace cryptobench
