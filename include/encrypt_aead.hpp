#pragma once

#include <vector>
#include <cstddef>
#include <tuple>

namespace cryptobench {

using Bytes = std::vector<unsigned char>;

// AES-128-GCM AEAD, uses 12-byte nonce, returns (nonce, ciphertext, tag)
// key must be 16 bytes

std::tuple<Bytes, Bytes, Bytes> aes_gcm_encrypt(const Bytes &plaintext, const Bytes &key);
Bytes aes_gcm_decrypt(const Bytes &nonce, const Bytes &ciphertext, const Bytes &tag, const Bytes &key);

// ChaCha20-Poly1305 (AEAD). Uses 12-byte nonce, returns (nonce, ciphertext, tag)
// - key must be 32 bytes
std::tuple<Bytes, Bytes, Bytes> chacha20_poly1305_encrypt(const Bytes &plaintext, const Bytes &key);
Bytes chacha20_poly1305_decrypt(const Bytes &nonce, const Bytes &ciphertext, const Bytes &tag, const Bytes &key);

} // namespace cryptobench