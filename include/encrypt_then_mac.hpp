#pragma once

// encrypt_then_mac.hpp - declarations for Encrypt-then-MAC APIs
#include <vector>
#include <cstddef>
#include <string>
#include <tuple>

namespace cryptobench {

using Bytes = std::vector<unsigned char>;

// AES-128-CTR + HMAC-SHA256 Encrypt-then-MAC
std::tuple<Bytes, Bytes, Bytes> aes_ctr_hmac_encrypt(
    const Bytes &plaintext,
    const Bytes &aes_key, // 16 bytes
    const Bytes &hmac_key // 32 bytes
);

// throws std::runtime_error on verification failure
Bytes aes_ctr_hmac_decrypt(const Bytes &nonce, const Bytes &ciphertext, const Bytes &tag,
    const Bytes &aes_key, // 16 bytes
    const Bytes &hmac_key // 32 bytes
);

// ChaCha20 + HMAC-SHA256 Encrypt-then-MAC
std::tuple<Bytes, Bytes, Bytes> chacha20_hmac_encrypt(
    const Bytes &plaintext,
    const Bytes &chacha_key, // 32 bytes
    const Bytes &hmac_key // 32 bytes
);
// throws std::runtime_error on verification failure
Bytes chacha20_hmac_decrypt(const Bytes &nonce, const Bytes &ciphertext, const Bytes &tag,
    const Bytes &chacha_key, // 32 bytes
    const Bytes &hmac_key // 32 bytes
);


} // namespace cryptobench
