// encrypt_then_mac.cpp - placeholder
#include "encrypt_then_mac.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/err.h>
#include <openssl/rand.h>

#include <stdexcept>
#include <iostream>
#include <cstring>

namespace cryptobench {

using Bytes = std::vector<unsigned char>;

static void throw_openssl(const char *label) {
    unsigned long err = ERR_get_error();
    char buf[256];
    ERR_error_string_n(err, buf, sizeof(buf));
    std::string msg = std::string(label) + ": " + buf;
    throw std::runtime_error(msg);
}

static Bytes hmac_sha256(const Bytes &key, const unsigned char *data, size_t data_len) {
    unsigned int len = EVP_MAX_MD_SIZE;
    Bytes tag(EVP_MAX_MD_SIZE);
    HMAC_CTX *ctx = HMAC_CTX_new();
    if (!ctx) throw_openssl("HMAC_CTX_new failed");

    if (1 != HMAC_Init_ex(ctx, key.data(), static_cast<int>(key.size()), EVP_sha256(), nullptr))
        throw_openssl("HMAC_Init_ex failed");

    if (data && data_len > 0) {
        if (1 != HMAC_Update(ctx, data, static_cast<int>(data_len)))
            throw_openssl("HMAC_Update failed");
    }

    if (1 != HMAC_Final(ctx, tag.data(), &len)) throw_openssl("HMAC_Final failed");
    HMAC_CTX_free(ctx);
    tag.resize(len);
    return tag; // 32 bytes for SHA256
}

// AES-128-CTR + HMAC-SHA256 Encrypt-then-MAC
std::tuple<Bytes, Bytes, Bytes> aes_ctr_hmac_encrypt(
    const Bytes &plaintext,
    const Bytes &aes_key, // 16 bytes
    const Bytes &hmac_key // 32 bytes
) {
    if (aes_key.size() != 16) throw std::runtime_error("AES key must be 16 bytes");
    if (hmac_key.empty()) throw std::runtime_error("HMAC key must not be empty");

    // iv 16 bytes
    Bytes iv(16);
    if (1 != RAND_bytes(iv.data(), static_cast<int>(iv.size()))) throw_openssl("RAND_bytes failed");

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw_openssl("EVP_CIPHER_CTX_new failed");
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), nullptr, aes_key.data(), iv.data()))
        throw_openssl("EVP_EncryptInit_ex failed");

    Bytes ciphertext(plaintext.size() + EVP_CIPHER_block_size(EVP_aes_128_ctr()));
    int out_len1 = 0;
    if (1 != EVP_EncryptUpdate(ctx, ciphertext.data(), &out_len1, plaintext.data(),
                               static_cast<int>(plaintext.size())))
        throw_openssl("EVP_EncryptUpdate failed");
    
    int out_len2 = 0;
    if (1 != EVP_EncryptFinal_ex(ctx, ciphertext.data() + out_len1, &out_len2))
        throw_openssl("EVP_EncryptFinal_ex failed");

    ciphertext.resize(out_len1 + out_len2);
    EVP_CIPHER_CTX_free(ctx);

    // MAC over iv || ciphertext

    Bytes mac_input;
    mac_input.reserve(iv.size() + ciphertext.size());
    mac_input.insert(mac_input.end(), iv.begin(), iv.end());
    mac_input.insert(mac_input.end(), ciphertext.begin(), ciphertext.end());

    Bytes tag = hmac_sha256(hmac_key, mac_input.data(), mac_input.size());

    return {iv, ciphertext, tag};
}

Bytes aes_ctr_hmac_decrypt(const Bytes &nonce, const Bytes &ciphertext, const Bytes &tag,
    const Bytes &aes_key, // 16 bytes
    const Bytes &hmac_key // 32 bytes
) {
    // verify MAC
    Bytes mac_input;
    mac_input.reserve(nonce.size() + ciphertext.size());
    mac_input.insert(mac_input.end(), nonce.begin(), nonce.end());
    mac_input.insert(mac_input.end(), ciphertext.begin(), ciphertext.end());

    Bytes expected = hmac_sha256(hmac_key, mac_input.data(), mac_input.size());
    if (expected != tag) throw std::runtime_error("HMAC verification failed");


    // decrypt
    if (aes_key.size() != 16) throw std::runtime_error("AES key must be 16 bytes");
    
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw_openssl("EVP_CIPHER_CTX_new failed");

    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_128_ctr(), nullptr, aes_key.data(), nonce.data()))
        throw_openssl("EVP_DecryptInit_ex failed");
    
    Bytes plaintext(ciphertext.size() + EVP_CIPHER_block_size(EVP_aes_128_ctr()));
    int out_len1 = 0;
    if (1 != EVP_DecryptUpdate(ctx, plaintext.data(), &out_len1, ciphertext.data(), static_cast<int>(ciphertext.size())))
        throw_openssl("EVP_DecryptUpdate failed");

    int out_len2 = 0;
    if (1 != EVP_DecryptFinal_ex(ctx, plaintext.data() + out_len1
                        , &out_len2))
        throw_openssl("EVP_DecryptFinal_ex failed");
    plaintext.resize(out_len1 + out_len2);
    EVP_CIPHER_CTX_free(ctx);
    return plaintext;
}
    
// ChaCha20 encrypt (OpenSSL EVP_chacha20)

std::tuple<Bytes, Bytes, Bytes> chacha20_hmac_encrypt(
    const Bytes &plaintext,
    const Bytes &chacha_key, // 32 bytes
    const Bytes &hmac_key // 32 bytes
) {
    if (chacha_key.size() != 32) throw std::runtime_error("chacha_key must be 32 bytes");
    if (hmac_key.empty()) throw std::runtime_error("hmac_key empty");

    // Use 16-byte nonce for EVP_chacha20 in OpenSSL (counter+nonce model)
    Bytes nonce(16);
    if (1 != RAND_bytes(nonce.data(), static_cast<int>(nonce.size()))) throw_openssl("RAND_bytes nonce");

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw_openssl("EVP_CIPHER_CTX_new");

    if (1 != EVP_EncryptInit_ex(ctx, EVP_chacha20(), nullptr, chacha_key.data(), nonce.data()))
        throw_openssl("EVP_EncryptInit_ex (chacha20)");

    Bytes ciphertext(plaintext.size());
    int out_len1 = 0;
    if (1 != EVP_EncryptUpdate(ctx, ciphertext.data(), &out_len1, plaintext.data(), static_cast<int>(plaintext.size())))
        throw_openssl("EVP_EncryptUpdate (chacha20)");

    // ChaCha20 has no padding; final should produce zero bytes
    int out_len2 = 0;
    if (1 != EVP_EncryptFinal_ex(ctx, ciphertext.data() + out_len1, &out_len2))
        throw_openssl("EVP_EncryptFinal_ex (chacha20)");

    ciphertext.resize(out_len1 + out_len2);
    EVP_CIPHER_CTX_free(ctx);

    // MAC over nonce || ciphertext
    Bytes mac_input;
    mac_input.reserve(nonce.size() + ciphertext.size());
    mac_input.insert(mac_input.end(), nonce.begin(), nonce.end());
    mac_input.insert(mac_input.end(), ciphertext.begin(), ciphertext.end());

    Bytes tag = hmac_sha256(hmac_key, mac_input.data(), mac_input.size());
    return {nonce, ciphertext, tag};
}

Bytes chacha20_hmac_decrypt(const Bytes &nonce, const Bytes &ciphertext, const Bytes &tag,
                            const Bytes &chacha_key, const Bytes &hmac_key) {
    // Verify MAC
    Bytes mac_input;
    mac_input.reserve(nonce.size() + ciphertext.size());
    mac_input.insert(mac_input.end(), nonce.begin(), nonce.end());
    mac_input.insert(mac_input.end(), ciphertext.begin(), ciphertext.end());
    Bytes expected = hmac_sha256(hmac_key, mac_input.data(), mac_input.size());
    if (expected != tag) throw std::runtime_error("HMAC verification failed");

    if (chacha_key.size() != 32) throw std::runtime_error("chacha_key must be 32 bytes");

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw_openssl("EVP_CIPHER_CTX_new");

    if (1 != EVP_DecryptInit_ex(ctx, EVP_chacha20(), nullptr, chacha_key.data(), nonce.data()))
        throw_openssl("EVP_DecryptInit_ex (chacha20)");

    Bytes plaintext(ciphertext.size());
    int out_len1 = 0;
    if (1 != EVP_DecryptUpdate(ctx, plaintext.data(), &out_len1, ciphertext.data(), static_cast<int>(ciphertext.size())))
        throw_openssl("EVP_DecryptUpdate (chacha20)");

    int out_len2 = 0;
    if (1 != EVP_DecryptFinal_ex(ctx, plaintext.data() + out_len1, &out_len2))
        throw_openssl("EVP_DecryptFinal_ex (chacha20)");

    plaintext.resize(out_len1 + out_len2);
    EVP_CIPHER_CTX_free(ctx);
    return plaintext;
}

} // namespace cryptobench