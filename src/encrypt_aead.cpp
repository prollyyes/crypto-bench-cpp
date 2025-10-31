// src/encrypt_aead.cpp - implementations for AEAD APIs (AES-GCM, ChaCha20-Poly1305)

#include "encrypt_aead.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "poly1305.hpp"
#include <stdexcept>
#include <string>
#include <cstring>

namespace cryptobench {

using Bytes = std::vector<unsigned char>;

static void throw_openssl_err(const char *label) {
	unsigned long e = ERR_get_error();
	char buf[256];
	ERR_error_string_n(e, buf, sizeof(buf));
	throw std::runtime_error(std::string(label) + ": " + buf);
}

// AES-128-GCM encrypt (AEAD API)
std::tuple<Bytes, Bytes, Bytes> aes_gcm_encrypt(const Bytes &plaintext, const Bytes &key) {
	if (key.size() != 16) throw std::runtime_error("AES-GCM key must be 16 bytes");

	const size_t nonce_len = 12;
	const size_t tag_len = 16;

	Bytes nonce(nonce_len);
	if (1 != RAND_bytes(nonce.data(), static_cast<int>(nonce_len))) throw_openssl_err("RAND_bytes");

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) throw_openssl_err("EVP_CIPHER_CTX_new");

	if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr)) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_EncryptInit_ex");
	}
	if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce_len), nullptr)) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_CIPHER_CTX_ctrl SET_IVLEN");
	}
	if (1 != EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data())) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_EncryptInit_ex set key/iv");
	}

	Bytes ciphertext(plaintext.size());
	int outlen = 0;
	if (1 != EVP_EncryptUpdate(ctx, ciphertext.data(), &outlen, plaintext.data(), static_cast<int>(plaintext.size()))) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_EncryptUpdate");
	}
	int tmplen = 0;
	if (1 != EVP_EncryptFinal_ex(ctx, ciphertext.data() + outlen, &tmplen)) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_EncryptFinal_ex");
	}
	ciphertext.resize(outlen + tmplen);

	Bytes tag(tag_len);
	if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag_len), tag.data())) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_CIPHER_CTX_ctrl GET_TAG");
	}

	EVP_CIPHER_CTX_free(ctx);
	return {nonce, ciphertext, tag};
}

Bytes aes_gcm_decrypt(const Bytes &nonce, const Bytes &ciphertext, const Bytes &tag, const Bytes &key) {
	if (key.size() != 16) throw std::runtime_error("AES-GCM key must be 16 bytes");
	if (nonce.size() != 12) throw std::runtime_error("AES-GCM nonce must be 12 bytes");
	if (tag.size() != 16) throw std::runtime_error("AES-GCM tag must be 16 bytes");

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) throw_openssl_err("EVP_CIPHER_CTX_new");

	if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr)) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_DecryptInit_ex");
	}
	if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr)) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_CIPHER_CTX_ctrl SET_IVLEN");
	}
	if (1 != EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data())) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_DecryptInit_ex set key/iv");
	}

	Bytes plaintext(ciphertext.size());
	int outlen = 0;
	if (1 != EVP_DecryptUpdate(ctx, plaintext.data(), &outlen, ciphertext.data(), static_cast<int>(ciphertext.size()))) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_DecryptUpdate");
	}

	if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()), const_cast<unsigned char*>(tag.data()))) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_CIPHER_CTX_ctrl SET_TAG");
	}

	int tmplen = 0;
	if (1 != EVP_DecryptFinal_ex(ctx, plaintext.data() + outlen, &tmplen)) {
		EVP_CIPHER_CTX_free(ctx);
		throw std::runtime_error("AES-GCM authentication failed");
	}
	plaintext.resize(outlen + tmplen);
	EVP_CIPHER_CTX_free(ctx);
	return plaintext;
}

// -----------------------------------------------------------------------------
// ChaCha20-Poly1305 composed implementation (RFC7539)
// Derive Poly1305 key from ChaCha20 block 0, encrypt with block 1, compute Poly1305 tag.

// Composed ChaCha20-Poly1305 (RFC 7539)
// Poly1305 one-time key is the first 32 bytes of the ChaCha20 block with counter=0.
// Encryption uses ChaCha20 with counter=1.
std::tuple<Bytes, Bytes, Bytes> chacha20_poly1305_encrypt(const Bytes &plaintext, const Bytes &key) {
	if (key.size() != 32) throw std::runtime_error("ChaCha20-Poly1305 key must be 32 bytes");
	const size_t nonce_len = 12;
	const size_t tag_len = 16;

	Bytes nonce(nonce_len);
	if (1 != RAND_bytes(nonce.data(), static_cast<int>(nonce_len))) throw_openssl_err("RAND_bytes");

	// Derive Poly1305 key by generating ChaCha20 keystream block 0
	unsigned char iv0[16] = {0};
	// counter = 0 (first 4 bytes little-endian), then 12-byte nonce
	memcpy(iv0 + 4, nonce.data(), nonce_len);

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) throw_openssl_err("EVP_CIPHER_CTX_new");
	if (1 != EVP_EncryptInit_ex(ctx, EVP_chacha20(), nullptr, key.data(), iv0)) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_EncryptInit_ex chacha20 block0");
	}

	// generate 64 bytes keystream by encrypting zeroes
	Bytes zero_block(64, 0);
	Bytes keystream(64);
	int ks_len = 0;
	if (1 != EVP_EncryptUpdate(ctx, keystream.data(), &ks_len, zero_block.data(), static_cast<int>(zero_block.size()))) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_EncryptUpdate chacha20 block0");
	}
	EVP_CIPHER_CTX_free(ctx);

	unsigned char poly_key[32];
	memcpy(poly_key, keystream.data(), 32);

	// Encrypt with counter = 1
	unsigned char iv1[16] = {0};
	iv1[0] = 1; // counter = 1 (little-endian)
	memcpy(iv1 + 4, nonce.data(), nonce_len);

	EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
	if (!ectx) throw_openssl_err("EVP_CIPHER_CTX_new encrypt");
	if (1 != EVP_EncryptInit_ex(ectx, EVP_chacha20(), nullptr, key.data(), iv1)) {
		EVP_CIPHER_CTX_free(ectx);
		throw_openssl_err("EVP_EncryptInit_ex chacha20 encrypt");
	}

	Bytes ciphertext(plaintext.size());
	int outlen = 0;
	if (plaintext.size() > 0) {
		if (1 != EVP_EncryptUpdate(ectx, ciphertext.data(), &outlen, plaintext.data(), static_cast<int>(plaintext.size()))) {
			EVP_CIPHER_CTX_free(ectx);
			throw_openssl_err("EVP_EncryptUpdate chacha20 encrypt");
		}
	}
	int tmplen = 0;
	if (1 != EVP_EncryptFinal_ex(ectx, ciphertext.data() + outlen, &tmplen)) {
		EVP_CIPHER_CTX_free(ectx);
		throw_openssl_err("EVP_EncryptFinal_ex chacha20 encrypt");
	}
	ciphertext.resize(outlen + tmplen);
	EVP_CIPHER_CTX_free(ectx);

	// Build Poly1305 input: AAD (none) -> ciphertext -> padding -> lengths
	size_t c_len = ciphertext.size();
	size_t pad_c = (16 - (c_len % 16)) % 16;
	std::vector<unsigned char> mac_data;
	mac_data.reserve(c_len + pad_c + 16);
	if (c_len) mac_data.insert(mac_data.end(), ciphertext.begin(), ciphertext.end());
	if (pad_c) mac_data.insert(mac_data.end(), pad_c, 0);
	// append 8-byte little-endian AAD length (0)
	for (int i = 0; i < 8; ++i) mac_data.push_back(0);
	// append 8-byte little-endian ciphertext length
	uint64_t clen_le = static_cast<uint64_t>(c_len);
	for (int i = 0; i < 8; ++i) mac_data.push_back((clen_le >> (8*i)) & 0xff);

	Bytes tag(tag_len);
	poly1305_auth(tag.data(), mac_data.data(), mac_data.size(), poly_key);

	return {nonce, ciphertext, tag};
}

Bytes chacha20_poly1305_decrypt(const Bytes &nonce, const Bytes &ciphertext, const Bytes &tag, const Bytes &key) {
	if (key.size() != 32) throw std::runtime_error("ChaCha20-Poly1305 key must be 32 bytes");
	if (nonce.size() != 12) throw std::runtime_error("ChaCha20-Poly1305 nonce must be 12 bytes");
	if (tag.size() != 16) throw std::runtime_error("ChaCha20-Poly1305 tag must be 16 bytes");

	// Derive Poly1305 key from block 0
	unsigned char iv0[16] = {0};
	memcpy(iv0 + 4, nonce.data(), 12);
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) throw_openssl_err("EVP_CIPHER_CTX_new block0 decrypt");
	if (1 != EVP_EncryptInit_ex(ctx, EVP_chacha20(), nullptr, key.data(), iv0)) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_EncryptInit_ex chacha20 block0 decrypt");
	}
	Bytes zero_block(64, 0);
	Bytes keystream(64);
	int ks_len = 0;
	if (1 != EVP_EncryptUpdate(ctx, keystream.data(), &ks_len, zero_block.data(), static_cast<int>(zero_block.size()))) {
		EVP_CIPHER_CTX_free(ctx);
		throw_openssl_err("EVP_EncryptUpdate chacha20 block0 decrypt");
	}
	EVP_CIPHER_CTX_free(ctx);
	unsigned char poly_key[32];
	memcpy(poly_key, keystream.data(), 32);

	// Compute expected tag
	size_t c_len = ciphertext.size();
	size_t pad_c = (16 - (c_len % 16)) % 16;
	std::vector<unsigned char> mac_data;
	mac_data.reserve(c_len + pad_c + 16);
	if (c_len) mac_data.insert(mac_data.end(), ciphertext.begin(), ciphertext.end());
	if (pad_c) mac_data.insert(mac_data.end(), pad_c, 0);
	for (int i = 0; i < 8; ++i) mac_data.push_back(0);
	uint64_t clen_le = static_cast<uint64_t>(c_len);
	for (int i = 0; i < 8; ++i) mac_data.push_back((clen_le >> (8*i)) & 0xff);

	unsigned char expected[16];
	poly1305_auth(expected, mac_data.data(), mac_data.size(), poly_key);
	if (!poly1305_verify_tag(expected, tag.data())) throw std::runtime_error("ChaCha20-Poly1305 authentication failed");

	// Decrypt with counter = 1
	unsigned char iv1[16] = {0};
	iv1[0] = 1;
	memcpy(iv1 + 4, nonce.data(), 12);
	EVP_CIPHER_CTX *dctx = EVP_CIPHER_CTX_new();
	if (!dctx) throw_openssl_err("EVP_CIPHER_CTX_new decrypt");
	if (1 != EVP_DecryptInit_ex(dctx, EVP_chacha20(), nullptr, key.data(), iv1)) {
		EVP_CIPHER_CTX_free(dctx);
		throw_openssl_err("EVP_DecryptInit_ex chacha20 decrypt");
	}
	Bytes plaintext(ciphertext.size());
	int outlen = 0;
	if (!ciphertext.empty()) {
		if (1 != EVP_DecryptUpdate(dctx, plaintext.data(), &outlen, ciphertext.data(), static_cast<int>(ciphertext.size()))) {
			EVP_CIPHER_CTX_free(dctx);
			throw_openssl_err("EVP_DecryptUpdate chacha20 decrypt");
		}
	}
	int tmplen = 0;
	if (1 != EVP_DecryptFinal_ex(dctx, plaintext.data() + outlen, &tmplen)) {
		EVP_CIPHER_CTX_free(dctx);
		throw_openssl_err("EVP_DecryptFinal_ex chacha20 decrypt");
	}
	plaintext.resize(outlen + tmplen);
	EVP_CIPHER_CTX_free(dctx);
	return plaintext;
}

} // namespace cryptobench
