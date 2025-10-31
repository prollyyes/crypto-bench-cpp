#include "encrypt_then_mac.hpp"
#include "key_derivation.hpp"
#include <iostream>
#include <cassert>

int main() {
    using namespace cryptobench;

    // derive keys from a random master key
    Bytes master = generate_master_key(32);
    DerivedKeys keys;
    if (!derive_keys(master, keys)) {
        std::cerr << "derive_keys failed\n";
        return 1;
    }

    // small plaintext
    Bytes pt(1024, 0x42);

    auto [iv, ct, tag] = aes_ctr_hmac_encrypt(pt, keys.aes_ctr, keys.hmac);
    Bytes dec = aes_ctr_hmac_decrypt(iv, ct, tag, keys.aes_ctr, keys.hmac);
    assert(dec == pt);
    std::cout << "AES-CTR+HMAC test passed\n";

    auto [n2, ct2, tag2] = chacha20_hmac_encrypt(pt, keys.chacha20, keys.hmac);
    Bytes dec2 = chacha20_hmac_decrypt(n2, ct2, tag2, keys.chacha20, keys.hmac);
    assert(dec2 == pt);
    std::cout << "ChaCha20+HMAC test passed\n";

    return 0;
}