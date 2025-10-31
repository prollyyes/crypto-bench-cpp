#include "key_derivation.hpp"
#include <iostream>

int main() {
    using namespace cryptobench;

    Bytes master = generate_master_key(32);
    if (master.empty()) {
        std::cerr << "Failed to generate master key\n";
        return 1;
    }
    std::cout << "Master key length: " << master.size() << "\n";

    DerivedKeys keys;
    if (!derive_keys(master, keys)) {
        std::cerr << "derive_keys failed\n";
        return 2;
    }

    std::cout << "aes_ctr: " << keys.aes_ctr.size() << " bytes\n";
    std::cout << "chacha20: " << keys.chacha20.size() << " bytes\n";
    std::cout << "hmac: " << keys.hmac.size() << " bytes\n";
    std::cout << "aes_gcm: " << keys.aes_gcm.size() << " bytes\n";
    std::cout << "chacha20_poly: " << keys.chacha20_poly.size() << " bytes\n";

    return 0;
}