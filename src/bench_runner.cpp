// bench_runner.cpp - timing harness for crypto benchmarks
// Reads a test file, derives keys from a master key, runs each encryption scheme
// multiple times, verifies correctness, and writes CSV timing results.

#include "key_derivation.hpp"
#include "encrypt_then_mac.hpp"
#include "encrypt_aead.hpp"

#include <openssl/rand.h>

#include <chrono>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <functional>
#include <filesystem>

using namespace cryptobench;

static std::vector<unsigned char> read_file_bytes(const std::string &path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) throw std::runtime_error("failed to open input file: " + path);
    std::ifstream::pos_type sz = in.tellg();
    in.seekg(0, std::ios::beg);
    std::vector<unsigned char> buf(static_cast<size_t>(sz));
    if (sz > 0) in.read(reinterpret_cast<char*>(buf.data()), sz);
    return buf;
}

static std::string now_iso() {
    using namespace std::chrono;
    auto t = system_clock::now();
    auto s = system_clock::to_time_t(t);
    std::tm tm;
#ifdef _WIN32
    gmtime_s(&tm, &s);
#else
    gmtime_r(&s, &tm);
#endif
    char buf[64];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%SZ", &tm);
    return std::string(buf);
}

static void ensure_random_file(const std::string &path, std::size_t size_bytes) {
    namespace fs = std::filesystem;
    fs::path p(path);
    if (p.has_parent_path()) fs::create_directories(p.parent_path());

    if (fs::exists(p)) {
        try {
            if (fs::file_size(p) == size_bytes) return;
        } catch (const std::exception &) {
            // fall through and regenerate
        }
    }

    std::vector<unsigned char> data(size_bytes);
    if (size_bytes > 0) {
        if (1 != RAND_bytes(data.data(), static_cast<int>(size_bytes))) {
            throw std::runtime_error("RAND_bytes failed while generating " + path);
        }
    }

    std::ofstream out(path, std::ios::binary);
    if (!out) throw std::runtime_error("failed to open output file: " + path);
    if (!data.empty()) {
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    if (!out) throw std::runtime_error("failed to write random data to: " + path);

    double mb = size_bytes / (1024.0 * 1024.0);
    std::ostringstream oss;
    oss << "Generated random file: " << path << " (" << std::fixed << std::setprecision(2)
        << mb << " MiB)";
    std::cout << oss.str() << std::endl;
}

int main(int argc, char **argv) {
    try {
        std::string data_dir = "data";
        std::string master_key_path = "master.key";
        std::string out_csv = "results/benchmark_results.csv";
        int repeats = 10;

        if (argc > 1) data_dir = argv[1];
        if (argc > 2) repeats = std::stoi(argv[2]);
        if (argc > 3) out_csv = argv[3];

        struct FileSpec {
            std::string label;
            std::string path;
            std::size_t size_bytes;
        };

        std::vector<FileSpec> files = {
            {"512KB", data_dir + "/payload_512kb.bin", static_cast<std::size_t>(512) * 1024},
            {"1MB",   data_dir + "/payload_1mb.bin",   static_cast<std::size_t>(1) * 1024 * 1024},
            {"10MB",  data_dir + "/payload_10mb.bin",  static_cast<std::size_t>(10) * 1024 * 1024},
            {"50MB",  data_dir + "/payload_50mb.bin",  static_cast<std::size_t>(50) * 1024 * 1024}
        };

        Bytes master;
        if (!load_master_key(master_key_path, master)) {
            master = generate_master_key(32);
            if (!save_master_key(master_key_path, master))
                std::cerr << "Warning: failed to save master key to " << master_key_path << "\n";
            else
                std::cout << "Generated and saved master key to " << master_key_path << "\n";
        } else {
            std::cout << "Loaded existing master key from " << master_key_path << "\n";
        }

        DerivedKeys keys;
        if (!derive_keys(master, keys)) throw std::runtime_error("derive_keys failed");

        // Ensure parent directory exists and prepare CSV file (append if exists)
        std::filesystem::path outpath(out_csv);
        if (outpath.has_parent_path()) std::filesystem::create_directories(outpath.parent_path());
        bool csv_exists = std::ifstream(out_csv).good();
        std::ofstream csv(out_csv, std::ios::app);
        if (!csv) throw std::runtime_error("failed to open CSV output: " + out_csv);
        if (!csv_exists) {
            csv << "timestamp,file_label,scheme,run,seconds,file_bytes,auth_failed\n";
        }

        struct Scheme { std::string name; std::function<std::tuple<Bytes,Bytes,Bytes>(const Bytes&)> enc; std::function<Bytes(const Bytes&, const Bytes&, const Bytes&)> dec; };

        std::vector<Scheme> schemes;

        schemes.push_back({"AES-128-CTR+HMAC",
            [&](const Bytes &pt){ return aes_ctr_hmac_encrypt(pt, keys.aes_ctr, keys.hmac); },
            [&](const Bytes &n,const Bytes &c,const Bytes &t){ return aes_ctr_hmac_decrypt(n,c,t,keys.aes_ctr, keys.hmac); }
        });

        schemes.push_back({"ChaCha20+HMAC",
            [&](const Bytes &pt){ return chacha20_hmac_encrypt(pt, keys.chacha20, keys.hmac); },
            [&](const Bytes &n,const Bytes &c,const Bytes &t){ return chacha20_hmac_decrypt(n,c,t,keys.chacha20, keys.hmac); }
        });

        schemes.push_back({"AES-128-GCM",
            [&](const Bytes &pt){ return aes_gcm_encrypt(pt, keys.aes_gcm); },
            [&](const Bytes &n,const Bytes &c,const Bytes &t){ return aes_gcm_decrypt(n,c,t,keys.aes_gcm); }
        });

        schemes.push_back({"ChaCha20-Poly1305",
            [&](const Bytes &pt){ return chacha20_poly1305_encrypt(pt, keys.chacha20_poly); },
            [&](const Bytes &n,const Bytes &c,const Bytes &t){ return chacha20_poly1305_decrypt(n,c,t,keys.chacha20_poly); }
        });

        for (const auto &file : files) {
            ensure_random_file(file.path, file.size_bytes);
            std::cout << "Reading input file: " << file.path << "\n";
            auto plaintext = read_file_bytes(file.path);
            size_t file_size = plaintext.size();

            for (const auto &scheme : schemes) {
                std::cout << "Running scheme: " << scheme.name << " on " << file.label
                          << " (" << repeats << " repeats)\n";
                for (int r = 1; r <= repeats; ++r) {
                    bool auth_failed = false;
                    auto t0 = std::chrono::steady_clock::now();
                    Bytes nonce, ciphertext, tag;
                    try {
                        std::tie(nonce, ciphertext, tag) = scheme.enc(plaintext);
                        Bytes recovered = scheme.dec(nonce, ciphertext, tag);
                        if (recovered != plaintext) throw std::runtime_error("decrypted != plaintext");
                    } catch (const std::exception &e) {
                        auth_failed = true;
                        std::cerr << "Scheme " << scheme.name << " run " << r << " failed: " << e.what() << "\n";
                    }
                    auto t1 = std::chrono::steady_clock::now();
                    double secs = std::chrono::duration_cast<std::chrono::duration<double>>(t1 - t0).count();

                    csv << now_iso() << "," << file.label << "," << scheme.name << "," << r << ",";
                    csv << std::fixed << std::setprecision(6) << secs;
                    csv << std::defaultfloat << "," << file_size << "," << (auth_failed?"True":"False") << "\n";
                    csv.flush();
                }
            }
        }

        std::cout << "Benchmark complete. Results appended to " << out_csv << "\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 2;
    }
}
