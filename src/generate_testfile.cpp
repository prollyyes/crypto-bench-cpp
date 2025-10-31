// generate_testfile.cpp
// Write a binary test file of configurable size filled with random data.
// Uses /dev/urandom as the entropy source (POSIX). Write in 1 MiB chunks.

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <limits.h>
#include <iostream>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    // Default size: read env TESTFILE_SIZE_MB or default to 10 MiB
    const char* env_mb = std::getenv("TESTFILE_SIZE_MB");
    unsigned long size_mb = 10;
    if (env_mb) {
        try {
            size_mb = std::stoul(env_mb);
        } catch (...) {
            std::cerr << "Invalid TESTFILE_SIZE_MB; using default 10\n";
        }
    }

    // Optional CLI: first argument can override size (in MiB), second arg is output path
    std::string out_path = std::string("data") + "/" + "sample.bin";
    if (argc >= 2) {
        try {
            size_mb = std::stoul(argv[1]);
        } catch (...) {
            // if not a number, treat argv[1] as path
            out_path = std::string(argv[1]);
        }
    }
    if (argc >= 3) {
        out_path = std::string(argv[2]);
    }

    // Ensure parent directory exists (use mkdir -p semantics)
    auto pos = out_path.find_last_of("/\\");
    if (pos != std::string::npos) {
        std::string dir = out_path.substr(0, pos);
        std::string cmd = std::string("mkdir -p '") + dir + "'";
        int rc = std::system(cmd.c_str());
        if (rc != 0) {
            std::cerr << "Failed to create directory: " << dir << std::endl;
            return 6;
        }
    }

    const std::uint64_t total_bytes = static_cast<std::uint64_t>(size_mb) * 1024ULL * 1024ULL;
    const std::size_t chunk = 1ULL << 20; // 1 MiB

    std::ifstream urandom("/dev/urandom", std::ios::in | std::ios::binary);
    if (!urandom.is_open()) {
        std::cerr << "Failed to open /dev/urandom" << std::endl;
        return 2;
    }

    std::ofstream out(out_path, std::ios::out | std::ios::binary);
    if (!out.is_open()) {
        std::cerr << "Failed to open output file: " << out_path << std::endl;
        return 3;
    }

    std::vector<char> buffer(chunk);
    std::uint64_t remaining = total_bytes;
    std::uint64_t written = 0;

    while (remaining > 0) {
        std::size_t to_read = static_cast<std::size_t>(std::min<std::uint64_t>(chunk, remaining));
        urandom.read(buffer.data(), static_cast<std::streamsize>(to_read));
        std::streamsize actually_read = urandom.gcount();
        if (actually_read <= 0) {
            std::cerr << "Read error from /dev/urandom" << std::endl;
            return 4;
        }
        out.write(buffer.data(), actually_read);
        if (!out) {
            std::cerr << "Write error to " << out_path << std::endl;
            return 5;
        }
        remaining -= static_cast<std::uint64_t>(actually_read);
        written += static_cast<std::uint64_t>(actually_read);
    }

    out.close();
    urandom.close();

    std::cout << "Generated test file at " << out_path << " (" << written << " bytes, " << size_mb << " MB)\n";
    return 0;
}
