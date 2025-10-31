# crypto-bench-cpp

High-performance C++ benchmarking harness for authenticated encryption workflows implemented on top of OpenSSL. The project evaluates four schemes—two classical encrypt-then-MAC pipelines and two AEAD constructions—while providing reusable modules for key derivation, test-data generation, Poly1305 authentication, and automated result visualisation.

## Features

- HKDF-SHA256 key ladder that expands a single master secret into all working keys.
- Encrypt-then-MAC implementations for AES-128-CTR and ChaCha20 paired with HMAC-SHA256.
- AEAD implementations for AES-128-GCM and ChaCha20-Poly1305.
- Portable Poly1305 authenticator written from the RFC 7539 specification because `mac.h` was unavailable on macOS.
- Timing harness that verifies ciphertext integrity and appends benchmark results to CSV.
- Python tooling that renders plots for latency and throughput analysis.

## Repository Layout

```
.
├── CMakeLists.txt            # Build configuration (CMake ≥ 3.15, C++17)
├── include/                  # Public headers (HKDF, encrypt-then-MAC, AEAD, Poly1305)
├── src/                      # Core implementations and benchmarking harness
├── tests/                    # Lightweight regression tests
├── results/                  # CSV output and plotting scripts
├── data/                     # Test fixtures (generated)
└── report.tex                # Project report (LaTeX)
```

## Prerequisites

- CMake 3.15 or newer.
- A C++17-capable compiler (tested with Apple Clang 17 on macOS arm64).
- OpenSSL development headers and libraries (`pkg-config --libs openssl` should succeed).
- Python 3 with `pandas`, `matplotlib`, `seaborn`, and `numpy` for plot generation (optional).

## Build Instructions

```bash
cmake -S . -B build
cmake --build build
```

The default build enables the regression tests and produces the following binaries in `build/`:

- `generate_testfile`
- `key_derivation_test`
- `encrypt_then_mac_test`
- `crypto_bench`

To install into `${CMAKE_INSTALL_PREFIX}` run:

```bash
cmake --install build
```

## Generating Test Data

The benchmarks expect a binary payload. Generate one with:

```bash
./build/generate_testfile 10 data/testfile.bin
```

The first argument is the size in MiB (defaults to 10); the second is the output path (defaults to `data/sample.bin`). The generator streams randomness from `/dev/urandom` in 1 MiB chunks.

## Running Benchmarks

`crypto_bench` accepts up to three optional arguments:

```
./build/crypto_bench [input_path] [repeats] [csv_output]
```

- `input_path`: plaintext blob to encrypt (default `data/testfile.bin`).
- `repeats`: number of timed encrypt-decrypt cycles per scheme (default `5`).
- `csv_output`: CSV file to append results to (default `results/benchmark_results.csv`).

Each run loads or generates a 32-byte master key (`master.key`), derives working keys via HKDF, encrypts the payload, performs immediate decryption, verifies authentication, and logs the elapsed time in seconds. Failures are marked in the CSV’s `auth_failed` column.

Example run (10 MiB payload, 10 repetitions):

```bash
./build/crypto_bench data/testfile.bin 10 results/benchmark_results.csv
```

## Plotting Results

Install the optional Python dependencies and render the plots:

```bash
python3 -m pip install --user pandas matplotlib seaborn numpy
python3 results/plots.py results/benchmark_results.csv --output results/plots
```

Four figures are produced: per-run latency, mean latency with standard deviation, latency distributions, and throughput. The script also prints summary statistics in both seconds and MB/s.

## Running Tests

After building, execute the regression binaries directly:

```bash
./build/key_derivation_test
./build/encrypt_then_mac_test
```

Both programs generate random inputs, run the corresponding modules, and exit non-zero on failure. Integrate them with CTest if desired by enabling `BUILD_TESTS`.

## Manual Poly1305 Implementation

OpenSSL’s public `mac.h` header was unavailable on the target macOS toolchain, so Poly1305 authentication is provided by a standalone implementation in `src/poly1305.cpp`. It follows RFC 7539 word for word, clamps the `r` coefficient, operates on 26-bit limbs, and exposes constant-time verification helpers. While correct and portable, it is not vectorised; the benchmark results highlight the performance penalty relative to hardware-accelerated AES-GCM.

## Reporting

`report.tex` contains the full technical write-up, including methodology, plots, and discussion of the benchmark results. Build the PDF with:

```bash
pdflatex report.tex
pdflatex report.tex  # run twice to stabilise references
```

The compiled document (`report.pdf`) can be distributed alongside plotted figures for submission-ready reporting. A data table and the generated plots in `results/plots/` summarise the key findings. No licence is attached; adapt the code to your environment as needed.
