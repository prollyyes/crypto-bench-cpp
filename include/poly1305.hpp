// poly1305.hpp - small portable Poly1305 implementation (RFC7539)
#pragma once

#include <cstddef>
#include <cstdint>

// Compute 16-byte Poly1305 tag for message m (length mlen) using 32-byte key.
// tag must point to at least 16 bytes of writable storage.
void poly1305_auth(unsigned char tag[16], const unsigned char *m, size_t mlen, const unsigned char key[32]);

// Constant-time comparison of two 16-byte tags. Returns 1 if equal, 0 otherwise.
int poly1305_verify_tag(const unsigned char tag1[16], const unsigned char tag2[16]);
