#ifndef ROBRUN_SHA256_H
#define ROBRUN_SHA256_H
#include <stdint.h>
#include <stddef.h>

void sha256(const uint8_t* data, size_t len, uint8_t out[32]);
/* hex digest helper: writes 65 bytes incl. NUL */
void sha256_hex(const uint8_t* data, size_t len, char out[65]);

#endif
