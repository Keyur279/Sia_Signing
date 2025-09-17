#ifndef SIA_KEYS_H
#define SIA_KEYS_H

#include <stdint.h>

int sia_mnemonic_to_entropy(uint8_t entropy[16], const char* mnemonic);
int sia_entropy_to_seed(uint8_t seed[32], const uint8_t entropy[16]);
int sia_seed_to_keys(uint8_t public_key[32], uint8_t private_key[32], const uint8_t seed[32], uint64_t index);
int sia_publicKey_to_address(char address[77], const uint8_t public_key[32]);

#endif