#ifndef SIA_SIGNER_H
#define SIA_SIGNER_H

#include <stdint.h>
#include <stdlib.h>
#include "sia_parser.h"

int hex_to_bytes(const char* hex, uint8_t* bytes, size_t max_bytes);
int compute_semantic_hash(const ParsedTxn* txn, uint8_t hash[32]);
int sia_sign_hash(const uint8_t hash[32], const uint8_t private_key[32], char signature_hex[129]);

#endif