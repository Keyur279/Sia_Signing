#ifndef SIA_PARSER_H
#define SIA_PARSER_H

#include <stdint.h>
#include <stdlib.h>

#define MAX_INPUTS 16
#define MAX_OUTPUTS 16

typedef struct {
    uint64_t input_count;
    uint8_t parent_ids[MAX_INPUTS][32];
    uint64_t output_count;
    struct {
        uint8_t address_hash[32];
        uint64_t value_lo, value_hi;
    } outputs[MAX_OUTPUTS];
    uint64_t fee_lo, fee_hi;
} ParsedTxn;

double convert_lohi_to_sc(uint64_t lo, uint64_t hi);
void print_full_address(const uint8_t address_hash[32]);

#endif