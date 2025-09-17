#include "sia_signer.h"
#include "sia_parser.h"
#include "blake2b.h"
#include "crypto/ed25519-donna/ed25519.h"
#include <string.h>
#include <stdio.h>
#include <ctype.h>

int hex_to_bytes(const char* hex, uint8_t* bytes, size_t max_bytes) {
    if (!hex || !bytes) {
        return -1;
    }
    
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
        hex += 2;
    }
    
    size_t hex_len = strlen(hex);
    if (hex_len % 2 != 0) {
        return -1; 
    }
    
    size_t byte_len = hex_len / 2;
    if (byte_len > max_bytes) {
        return -1; 
    }
    
    for (size_t i = 0; i < byte_len; i++) {
        char high = hex[i * 2];
        char low = hex[i * 2 + 1];
        
        if (!isxdigit(high) || !isxdigit(low)) {
            return -1; 
        }
        
        int high_val = (high >= '0' && high <= '9') ? (high - '0') : 
                      (high >= 'A' && high <= 'F') ? (high - 'A' + 10) :
                      (high >= 'a' && high <= 'f') ? (high - 'a' + 10) : 0;
                      
        int low_val = (low >= '0' && low <= '9') ? (low - '0') : 
                     (low >= 'A' && low <= 'F') ? (low - 'A' + 10) :
                     (low >= 'a' && low <= 'f') ? (low - 'a' + 10) : 0;
        
        bytes[i] = (high_val << 4) | low_val;
    }
    
    return byte_len;
}

int compute_semantic_hash(const ParsedTxn* txn, uint8_t hash[32]) {
    blake2b_state hasher;
    blake2b_Init(&hasher, 32);
    
    // Signature prefix 
    const uint8_t sig_prefix[] = {'s','i','a','/','s','i','g','/','i','n','p','u','t','|'};
    blake2b_Update(&hasher, sig_prefix, sizeof(sig_prefix));
    printf("Added sig prefix: %zu bytes\n", sizeof(sig_prefix));
    
    // Replay protection 
    const uint8_t replay = 2;
    blake2b_Update(&hasher, &replay, 1);
    printf("Added replay protection: 1 byte\n");
    
    // V2TransactionSemantics encoding using parsed data
    
    // SC Input count (little-endian)
    uint8_t count_bytes[8];
    write_le64(count_bytes, txn->input_count);
    blake2b_Update(&hasher, count_bytes, 8);
    printf("Added SC input count: 8 bytes (%llu)\n", txn->input_count);
    
    // Parent IDs (32 bytes each)
    for (int i = 0; i < txn->input_count; i++) {
        blake2b_Update(&hasher, txn->parent_ids[i], 32);
        printf("Added parent ID %d: 32 bytes\n", i);
    }
    
    // SC Output count (little-endian)
    write_le64(count_bytes, txn->output_count);
    blake2b_Update(&hasher, count_bytes, 8);
    printf("Added SC output count: 8 bytes (%llu)\n", txn->output_count);
    
    // SC Outputs (V2Currency + address each)
    for (int i = 0; i < txn->output_count; i++) {
        // Write V2Currency (lo first, then hi, both LE)
        write_le64(count_bytes, txn->outputs[i].value_lo);
        blake2b_Update(&hasher, count_bytes, 8);
        write_le64(count_bytes, txn->outputs[i].value_hi);
        blake2b_Update(&hasher, count_bytes, 8);
        
        // Write address hash
        blake2b_Update(&hasher, txn->outputs[i].address_hash, 32);
        printf("Added output %d: 16 + 32 bytes (V2 format)\n", i);
    }
    
    // Empty fields (same as your working code)
    uint8_t zero_bytes[8] = {0};
    
    blake2b_Update(&hasher, zero_bytes, 8);  // Sia Funds inputs count
    blake2b_Update(&hasher, zero_bytes, 8);  // Sia Funds outputs count  
    blake2b_Update(&hasher, zero_bytes, 8);  // File contracts count
    blake2b_Update(&hasher, zero_bytes, 8);  // File contract revisions count
    blake2b_Update(&hasher, zero_bytes, 8);  // File contract resolutions count
    blake2b_Update(&hasher, zero_bytes, 8);  // Attestations count
    blake2b_Update(&hasher, zero_bytes, 8);  // Arbitrary data length
    
    // New foundation address (false)
    uint8_t false_byte = 0;
    blake2b_Update(&hasher, &false_byte, 1);
    printf("Added empty fields: 57 bytes total\n");
    
    // Miner fee (V2Currency format)
    write_le64(count_bytes, txn->fee_lo);
    blake2b_Update(&hasher, count_bytes, 8);
    write_le64(count_bytes, txn->fee_hi);
    blake2b_Update(&hasher, count_bytes, 8);
    printf("Added miner fee: 16 bytes (V2 format)\n");
    
    // Finalize hash
    blake2b_Final(&hasher, hash, 32);
    
    return 0;
}

int sia_sign_hash(const uint8_t hash[32], const uint8_t private_key[32], char signature_hex[129]) {
    if (!hash || !private_key || !signature_hex) {
        return -1;
    }
    
    uint8_t signature[64];
    uint8_t public_key[32]; 
    
    ed25519_publickey(private_key, public_key);
    ed25519_sign(hash, 32, private_key, signature);
    
    for (int i = 0; i < 64; i++) {
        sprintf(signature_hex + (i * 2), "%02x", signature[i]);
    }
    signature_hex[128] = '\0';
    
    return 0;
}