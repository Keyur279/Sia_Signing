#include "sia_keys.h"
#include "bip39.h"  
#include "crypto/ed25519-donna/ed25519.h"  
#include "blake2b.h"  
#include "string.h"

// See https://github.com/SiaFoundation/coreutils/blob/v0.18.2/wallet/seed.go#L83
int sia_mnemonic_to_entropy(uint8_t entropy[16], const char* mnemonic) {
    if (!mnemonic || !entropy) {
        return -1;
    }
    
    if (!mnemonic_check(mnemonic)) {
        return -1;
    }
    
    uint8_t bits[33]; 
    int bit_count = mnemonic_to_bits(mnemonic, bits);
    
    if (bit_count != 132) { // 12 words * 11 bits = 132 bits
        return -1;
    }
    
    memcpy(entropy, bits, 16);
    
    return 0;
}


int sia_entropy_to_seed(uint8_t seed[32], const uint8_t entropy[16]) {
    if (!seed || !entropy) {
        return -1;
    }
    
    int result = blake2b(entropy, 16, seed, 32);
    
    return (result == 0) ? 0 : -1;
}

int sia_seed_to_keys(uint8_t public_key[32], uint8_t private_key[32], const uint8_t seed[32], uint64_t index) {
    if (!private_key || !seed) {
        return -1;
    }
    
    uint8_t buf[40];  
    memcpy(buf, seed, 32);
    
    for (int i = 0; i < 8; i++) {
        buf[32 + i] = (index >> (i * 8)) & 0xFF;
    }
    
    int result = blake2b(buf, 40, private_key, 32);
    
    memset(buf, 0, 40);
    ed25519_publickey(private_key, public_key);

    return (result == 0) ? 0 : -1;
}

//See https://github.com/SiaFoundation/core/blob/master/types/hash.go#L94
int sia_publicKey_to_address(char address[77], const uint8_t public_key[32]) {
    if (!address || !public_key) {
        return -1;
    }
    
    uint8_t timelock_hash[32] = {
        0x51, 0x87, 0xb7, 0xa8, 0x02, 0x1b, 0xf4, 0xf2,
        0xc0, 0x04, 0xea, 0x3a, 0x54, 0xcf, 0xec, 0xe1,
        0x75, 0x4f, 0x11, 0xc7, 0x62, 0x4d, 0x23, 0x63,
        0xc7, 0xf4, 0xcf, 0x4f, 0xdd, 0xd1, 0x44, 0x1e
    };
    
    uint8_t sigsrequired_hash[32] = {
        0xb3, 0x60, 0x10, 0xeb, 0x28, 0x5c, 0x15, 0x4a,
        0x8c, 0xd6, 0x30, 0x84, 0xac, 0xbe, 0x7e, 0xac,
        0x0c, 0x4d, 0x62, 0x5a, 0xb4, 0xe1, 0xa7, 0x6e,
        0x62, 0x4a, 0x87, 0x98, 0xcb, 0x63, 0x49, 0x7b
    };
    
    uint8_t pubkey_buf[1 + 16 + 8 + 32];
    pubkey_buf[0] = 0x00;  
    memcpy(pubkey_buf + 1, "ed25519", 7);
    memset(pubkey_buf + 8, 0, 9);  
    pubkey_buf[17] = 32;
    memset(pubkey_buf + 18, 0, 7);
    memcpy(pubkey_buf + 25, public_key, 32);
    
    uint8_t pubkey_hash[32];
    int result = blake2b(pubkey_buf, sizeof(pubkey_buf), pubkey_hash, 32);
    if (result != 0) {
        return -2;
    }
    
    uint8_t merkle_buf[1 + 32 + 32];
    merkle_buf[0] = 0x01; 
    
    memcpy(merkle_buf + 1, timelock_hash, 32);
    memcpy(merkle_buf + 33, pubkey_hash, 32);
    
    uint8_t intermediate[32];
    result = blake2b(merkle_buf, sizeof(merkle_buf), intermediate, 32);
    if (result != 0) {
        return -3;
    }
    
    memcpy(merkle_buf + 1, intermediate, 32);
    memcpy(merkle_buf + 33, sigsrequired_hash, 32);
    
    uint8_t addr[32];
    result = blake2b(merkle_buf, sizeof(merkle_buf), addr, 32);
    if (result != 0) {
        return -4;
    }
    
    uint8_t checksum[32];
    result = blake2b(addr, 32, checksum, 32);
    if (result != 0) {
        return -5;
    }
    
    uint8_t final_addr[38];
    memcpy(final_addr, addr, 32);
    memcpy(final_addr + 32, checksum, 6);
    
    for (int i = 0; i < 38; i++) {
        sprintf(address + (i * 2), "%02x", final_addr[i]);
    }
    address[76] = '\0';
    
    return 0;
}