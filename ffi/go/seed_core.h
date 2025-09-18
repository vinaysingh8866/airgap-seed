#ifndef SEED_CORE_H
#define SEED_CORE_H

#ifdef __cplusplus
extern "C" {
#endif

char* seed_core_identity_source_hash(void);
char* seed_core_identity_version(void);
char* seed_core_identity_name(void);

char* seed_core_generate_mnemonic(int words);
char* seed_core_derive_eth_address(const char* mnemonic);

void  seed_core_free_string(char* ptr);

// No-allocation buffer APIs (preferred)
int   seed_core_generate_mnemonic_into(int words, char* out_buf, size_t out_len);
int   seed_core_derive_eth_address_into(const char* mnemonic, char* out_buf, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif


