#ifndef AIRGAP_SEED_H
#define AIRGAP_SEED_H

#ifdef __cplusplus
extern "C" {
#endif

char* airgap_seed_identity_source_hash(void);
char* airgap_seed_identity_version(void);
char* airgap_seed_identity_name(void);

char* airgap_seed_generate_mnemonic(int words);
char* airgap_seed_derive_eth_address(const char* mnemonic);

void  airgap_seed_free_string(char* ptr);

// No-allocation buffer APIs (preferred)
int   airgap_seed_generate_mnemonic_into(int words, char* out_buf, size_t out_len);
int   airgap_seed_derive_eth_address_into(const char* mnemonic, char* out_buf, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif


