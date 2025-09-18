#include <stdio.h>
#include <string.h>
#include "seed_core.h"

int main() {
  char* name = airgap_seed_identity_name();
  char* ver  = airgap_seed_identity_version();
  char* hash = airgap_seed_identity_source_hash();
  if (!name || !ver || !hash) { return 1; }
  printf("seed_core=%s@%s\n", name, ver);
  printf("source_hash=%s\n", hash);

  char mnemonic[256];
  if (airgap_seed_generate_mnemonic_into(12, mnemonic, sizeof(mnemonic)) <= 0) return 2;
  char addr[64];
  if (airgap_seed_derive_eth_address_into(mnemonic, addr, sizeof(addr)) <= 0) return 3;
  printf("address=%s\n", addr);

  airgap_seed_free_string(hash);
  airgap_seed_free_string(ver);
  airgap_seed_free_string(name);
  return 0;
}


