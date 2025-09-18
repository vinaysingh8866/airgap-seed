package main

/*
#cgo LDFLAGS: -L${SRCDIR}/../../target/release -lairgap_seed
#include "seed_core.h"
*/
import "C"
import (
	"fmt"
	"unsafe"
)

func main() {
	name := C.airgap_seed_identity_name()
	ver := C.airgap_seed_identity_version()
	hash := C.airgap_seed_identity_source_hash()
	fmt.Printf("seed_core=%s@%s\n", C.GoString(name), C.GoString(ver))
	fmt.Printf("source_hash=%s\n", C.GoString(hash))

	m := make([]byte, 256)
	if C.airgap_seed_generate_mnemonic_into(12, (*C.char)(unsafe.Pointer(&m[0])), C.size_t(len(m))) <= 0 {
		panic("mnemonic gen failed")
	}
	addr := make([]byte, 64)
	if C.airgap_seed_derive_eth_address_into((*C.char)(unsafe.Pointer(&m[0])), (*C.char)(unsafe.Pointer(&addr[0])), C.size_t(len(addr))) <= 0 {
		panic("addr derive failed")
	}
	fmt.Printf("address=%s\n", C.GoString((*C.char)(unsafe.Pointer(&addr[0]))))

	C.airgap_seed_free_string(hash)
	C.airgap_seed_free_string(ver)
	C.airgap_seed_free_string(name)
}
