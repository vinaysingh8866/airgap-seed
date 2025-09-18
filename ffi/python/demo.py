import ctypes
import os

root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
lib_path = os.path.join(root, 'target', 'release', 'libairgap_seed.dylib')
lib = ctypes.CDLL(lib_path)

lib.airgap_seed_identity_source_hash.restype = ctypes.c_void_p
lib.airgap_seed_identity_version.restype = ctypes.c_void_p
lib.airgap_seed_identity_name.restype = ctypes.c_void_p
lib.airgap_seed_generate_mnemonic_into.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
lib.airgap_seed_generate_mnemonic_into.restype = ctypes.c_int
lib.airgap_seed_derive_eth_address_into.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
lib.airgap_seed_derive_eth_address_into.restype = ctypes.c_int
lib.airgap_seed_free_string.argtypes = [ctypes.c_void_p]
lib.airgap_seed_free_string.restype = None

name_ptr = lib.airgap_seed_identity_name()
ver_ptr = lib.airgap_seed_identity_version()
sh_ptr = lib.airgap_seed_identity_source_hash()
name = ctypes.string_at(name_ptr).decode(); ver = ctypes.string_at(ver_ptr).decode(); sh = ctypes.string_at(sh_ptr).decode()
print(f"seed_core={name}@{ver}")
print(f"source_hash={sh}")

m_buf = ctypes.create_string_buffer(256)
assert lib.airgap_seed_generate_mnemonic_into(12, m_buf, ctypes.sizeof(m_buf)) > 0
a_buf = ctypes.create_string_buffer(64)
assert lib.airgap_seed_derive_eth_address_into(m_buf, a_buf, ctypes.sizeof(a_buf)) > 0
print(f"address={a_buf.value.decode()}")

lib.airgap_seed_free_string(sh_ptr)
lib.airgap_seed_free_string(ver_ptr)
lib.airgap_seed_free_string(name_ptr)


