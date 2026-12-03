# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-03

### Added
- `milon_crypto` (`0.1.1`): added `fn_dsa::keygen512_from_seed`, `SecretKey::new_fn_dsa512_pair`, and `SecretKey::new_fn_dsa512_pair_from_seed` for deterministic FN-DSA-512 key pair generation from a 32-byte seed.

## [0.1.0] - 2026-12-01

### Added
- Initial open-source workspace containing `milon_crypto`, `milon_keyless`, and `milon_wallet`.
- `milon_crypto`: multi-algorithm key and signature primitives (Ed25519, secp256k1, BLS12-381, FN-DSA-512), 20-byte addresses with reserved-range exclusion, BLAKE3 domain-separated hashing, and validator key derivation.
- `milon_keyless`: MIP-29 Keyless identity derivation primitives using circomlib-compatible BN254 Poseidon.
- `milon_wallet`: BIP39 mnemonic utilities, SLIP-0010 Ed25519 derivation, and deterministic FN-DSA-512 HD derivation.
