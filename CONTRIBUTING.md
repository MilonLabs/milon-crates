# Contributing to milon-crates

Thank you for your interest in contributing to `milon-crates`!

## Prerequisites

- Rust `1.89.0` or newer (Edition 2024)
- `rustfmt` and `clippy` components installed via `rustup`

## Development Workflow

1. Fork the repository and create a topic branch from `main`.
2. Make your changes with clear, focused commits.
3. Add or update unit, integration, and doc tests for any behavioral changes.
4. Run the full verification suite locally before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

## Guidelines

- **Keep dependencies minimal**: These crates are shared foundational libraries; avoid introducing heavy or unnecessary dependencies.
- **No nightly-only features**: All crates must compile on stable Rust at or above the declared MSRV (`1.89.0`).
- **Protect secrets in memory**: Any new secret material must use `zeroize` and avoid leaking plaintext via `Debug` or `Display`.
- **Preserve deterministic test vectors**: Address derivation, Poseidon transcripts, and HD key derivation paths are consensus- and wallet-critical; never change existing test vectors without a documented protocol version bump.
- **Document public APIs**: Public items should include concise rustdoc comments and runnable examples where appropriate.

## License

By contributing, you agree that your contributions will be licensed under the [Apache License, Version 2.0](LICENSE).
