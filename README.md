# coffkit

Read-only, sans-I/O PE/COFF reader: headers, sections, the certificate table and the Authenticode image digest, for .efi applications and Windows binaries

Status: scaffold. Nothing here is implemented beyond `name()`.

## Use

    cargo add coffkit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
