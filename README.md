# pekit

Read-only, sans-I/O PE/COFF reader: headers, the section table, the data directories, the certificate table and the
Authenticode image digest, for `.efi` applications and Windows binaries. `no_std` (with `alloc`), no dependencies, no
`unsafe`.

The caller supplies the whole image as a byte slice. Every offset, count and length read from the file is checked against
the slice and a cap in `Limits` before it sizes an allocation or a loop. pekit **extracts, never verifies**: it hands out
the `WIN_CERTIFICATE` blob and the byte ranges to hash, and it names no hash algorithm (you supply the digest function).
Parsing the PKCS #7 blob and checking the signature belong to other crates.

Status: initial MVP, version 0.1.0, `publish = false`. See `CHANGELOG.md`, `ROADMAP.md` (all 31 rows `[ok]`) and
`docs/sources.md` (the specification spine and the measurements against 2,208 signed Windows files).

## Use

```rust
use pekit::digest::Trailing;
use pekit::{Image, Limits};

/// Describe an image, and feed its Authenticode digest input to a caller-supplied hash.
fn describe(bytes: &[u8], mut hash_update: impl FnMut(&[u8])) -> pekit::Result<String> {
    let image = Image::parse(bytes, &Limits::default())?;
    let h = image.headers();
    let signed = image.certificates().is_some_and(|t| !t.is_empty());
    image.digest_update(Trailing::Hash, &mut hash_update)?;
    Ok(format!(
        "machine {:?}, subsystem {:?}, {} sections, signed: {signed}",
        h.machine_name(),
        h.subsystem_name(),
        image.sections().len()
    ))
}

// Anything that is not a PE image is an error, not a panic.
assert!(describe(b"MZ not a pe file", |_| {}).is_err());
```

The `pekit-cli` crate in this repository is a small program built on that: `pekit-cli/` holds the `pekit` binary, which
reads a file and prints headers, sections, certificate table and a SHA-256 Authenticode digest as JSON (its SHA-256 is a
60-line implementation in the binary, checked against the published vectors, so it has no dependency).

```text
cd pekit-cli
cargo run -- C:\path\to\bootmgfw.efi
```

## Develop

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo doc --no-deps
```

Gated real-file tests run with `PEKIT_REAL_DIR=<dir of PE files>` and are skipped otherwise; real binaries are never copied
into the repository. The allocation proof lives in `pekit-allocprobe/` (it needs `unsafe`, which this crate forbids), and
`pekit-cli/` is the CLI; each is a separate non-published crate with its own `cargo test`.

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Licence: Apache-2.0.
