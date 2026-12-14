# Changelog

## 0.1.0 (unreleased, initial MVP)

- Headers (DOS, PE signature, COFF, PE32 and PE32+ optional header), the section table and the data directories, with
  hostile-input caps in `Limits`.
- The certificate table: every `WIN_CERTIFICATE` entry with its blob, checked placement.
- The Authenticode image digest as labelled byte ranges (`Image::digest_update`, `Image::hash_ranges`); the digest function
  is the caller's. Reproduces the signed digest of 2,208 signed Windows files and a Server 2025 boot manager.
- Subsystem and machine names for `.efi` applications.
- Companion crates in the repository, not published: `pekit-allocprobe` (counting-allocator proof) and `pekit-cli` (the `pekit` command: `inspect`, `digest` and `survey` over one directory, text or JSON).
- Open owner questions: licence of the Authenticode document (D5), input type (D4). See `ROADMAP.md`.
