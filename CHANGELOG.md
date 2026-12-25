# Changelog

## Unreleased

- A certificate table that is inside the file but does not walk (an entry under 8 bytes, or lengths that do not sum to the
  directory size) is reported as `Violation::CertificateTableMalformed` instead of refusing the image. `pekit digest`
  warns that the entry was ignored and treats the file as unsigned.
- `Image::debug_directory` returns `Ok(None)`, not `Error::Invalid`, for a directory that maps to no file bytes or holds
  under 28 bytes (no whole entry). The entry cap is still checked first.
- `pekit`: `digest` and `survey` flag an ignored certificate directory entry; a signing time that cannot exist (30
  February) or is given more than once is not reported.

## 0.2.0 - 2026-12-21

Changes since the published 0.1.0: the `debug` module. Breaking: `Limits` has a new field, `max_debug_entries`. `Image::parse` now reports overlapping sections and a bad certificate directory as violations instead of errors.

## 0.1.0 - 2026-12-05 (initial MVP)

- Headers (DOS, PE signature, COFF, PE32 and PE32+ optional header), the section table and the data directories, with
  hostile-input caps in `Limits`.
- The certificate table: every `WIN_CERTIFICATE` entry with its blob, checked placement.
- The Authenticode image digest as labelled byte ranges (`Image::digest_update`, `Image::hash_ranges`); the digest function
  is the caller's. Reproduces the signed digest of 2,208 signed Windows files and a Server 2025 boot manager.
- `Headers::time_date_stamp()`, `SectionTable`/`Image::rva_to_file_offset` (RVA to file offset, bounded) and the debug directory (`Image::debug_directory`, `debug` module: 28-byte entries, `IMAGE_DEBUG_TYPE_*` constants, `Limits::max_debug_entries`). The data an entry points at is not parsed.
- Subsystem and machine names for `.efi` applications.
- Companion crates in the repository: `pekit-allocprobe` (counting-allocator proof, never published) and `pekit-cli` (published separately; the `pekit` command: `inspect`, `digest` and `survey` over one directory, text or JSON).
- `pekit digest` also compares SHA-384 and SHA-512 signature digests (std-only code, tested against the FIPS 180 vectors and
  synthetic images; no real SHA-384 or SHA-512 signed file has been measured).
- `pekit digest` reports a match only when every PKCS #7 entry matches, checks the blob's tags and both content types (SignedData and SpcIndirectData), and lists
  what a match does not cover. A certificate table placed between sections is left out of the digest.
- `pekit::layout::Layout`: the structure and the digest ranges of a file whose bytes are not all in memory (the head and
  the certificate table are passed with the file's length), by the same checks and the same range code as `Image`.
  `pekit inspect` and `pekit digest` use it to stream files between 512 MiB and 8 GiB.
- Section raw ranges that overlap the headers or each other are reported as violations, not refused; the digest takes each
  byte once (UPX-packed and NSIS files signed for Windows do this).
- A certificate directory entry that lies outside the file or overlaps the headers or a section (stale entries in unsigned
  files) is reported as a violation (`CertificateTableOutOfRange`, `CertificateTableOverlapsImage`), not refused; the image
  has no certificate table and the digest excludes nothing for it. An entry inside the file that does not walk as a
  table is reported as `CertificateTableMalformed` (above). `pekit inspect` lists the violation; `digest` warns and `survey` notes it
  (`certificate_entry_ignored`), since such a file is otherwise reported as unsigned.
- `pekit digest` also compares the signatures nested in an entry (unsigned attribute 1.3.6.1.4.1.311.2.4.1 of the first
  `SignerInfo`; at most 8, two levels) and MD5 digests (RFC 1321 vectors). A nested mismatch makes the file a mismatch; an
  unreadable nested signature never downgrades a primary match. `survey` counts nested comparisons apart.
- `pekit digest` also reports, informationally, the signing time of the first `SignerInfo` (RFC 5652 section 11.3), the
  counter-signature count and the first counter-signature's time (section 11.4) and the presence of the Microsoft timestamp
  attribute (OID unverified, value not read). It never changes the result or the exit code; the signature is still not verified.
- Open owner questions: licence of the Authenticode document (D5), input type (D4). See `ROADMAP.md`.
