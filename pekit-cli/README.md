# pekit-cli

The `pekit` command: read-only inspection of a PE file and a comparison of its Authenticode digest with the digest in its
signature blob, built on the `pekit` library. No third-party dependency.

```text
pekit inspect [--json] <file>
pekit digest  [--json] [--trailing hash|skip] <file>
pekit survey  [--json] <dir>
```

`digest` compares SHA-1, SHA-256, SHA-384 and SHA-512 digests, as the signature names them. SHA-384 and SHA-512 are
tested against the FIPS 180 vectors and synthetic images; no real SHA-384 or SHA-512 signed file has been measured.

`digest` is a digest comparison only: it does not verify the PKCS #7 signature, the signer or the certificate chain.
Exit codes: 0 match (every PKCS #7 entry), 3 mismatch, 4 not comparable as a whole, 1 error, 2 usage. The digest never covers
the checksum, the certificate directory entry or the certificate table. Full description: the `pekit` repository's
README.

`survey` runs the same comparison, with the same limit on what it proves, over every `MZ` file directly in a directory
(no recursion, links not followed, at most 10,000 files listed) and prints totals. Exit codes: 0 no mismatch, 3 any
mismatch, 1 the directory cannot be read, 2 usage.
