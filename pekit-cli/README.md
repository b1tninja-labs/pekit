# pekit-cli

The `pekit` command: read-only inspection of a PE file and a comparison of its Authenticode digest with the digest in its
signature blob, built on the `pekit` library. No third-party dependency.

```text
pekit inspect [--json] <file>
pekit digest  [--json] [--trailing hash|skip] <file>
```

`digest` is a digest comparison only: it does not verify the PKCS #7 signature, the signer or the certificate chain.
Exit codes: 0 match, 3 mismatch, 4 nothing to compare, 1 error, 2 usage. Full description: the `pekit` repository's
README.
