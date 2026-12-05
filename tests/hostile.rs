//! Stubs for the hostile-input rows of `ROADMAP.md`. Each is `#[ignore]`d until its row is built;
//! fill them in, never delete them. Images are hand-built from `docs/sources.md`, none is from a real file.

#[test]
#[ignore = "hostile.alloc: not built (ROADMAP.md)"]
fn crafted_counts_and_lengths_error_without_allocating() {
    unimplemented!("hostile.alloc");
}

#[test]
#[ignore = "hostile.truncate: not built (ROADMAP.md)"]
fn truncation_and_bitflip_sweep_never_panics() {
    unimplemented!("hostile.truncate");
}

/// A table of `count` copies of an 8-byte entry whose dwLength is `length`.
fn repeated_entries(count: usize, length: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(count * 8);
    for _ in 0..count {
        v.extend_from_slice(&length.to_le_bytes());
        v.extend_from_slice(&[0, 2, 2, 0]); // revision 0x0200, type 2
    }
    v
}

#[test]
fn degenerate_certificate_lengths_terminate() {
    use pekit::cert::CertificateTable;
    use pekit::{Error, Limits};

    let limits = Limits::default();
    let size_of = |t: &[u8]| u32::try_from(t.len()).unwrap();

    // Zero-length, 7-byte and 0xFFFFFFFF entries: each is an Invalid error, never a loop.
    for length in [0u32, 7, 0xFFFF_FFFF] {
        let t = repeated_entries(64, length);
        let r = CertificateTable::parse(&t, 0, size_of(&t), &limits);
        assert!(
            matches!(r, Err(Error::Invalid(_))),
            "dwLength {length:#x}: {r:?}"
        );
    }

    // A huge Size with a tiny buffer: over the table cap by default, truncated when the cap is raised.
    let tiny = [0u8; 16];
    assert!(matches!(
        CertificateTable::parse(&tiny, 0, 0xFFFF_FFF8, &limits),
        Err(Error::Limit(_))
    ));
    let raised = Limits {
        max_certificate_table: u32::MAX,
        ..Limits::default()
    };
    assert_eq!(
        CertificateTable::parse(&tiny, 0, 0xFFFF_FFF8, &raised),
        Err(Error::Truncated)
    );
    assert_eq!(
        CertificateTable::parse(&tiny, 0xFFFF_FFF8, 0xFFFF_FFF8, &raised),
        Err(Error::Truncated)
    );

    // Valid 8-byte entries: exactly the cap parses, one more is a Limit error.
    let cap = limits.max_certificate_entries as usize;
    let ok = repeated_entries(cap, 8);
    let table = CertificateTable::parse(&ok, 0, size_of(&ok), &limits)
        .unwrap()
        .unwrap();
    assert_eq!(table.len(), cap);
    let over = repeated_entries(cap + 1, 8);
    assert!(matches!(
        CertificateTable::parse(&over, 0, size_of(&over), &limits),
        Err(Error::Limit(_))
    ));
}
