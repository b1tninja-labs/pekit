//! Tests for the Authenticode image digest rows of `ROADMAP.md` (`digest.*`). Images are hand-built from
//! `docs/sources.md` (P9, P13, P15, P21, A6 to A8); none is from a real file. The "digest" is the byte
//! stream handed to the update function: equality of streams is stricter than equality of any hash.

use pekit::digest::{RangeKind, Trailing};
use pekit::{Error, Image, Limits};

const E_LFANEW: usize = 0x40;
const OPT: usize = E_LFANEW + 24; // 0x58
const OPT_SIZE: usize = 112 + 16 * 8; // PE32+ fixed part plus sixteen directories
const CHECKSUM: usize = OPT + 64; // 0x98
const CERT_ENTRY: usize = OPT + 144; // 0xE8
const SECTION_TABLE: usize = OPT + OPT_SIZE; // 0x148
const HEADERS: usize = 0x200;

/// A PE32+ image: 0x200 bytes of headers, the sections at their file offsets, `trailing`, then an
/// optional certificate table at the end (8-aligned) that the directory points to.
/// `sections` are (pointer, size field, data) in section-table order.
fn build(sections: &[(u32, u32, &[u8])], trailing: &[u8], cert: Option<&[u8]>) -> Vec<u8> {
    let mut v = vec![0xA5u8; HEADERS];
    v[0..2].copy_from_slice(b"MZ");
    v[0x3c..0x40].copy_from_slice(&u32::try_from(E_LFANEW).unwrap().to_le_bytes());
    v[E_LFANEW..E_LFANEW + 4].copy_from_slice(b"PE\0\0");
    let coff = E_LFANEW + 4;
    v[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    v[coff + 2..coff + 4].copy_from_slice(&u16::try_from(sections.len()).unwrap().to_le_bytes());
    v[coff + 16..coff + 18].copy_from_slice(&u16::try_from(OPT_SIZE).unwrap().to_le_bytes());
    v[OPT..OPT + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    v[OPT + 32..OPT + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    v[OPT + 36..OPT + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    v[OPT + 56..OPT + 60].copy_from_slice(&0x10000u32.to_le_bytes()); // SizeOfImage
    v[OPT + 60..OPT + 64].copy_from_slice(&u32::try_from(HEADERS).unwrap().to_le_bytes());
    v[OPT + 108..OPT + 112].copy_from_slice(&16u32.to_le_bytes());
    v[OPT + 112..OPT + 112 + 128].fill(0); // directories empty
    v[SECTION_TABLE..SECTION_TABLE + 40 * sections.len()].fill(0);
    for (i, (ptr, size, data)) in sections.iter().enumerate() {
        let h = SECTION_TABLE + 40 * i;
        v[h..h + 5].copy_from_slice(b".sec0");
        v[h + 5] = b'0' + u8::try_from(i).unwrap();
        v[h + 16..h + 20].copy_from_slice(&size.to_le_bytes());
        v[h + 20..h + 24].copy_from_slice(&ptr.to_le_bytes());
        if *size != 0 {
            let end = *ptr as usize + data.len();
            if v.len() < end {
                v.resize(end, 0);
            }
            v[*ptr as usize..end].copy_from_slice(data);
        }
    }
    v.extend_from_slice(trailing);
    if let Some(table) = cert {
        while v.len() % 8 != 0 {
            v.push(0);
        }
        let at = u32::try_from(v.len()).unwrap();
        v[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&at.to_le_bytes());
        v[CERT_ENTRY + 4..CERT_ENTRY + 8]
            .copy_from_slice(&u32::try_from(table.len()).unwrap().to_le_bytes());
        v.extend_from_slice(table);
    }
    v
}

/// One `WIN_CERTIFICATE` of 16 bytes (header 8 + 8 blob), type 2, revision 0x200 (P19 to P21).
fn cert16() -> Vec<u8> {
    let mut t = 16u32.to_le_bytes().to_vec();
    t.extend_from_slice(&0x0200u16.to_le_bytes());
    t.extend_from_slice(&2u16.to_le_bytes());
    t.extend_from_slice(b"SIGNATUR");
    t
}

fn digest(buf: &[u8], trailing: Trailing) -> Vec<u8> {
    let img = Image::parse(buf, &Limits::default()).unwrap();
    let mut out = Vec::new();
    img.digest_update(trailing, |b| out.extend_from_slice(b))
        .unwrap();
    out
}

fn sec(n: u8, len: usize) -> Vec<u8> {
    vec![n; len]
}

#[test]
fn ranges_for_a_minimal_image_by_hand() {
    let s0 = sec(1, 0x20);
    let buf = build(&[(0x200, 0x20, &s0)], &[], None);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    let got: Vec<(u64, u64, RangeKind)> = img
        .hash_ranges(Trailing::Hash)
        .unwrap()
        .into_iter()
        .map(|r| (r.range.start, r.range.end, r.kind))
        .collect();
    assert_eq!(
        got,
        vec![
            (0, 0x98, RangeKind::HeaderBeforeChecksum),
            (0x9c, 0xe8, RangeKind::HeaderAfterChecksum),
            (0xf0, 0x200, RangeKind::HeaderAfterCertificateEntry),
            (0x200, 0x220, RangeKind::Section(0)),
        ]
    );
}

#[test]
fn checksum_change_keeps_the_digest() {
    let s0 = sec(1, 0x20);
    let a = build(&[(0x200, 0x20, &s0)], &[], None);
    let mut b = a.clone();
    b[CHECKSUM..CHECKSUM + 4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    assert_ne!(a, b);
    assert_eq!(digest(&a, Trailing::Hash), digest(&b, Trailing::Hash));
}

#[test]
fn certificate_entry_and_table_change_keeps_the_digest() {
    let s0 = sec(1, 0x20);
    let unsigned = build(&[(0x200, 0x20, &s0)], &[], None);
    let signed = build(&[(0x200, 0x20, &s0)], &[], Some(&cert16()));
    assert_ne!(unsigned, signed);
    assert_eq!(
        digest(&unsigned, Trailing::Hash),
        digest(&signed, Trailing::Hash)
    );
    // A different certificate body changes nothing either.
    let mut other = cert16();
    other[8..].copy_from_slice(b"OTHERSIG");
    let resigned = build(&[(0x200, 0x20, &s0)], &[], Some(&other));
    assert_eq!(
        digest(&signed, Trailing::Hash),
        digest(&resigned, Trailing::Hash)
    );
}

#[test]
fn any_other_header_byte_changes_the_digest() {
    let s0 = sec(1, 0x20);
    let base = build(&[(0x200, 0x20, &s0)], &[], None);
    // The TimeDateStamp, a header byte before the checksum.
    let mut flipped_ts = base.clone();
    flipped_ts[E_LFANEW + 8] ^= 1;
    assert_ne!(
        digest(&base, Trailing::Hash),
        digest(&flipped_ts, Trailing::Hash)
    );
    // A byte between the checksum and the certificate entry (the subsystem field).
    let mut flipped_sub = base.clone();
    flipped_sub[OPT + 68] ^= 1;
    assert_ne!(
        digest(&base, Trailing::Hash),
        digest(&flipped_sub, Trailing::Hash)
    );
    // A byte after the certificate entry (the section table).
    let mut flipped_sec = base.clone();
    flipped_sec[SECTION_TABLE] ^= 1;
    assert_ne!(
        digest(&base, Trailing::Hash),
        digest(&flipped_sec, Trailing::Hash)
    );
    // The byte just before the certificate entry and the byte just after it are hashed.
    for at in [CERT_ENTRY - 1, CERT_ENTRY + 8] {
        let mut flipped_edge = base.clone();
        flipped_edge[at] ^= 1;
        assert_ne!(
            digest(&base, Trailing::Hash),
            digest(&flipped_edge, Trailing::Hash),
            "{at:#x}"
        );
    }
    // A section byte.
    let mut flipped_data = base.clone();
    flipped_data[0x200] ^= 1;
    assert_ne!(
        digest(&base, Trailing::Hash),
        digest(&flipped_data, Trailing::Hash)
    );
}

#[test]
fn sections_are_hashed_in_file_offset_order() {
    let (s0, s1) = (sec(1, 0x200), sec(2, 0x200));
    // Table order puts the section at 0x400 first; file order is the section at 0x200 first.
    let buf = build(&[(0x400, 0x200, &s1), (0x200, 0x200, &s0)], &[], None);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    let kinds: Vec<RangeKind> = img
        .hash_ranges(Trailing::Hash)
        .unwrap()
        .into_iter()
        .map(|r| r.kind)
        .filter(|k| matches!(k, RangeKind::Section(_)))
        .collect();
    assert_eq!(kinds, vec![RangeKind::Section(1), RangeKind::Section(0)]);
    let d = digest(&buf, Trailing::Hash);
    let tail = &d[d.len() - 0x400..];
    assert!(tail[..0x200].iter().all(|b| *b == 1));
    assert!(tail[0x200..].iter().all(|b| *b == 2));
}

#[test]
fn a_zero_raw_size_section_is_skipped() {
    let s0 = sec(1, 0x20);
    let plain = build(&[(0x200, 0x20, &s0)], &[], None);
    // A second section with SizeOfRawData zero and a wild pointer: skipped, no error.
    let mut with = build(&[(0x200, 0x20, &s0), (0xFFFF_0000, 0, &[])], &[], None);
    with[SECTION_TABLE + 40 + 20..SECTION_TABLE + 40 + 24]
        .copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
    let img = Image::parse(&with, &Limits::default()).unwrap();
    assert!(
        img.hash_ranges(Trailing::Hash)
            .unwrap()
            .iter()
            .all(|r| r.kind != RangeKind::Section(1))
    );
    // Only the section count in the COFF header differs from the plain image: that byte is hashed,
    // so compare the section bytes themselves.
    let (dp, dw) = (
        digest(&plain, Trailing::Hash),
        digest(&with, Trailing::Hash),
    );
    assert_eq!(dp.len(), dw.len());
    assert_eq!(&dp[dp.len() - 0x20..], &dw[dw.len() - 0x20..]);
}

#[test]
fn overlapping_raw_ranges_are_refused() {
    let (s0, s1) = (sec(1, 0x200), sec(2, 0x200));
    // Two sections whose raw ranges overlap.
    let buf = build(&[(0x200, 0x200, &s0), (0x300, 0x200, &s1)], &[], None);
    assert!(matches!(
        Image::parse(&buf, &Limits::default()),
        Err(Error::Invalid(_))
    ));
    // A section whose raw data starts inside the headers.
    let small = sec(3, 0x20);
    let buf = build(&[(0x1F0, 0x20, &small)], &[], None);
    assert!(matches!(
        Image::parse(&buf, &Limits::default()),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn trailing_data_follows_the_recorded_policy() {
    // Default is Hash: the 2008 document's step 14 (A8). C1 is unverified.
    assert_eq!(Trailing::default(), Trailing::Hash);
    let s0 = sec(1, 0x20);
    let extra = b"OVERLAY-BYTES-16";
    let base = build(&[(0x200, 0x20, &s0)], &[], None);
    let with = build(&[(0x200, 0x20, &s0)], extra, Some(&cert16()));
    let mut expected = digest(&base, Trailing::Hash);
    // The trailing bytes follow the section; the certificate table is not in them.
    expected.extend_from_slice(extra);
    assert_eq!(digest(&with, Trailing::Hash), expected);
    // Skip leaves them out, as the PE page's Appendix A does (P23).
    assert_eq!(digest(&with, Trailing::Skip), digest(&base, Trailing::Skip));
    assert_ne!(digest(&with, Trailing::Skip), expected);
}

#[test]
fn update_receives_the_ranges_in_order_in_bounded_chunks() {
    let s0 = sec(7, 0x200);
    let buf = build(&[(0x200, 0x200, &s0)], b"tail", Some(&cert16()));
    let limits = Limits {
        digest_chunk: 7,
        ..Limits::default()
    };
    let img = Image::parse(&buf, &limits).unwrap();
    let mut sizes = Vec::new();
    let mut joined = Vec::new();
    img.digest_update(Trailing::Hash, |b| {
        sizes.push(b.len());
        joined.extend_from_slice(b);
    })
    .unwrap();
    assert!(sizes.iter().all(|n| (1..=7).contains(n)));
    assert!(sizes.len() > 10);
    assert_eq!(joined, digest(&buf, Trailing::Hash));
}

#[test]
fn total_length_equals_the_range_sum() {
    let s0 = sec(7, 0x200);
    let buf = build(&[(0x200, 0x200, &s0)], b"tail", Some(&cert16()));
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    let sum: u64 = img
        .hash_ranges(Trailing::Hash)
        .unwrap()
        .iter()
        .map(|r| r.range.end - r.range.start)
        .sum();
    let mut seen = 0u64;
    let total = img
        .digest_update(Trailing::Hash, |b| seen += b.len() as u64)
        .unwrap();
    assert_eq!(total, sum);
    assert_eq!(seen, sum);
    // The file minus the checksum (4), the directory entry (8) and the table (16).
    assert_eq!(sum, buf.len() as u64 - 4 - 8 - 16);
}

#[test]
fn unsigned_image_digest_is_over_all_non_excluded_bytes() {
    let s0 = sec(1, 0x20);
    let buf = build(&[(0x200, 0x20, &s0)], b"tail", None);
    let d = digest(&buf, Trailing::Hash);
    assert_eq!(d.len(), buf.len() - 4 - 8);
    let mut expected = buf[..CHECKSUM].to_vec();
    expected.extend_from_slice(&buf[CHECKSUM + 4..CERT_ENTRY]);
    expected.extend_from_slice(&buf[CERT_ENTRY + 8..]);
    assert_eq!(d, expected);
}

#[test]
#[ignore = "digest.vector: not built (ROADMAP.md)"]
fn real_signed_binaries_match_their_signed_digest() {
    unimplemented!("digest.vector");
}

#[test]
fn a_certificate_table_inside_a_section_or_the_headers_is_refused_by_image_parse() {
    // A well-formed table that sits inside a section's raw data: the walk succeeds, the
    // placement rule (cert.placement) refuses it.
    let mut data = sec(1, 8);
    data.extend_from_slice(&cert16());
    data.extend_from_slice(&sec(1, 8));
    let mut buf = build(&[(0x200, 0x20, &data)], &[], Some(&cert16()));
    buf[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&0x208u32.to_le_bytes());
    assert!(matches!(
        Image::parse(&buf, &Limits::default()),
        Err(Error::Invalid(_))
    ));
    // The same table moved into the headers.
    let mut buf = build(&[(0x200, 0x20, &data)], &[], Some(&cert16()));
    buf[0x1F0..0x200].copy_from_slice(&cert16());
    buf[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&0x1F0u32.to_le_bytes());
    assert!(matches!(
        Image::parse(&buf, &Limits::default()),
        Err(Error::Invalid(_))
    ));
    // Control: the table at the end of the file parses.
    let buf = build(&[(0x200, 0x20, &data)], &[], Some(&cert16()));
    assert!(Image::parse(&buf, &Limits::default()).is_ok());
}

#[test]
fn a_certificate_table_before_trailing_data_is_excluded_from_the_digest() {
    // C4 is unverified: a table that is not last is accepted, and only its own bytes leave the digest.
    let s0 = sec(1, 0x20);
    let mut buf = build(&[(0x200, 0x20, &s0)], &[], Some(&cert16()));
    buf.extend_from_slice(b"AFTER-THE-TABLE!");
    let d = digest(&buf, Trailing::Hash);
    let expected_tail = b"AFTER-THE-TABLE!";
    assert!(d.ends_with(expected_tail));
    // The 16 table bytes are gone: file minus checksum (4), entry (8) and table (16).
    assert_eq!(d.len(), buf.len() - 4 - 8 - 16);
}
