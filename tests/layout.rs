//! `Layout` (a file whose bytes are not all in memory) makes the same checks and gives the same digest ranges as
//! `Image`. Images are hand-built from `docs/sources.md` (P9, P13, P15, P21, A6 to A8); none is from a real file.

use pekit::cert::CertificateTable;
use pekit::digest::{HashRange, Trailing};
use pekit::header::Violation;
use pekit::layout::Layout;
use pekit::{Error, Image, Limits};

const E_LFANEW: usize = 0x40;
const OPT: usize = E_LFANEW + 24; // 0x58
const OPT_SIZE: usize = 112 + 16 * 8; // PE32+ fixed part plus sixteen directories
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

fn table_of(buf: &[u8]) -> (u32, u32) {
    let d = pekit::header::Headers::parse(buf, &Limits::default())
        .unwrap()
        .certificate_directory()
        .map_or((0, 0), |d| (d.virtual_address, d.size));
    (d.0, d.1)
}

/// The head is the file up to the end of the section table's last byte; the table is its own slice.
fn layout_of(buf: &[u8], head_len: usize) -> Result<Vec<(u64, u64)>, Error> {
    let (at, size) = table_of(buf);
    let table = if size == 0 {
        &[][..]
    } else {
        &buf[at as usize..(at + size) as usize]
    };
    let l = Layout::parse(
        &buf[..head_len],
        buf.len() as u64,
        table,
        &Limits::default(),
    )?;
    Ok(l.hash_ranges(Trailing::Hash)?
        .into_iter()
        .map(|r| (r.range.start, r.range.end))
        .collect())
}

fn image_ranges(buf: &[u8]) -> Vec<(u64, u64)> {
    Image::parse(buf, &Limits::default())
        .unwrap()
        .hash_ranges(Trailing::Hash)
        .unwrap()
        .into_iter()
        .map(|r| (r.range.start, r.range.end))
        .collect()
}

#[test]
fn layout_ranges_equal_image_ranges_with_a_table_a_gap_and_trailing_data() {
    let (a, b) = (vec![1u8; 0x40], vec![2u8; 0x20]);
    let buf = build(
        &[(0x200, 0x40, &a), (0x300, 0x20, &b)],
        &[7; 0x30],
        Some(&cert16()),
    );
    assert_eq!(layout_of(&buf, 0x200).unwrap(), image_ranges(&buf));
    // A head that is the whole file works too.
    assert_eq!(layout_of(&buf, buf.len()).unwrap(), image_ranges(&buf));
}

#[test]
fn layout_and_image_agree_on_an_unsigned_image() {
    let a = vec![1u8; 0x40];
    let buf = build(&[(0x200, 0x40, &a)], &[], None);
    assert_eq!(layout_of(&buf, 0x200).unwrap(), image_ranges(&buf));
}

#[test]
fn layout_refuses_what_leaves_the_file_or_the_head() {
    let a = vec![1u8; 0x40];
    let buf = build(&[(0x200, 0x40, &a)], &[], Some(&cert16()));
    // Headers longer than the head: SizeOfHeaders is 0x200.
    assert!(matches!(layout_of(&buf, 0x100), Err(Error::Truncated)));
    // A section that leaves the file: claim a shorter file than the section's end.
    let t = cert16();
    let l = Layout::parse(&buf[..0x200], 0x230, &t, &Limits::default());
    assert!(matches!(l, Err(Error::Truncated)));
    // A table window of the wrong length, shorter or longer than the directory's size.
    let l = Layout::parse(&buf[..0x200], buf.len() as u64, &t[..8], &Limits::default());
    assert!(matches!(l, Err(Error::Truncated)));
    let long = [t.clone(), vec![0; 8]].concat();
    let l = Layout::parse(&buf[..0x200], buf.len() as u64, &long, &Limits::default());
    assert!(matches!(l, Err(Error::Truncated)));
}

/// What `Image` and `Layout` say about `buf`: violations, entry count and the ranges under both trailing policies.
type Seen = (Vec<Violation>, Option<usize>, [Vec<HashRange>; 2]);

fn seen_by_image(buf: &[u8], limits: &Limits) -> Result<Seen, Error> {
    let i = Image::parse(buf, limits)?;
    Ok((
        i.headers().violations().to_vec(),
        i.certificates().map(CertificateTable::len),
        [
            i.hash_ranges(Trailing::Hash)?,
            i.hash_ranges(Trailing::Skip)?,
        ],
    ))
}

/// The head is the headers only; the table is read only when the entry lies inside the file, as the CLI does.
fn seen_by_layout(buf: &[u8], limits: &Limits) -> Result<Seen, Error> {
    let (at, size) = table_of(buf);
    let table = buf
        .get(at as usize..)
        .and_then(|b| b.get(..size as usize))
        .unwrap_or(&[]);
    let l = Layout::parse(&buf[..HEADERS], buf.len() as u64, table, limits)?;
    Ok((
        l.headers().violations().to_vec(),
        l.certificates().map(CertificateTable::len),
        [
            l.hash_ranges(Trailing::Hash)?,
            l.hash_ranges(Trailing::Skip)?,
        ],
    ))
}

#[test]
fn layout_and_image_agree_on_every_stale_certificate_entry() {
    let a = vec![1u8; 0x40];
    let good = build(&[(0x200, 0x40, &a)], &[7; 0x30], Some(&cert16()));
    let len = u32::try_from(good.len()).unwrap();
    let at = len - 16;
    let point = |off: u32, size: u32| {
        let mut b = good.clone();
        b[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&off.to_le_bytes());
        b[CERT_ENTRY + 4..CERT_ENTRY + 8].copy_from_slice(&size.to_le_bytes());
        b
    };
    let entry_length = |n: u32| {
        let mut b = good.clone();
        b[at as usize..at as usize + 4].copy_from_slice(&n.to_le_bytes());
        b
    };
    let planted = |off: u32| {
        let mut b = point(off, 16);
        b[off as usize..off as usize + 16].copy_from_slice(&cert16());
        b
    };
    let outside = Violation::CertificateTableOutOfRange;
    let malformed = Violation::CertificateTableMalformed;
    let overlaps = Violation::CertificateTableOverlapsImage;
    for (name, buf, violation) in [
        ("size past the end", point(at, 24), Some(outside)),
        ("offset past the end", point(len + 8, 16), Some(outside)),
        ("u32 wrap", point(u32::MAX - 7, 16), Some(outside)),
        ("entry below 8", entry_length(7), Some(malformed)),
        ("lengths past the size", entry_length(0x40), Some(malformed)),
        ("in the headers", planted(0x1F0), Some(overlaps)),
        ("in a section", planted(0x210), Some(overlaps)),
        ("size zero", point(0x7FFF_0000, 0), None),
        ("a good table", good.clone(), None),
    ] {
        let image = seen_by_image(&buf, &Limits::default()).unwrap();
        let layout = seen_by_layout(&buf, &Limits::default()).unwrap();
        assert_eq!(layout, image, "{name}");
        match violation {
            Some(v) => {
                assert!(layout.0.contains(&v), "{name}: {:?}", layout.0);
                assert_eq!(layout.1, None, "{name}");
            }
            None => assert_eq!(layout.1, (name == "a good table").then_some(1), "{name}"),
        }
    }
    // The caps stay errors on both paths.
    for limits in [
        Limits {
            max_certificate_table: 8,
            ..Limits::default()
        },
        Limits {
            max_certificate_entries: 0,
            ..Limits::default()
        },
    ] {
        let image = seen_by_image(&good, &limits).unwrap_err();
        assert!(matches!(image, Error::Limit(_)), "{image:?}");
        assert_eq!(seen_by_layout(&good, &limits).unwrap_err(), image);
    }
}
