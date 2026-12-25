//! Files over the in-memory cap: `inspect` and `digest` without holding the file in memory.
//!
//! Only three things are ever read into memory, each bounded before it is allocated:
//!
//! - the **head**, the first [`HEAD_CAP`] bytes (or the whole file when it is shorter): the DOS header, the PE headers,
//!   the section table. A file whose headers or section table do not end inside it is refused;
//! - the **certificate table**, read by offset once the directory entry names it, at most `Limits::max_certificate_table`
//!   (64 MiB) and only when it lies inside the file;
//! - one **chunk buffer** of `Limits::DEFAULT_DIGEST_CHUNK` (64 KiB) that the digest input passes through.
//!
//! So at most 1 MiB + 64 MiB + 64 KiB of the file is in memory, whatever its length. The library
//! (`pekit::layout::Layout`) turns the head, the table and the file length into the digest ranges; this module reads
//! each range from the file in order and hands the chunks to the hash functions. Every algorithm a signature names is
//! one more pass over the file, as every one is one more pass over the buffer for a small file.
//!
//! The file length is read once. A file that changes while it is read gives an unspecified digest, or an error when it
//! shrinks.

use std::cell::RefCell;
use std::io::{Read, Seek, SeekFrom};

use pekit::cert::CertificateTable;
use pekit::digest::{HashRange, Trailing};
use pekit::header::Headers;
use pekit::layout::Layout;
use pekit::section::SectionTable;
use pekit::{Error, Limits};

use crate::subject::Subject;
use crate::{Args, inspect, verify};

/// The largest file this tool streams: 8 GiB. The offsets and sizes that place data in a PE file are 4-byte fields
/// (a section's `PointerToRawData` and `SizeOfRawData`, the certificate directory's file offset and size; P14, P15), so
/// no section or table can end at or past 2^33 bytes; a larger file is mostly bytes no header can name. The cap bounds
/// the time a hostile or mistaken file can take (the hash functions run at tens to hundreds of MB/s).
pub const MAX_STREAM_FILE: u64 = 8 << 30;

/// How much of the start of a large file is read to find the headers and the section table (1 MiB). Real headers are a
/// few KiB (`SizeOfHeaders` is typically 0x400 to 0x1000).
pub const HEAD_CAP: usize = 1 << 20;

const CHUNK: usize = Limits::DEFAULT_DIGEST_CHUNK;

/// What is read into memory of a large file, owned so that [`Streamed`] can borrow the table.
pub struct Parts {
    head: Vec<u8>,
    table: Vec<u8>,
    file_len: u64,
}

fn io(e: &std::io::Error) -> String {
    format!("read error: {e}")
}

fn pe(e: &Error) -> String {
    match e {
        Error::Truncated => format!(
            "not a readable PE image (Truncated; in a file over the in-memory cap the headers and the section table must lie in the first {HEAD_CAP} bytes)"
        ),
        e => format!("not a readable PE image ({e:?})"),
    }
}

impl Parts {
    /// Read the head and the certificate table of a `file_len`-byte `src`.
    ///
    /// # Errors
    /// A message when the file is over [`MAX_STREAM_FILE`], cannot be read, has no readable headers, or names a
    /// certificate table over the cap.
    pub fn read<R: Read + Seek>(src: &mut R, file_len: u64) -> Result<Self, String> {
        if file_len > MAX_STREAM_FILE {
            return Err(format!(
                "{file_len} bytes is over the {MAX_STREAM_FILE}-byte limit"
            ));
        }
        let limits = Limits::default();
        let head_len =
            usize::try_from(file_len.min(HEAD_CAP as u64)).map_err(|_| "file too large")?;
        let mut head = vec![0u8; head_len];
        src.seek(SeekFrom::Start(0)).map_err(|e| io(&e))?;
        src.read_exact(&mut head).map_err(|e| io(&e))?;
        let headers = Headers::parse(&head, &limits).map_err(|e| pe(&e))?;
        let mut table = Vec::new();
        if let Some(d) = headers.certificate_directory().filter(|d| d.size != 0) {
            // Both checks come before the allocation: the size is the file's claim.
            if d.size > limits.max_certificate_table {
                return Err(pe(&Error::Limit("certificate table size")));
            }
            // A range that leaves the file is a stale entry: nothing is read, and `Layout` reports it as `Image` does.
            if u64::from(d.virtual_address) + u64::from(d.size) <= file_len {
                table = vec![0u8; d.size as usize];
                src.seek(SeekFrom::Start(u64::from(d.virtual_address)))
                    .map_err(|e| io(&e))?;
                src.read_exact(&mut table).map_err(|e| io(&e))?;
            }
        }
        Ok(Self {
            head,
            table,
            file_len,
        })
    }
}

/// A large file parsed through [`Layout`] and read by offset.
pub struct Streamed<'a, R> {
    layout: Layout<'a>,
    src: RefCell<R>,
}

impl<'a, R: Read + Seek> Streamed<'a, R> {
    /// Parse and cross-check `parts`; `src` is the same file they were read from.
    ///
    /// # Errors
    /// A message for any structure the library refuses.
    pub fn new(parts: &'a Parts, src: R) -> Result<Self, String> {
        let layout = Layout::parse(
            &parts.head,
            parts.file_len,
            &parts.table,
            &Limits::default(),
        )
        .map_err(|e| pe(&e))?;
        Ok(Self {
            layout,
            src: RefCell::new(src),
        })
    }
}

impl<R: Read + Seek> Subject for Streamed<'_, R> {
    fn headers(&self) -> &Headers {
        self.layout.headers()
    }
    fn sections(&self) -> &SectionTable {
        self.layout.sections()
    }
    fn certificates(&self) -> Option<&CertificateTable<'_>> {
        self.layout.certificates()
    }
    fn file_len(&self) -> u64 {
        self.layout.file_len()
    }
    fn hash_ranges(&self, trailing: Trailing) -> Result<Vec<HashRange>, String> {
        self.layout
            .hash_ranges(trailing)
            .map_err(|e| format!("{e:?}"))
    }
    fn digest_update(
        &self,
        trailing: Trailing,
        update: &mut dyn FnMut(&[u8]),
    ) -> Result<u64, String> {
        let mut src = self.src.borrow_mut();
        let mut buf = vec![0u8; CHUNK];
        let mut total = 0u64;
        for r in Subject::hash_ranges(self, trailing)? {
            src.seek(SeekFrom::Start(r.range.start))
                .map_err(|e| io(&e))?;
            let mut left = r.range.end - r.range.start;
            while left > 0 {
                let n = usize::try_from(left).map_or(CHUNK, |l| l.min(CHUNK));
                src.read_exact(&mut buf[..n]).map_err(|e| io(&e))?;
                update(&buf[..n]);
                total += n as u64;
                left -= n as u64;
            }
        }
        Ok(total)
    }
}

/// The output and exit code of `args.cmd` (`inspect` or `digest`) over a file of `file_len` bytes read from `src`.
pub fn report<R: Read + Seek>(
    mut src: R,
    file_len: u64,
    args: &Args,
) -> Result<(String, u8), String> {
    let parts = Parts::read(&mut src, file_len)?;
    let s = Streamed::new(&parts, src)?;
    if args.cmd == "inspect" {
        let out = if args.json {
            inspect::json(&s).render()
        } else {
            inspect::text(&s)
        };
        return Ok((out, 0));
    }
    let r = verify::run(&s, args.trailing)?;
    let out = if args.json {
        verify::json(&r).render()
    } else {
        verify::text(&r)
    };
    Ok((out, r.exit_code()))
}

/// For a file longer than `mem_cap` bytes, the streamed result; `None` for any other file (and for one that cannot be
/// opened), which the in-memory path then handles and reports as before.
///
/// # Errors
/// A message prefixed with the path.
pub fn run_with(args: &Args, mem_cap: u64) -> Result<Option<(String, u8)>, String> {
    let Ok(f) = std::fs::File::open(&args.file) else {
        return Ok(None);
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return Ok(None);
    };
    if len <= mem_cap {
        return Ok(None);
    }
    report(f, len, args)
        .map(Some)
        .map_err(|e| format!("{}: {e}", args.file.display()))
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Seek, SeekFrom};
    use std::path::PathBuf;

    use pekit::digest::Trailing;

    use super::{CHUNK, HEAD_CAP, MAX_STREAM_FILE, Parts, Streamed, report, run_with};
    use crate::subject::Subject;
    use crate::{Args, verify};

    const E_LFANEW: usize = 0x40;
    const OPT: usize = E_LFANEW + 24;
    const OPT_SIZE: usize = 112 + 16 * 8;
    const CERT_ENTRY: usize = OPT + 144;
    const SECTION_TABLE: usize = OPT + OPT_SIZE;
    const HEADERS: usize = 0x200;

    fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        match c.len() {
            n if n < 0x80 => v.push(u8::try_from(n).unwrap()),
            n => {
                v.push(0x82);
                v.extend_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
            }
        }
        v.extend_from_slice(c);
        v
    }

    /// A `ContentInfo` shaped like Authenticode's (docs/sources.md A3) that carries a SHA-256 `digest`.
    fn blob(digest: &[u8; 32]) -> Vec<u8> {
        let oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
        let alg = tlv(0x30, &[tlv(0x06, &oid), tlv(0x05, &[])].concat());
        let digest_info = tlv(0x30, &[alg, tlv(0x04, digest)].concat());
        let spc = tlv(0x30, &[tlv(0x30, &[]), digest_info].concat());
        let content_type = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
        let encap = tlv(0x30, &[tlv(0x06, &content_type), tlv(0xa0, &spc)].concat());
        let sd = [tlv(0x02, &[1]), tlv(0x31, &[]), encap].concat();
        // id-signedData, 1.2.840.113549.1.7.2 (RFC 5652 section 5.1).
        let signed_data = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
        tlv(
            0x30,
            &[tlv(0x06, &signed_data), tlv(0xa0, &tlv(0x30, &sd))].concat(),
        )
    }

    /// One `WIN_CERTIFICATE` (revision 0x200, PKCS #7), padded to a multiple of 8.
    fn table(digest: &[u8; 32]) -> Vec<u8> {
        let b = blob(digest);
        let mut len = 8 + b.len();
        let mut t = u32::try_from(len).unwrap().to_le_bytes().to_vec();
        t.extend_from_slice(&0x0200u16.to_le_bytes());
        t.extend_from_slice(&2u16.to_le_bytes());
        t.extend_from_slice(&b);
        while len % 8 != 0 {
            t.push(0);
            len += 1;
        }
        t
    }

    /// Headers of a PE32+ image with one section of raw data at 0x200 of `section` bytes, then a certificate table of
    /// `table_len` bytes at `file_len - table_len` (what the directory entry says).
    fn head(section: u32, file_len: u64, table_len: usize) -> Vec<u8> {
        let mut v = vec![0xA5u8; HEADERS];
        v[0..2].copy_from_slice(b"MZ");
        v[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        v[E_LFANEW..E_LFANEW + 4].copy_from_slice(b"PE\0\0");
        let coff = E_LFANEW + 4;
        v[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        v[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        v[coff + 16..coff + 18].copy_from_slice(&u16::try_from(OPT_SIZE).unwrap().to_le_bytes());
        v[OPT..OPT + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        v[OPT + 32..OPT + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        v[OPT + 36..OPT + 40].copy_from_slice(&0x200u32.to_le_bytes());
        v[OPT + 56..OPT + 60].copy_from_slice(&0x10000u32.to_le_bytes());
        v[OPT + 60..OPT + 64].copy_from_slice(&0x200u32.to_le_bytes());
        v[OPT + 108..OPT + 112].copy_from_slice(&16u32.to_le_bytes());
        v[OPT + 112..OPT + 112 + 128].fill(0);
        v[SECTION_TABLE..SECTION_TABLE + 40].fill(0);
        v[SECTION_TABLE..SECTION_TABLE + 5].copy_from_slice(b".data");
        v[SECTION_TABLE + 16..SECTION_TABLE + 20].copy_from_slice(&section.to_le_bytes());
        v[SECTION_TABLE + 20..SECTION_TABLE + 24].copy_from_slice(&0x200u32.to_le_bytes());
        if table_len != 0 {
            let at = u32::try_from(file_len - table_len as u64).unwrap();
            v[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&at.to_le_bytes());
            v[CERT_ENTRY + 4..CERT_ENTRY + 8]
                .copy_from_slice(&u32::try_from(table_len).unwrap().to_le_bytes());
        }
        v
    }

    /// A file that is never stored: `head` at 0, `table` at the end, and in between bytes that depend on the 4 KiB block
    /// (so a skipped or repeated block changes the digest). It records the largest read it was asked for.
    struct Virt {
        len: u64,
        pos: u64,
        head: Vec<u8>,
        table: Vec<u8>,
        /// A byte whose value is changed, to show that the data is really read.
        flip: Option<u64>,
        max_read: usize,
    }

    impl Virt {
        fn new(head: Vec<u8>, table: Vec<u8>, len: u64) -> Self {
            Self {
                len,
                pos: 0,
                head,
                table,
                flip: None,
                max_read: 0,
            }
        }
        fn byte(&self, at: u64) -> u8 {
            let table_at = self.len - self.table.len() as u64;
            let b = if at < self.head.len() as u64 {
                self.head[usize::try_from(at).unwrap()]
            } else if at >= table_at {
                self.table[usize::try_from(at - table_at).unwrap()]
            } else {
                u8::try_from((at >> 12) % 251).unwrap() ^ 0x5a
            };
            if self.flip == Some(at) { b ^ 1 } else { b }
        }
    }

    impl Read for Virt {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.max_read = self.max_read.max(buf.len());
            let n = usize::try_from((self.len - self.pos).min(buf.len() as u64)).unwrap();
            let table_at = self.len - self.table.len() as u64;
            let mut i = 0;
            while i < n {
                let at = self.pos + i as u64;
                let special =
                    at < self.head.len() as u64 || at >= table_at || self.flip == Some(at);
                if special {
                    buf[i] = self.byte(at);
                    i += 1;
                } else {
                    // The rest of this 4 KiB block (or of the plain run) is one value.
                    let block_end = ((at >> 12) + 1) << 12;
                    let stop = block_end
                        .min(table_at)
                        .min(self.flip.filter(|f| *f > at).unwrap_or(u64::MAX));
                    let m = usize::try_from(stop - at).unwrap().min(n - i);
                    buf[i..i + m].fill(self.byte(at));
                    i += m;
                }
            }
            self.pos += n as u64;
            Ok(n)
        }
    }

    impl Seek for Virt {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            let SeekFrom::Start(p) = to else {
                return Err(std::io::ErrorKind::Unsupported.into());
            };
            self.pos = p;
            Ok(p)
        }
    }

    fn args(cmd: &str, json: bool) -> Args {
        Args {
            cmd: cmd.into(),
            json,
            trailing: Trailing::Hash,
            file: PathBuf::new(),
        }
    }

    /// The same image twice: its whole bytes, and as a [`Virt`]. `digest` goes in the certificate blob.
    fn small(digest: &[u8; 32], flip: Option<u64>) -> (Vec<u8>, Virt) {
        let t = table(digest);
        let section = 0x20_0000u32;
        let len = 0x200 + u64::from(section) + t.len() as u64;
        let mut v = Virt::new(head(section, len, t.len()), t, len);
        v.flip = flip;
        let mut all = Vec::new();
        v.read_to_end(&mut all).unwrap();
        v.pos = 0;
        v.max_read = 0;
        (all, v)
    }

    fn in_memory(all: &[u8], a: &Args) -> (String, u8) {
        let img = pekit::Image::parse(all, &pekit::Limits::default()).unwrap();
        if a.cmd == "inspect" {
            let o = if a.json {
                crate::inspect::json(&img).render()
            } else {
                crate::inspect::text(&img)
            };
            return (o, 0);
        }
        let r = verify::run(&img, a.trailing).unwrap();
        let o = if a.json {
            verify::json(&r).render()
        } else {
            verify::text(&r)
        };
        (o, r.exit_code())
    }

    /// The digest the streamed path computes for an image whose table holds `digest`, then the image with it.
    fn matching(flip: Option<u64>) -> (Vec<u8>, Virt) {
        let (_, mut v) = small(&[0; 32], None);
        let len = v.len;
        let parts = Parts::read(&mut v, len).unwrap();
        let r = verify::run(&Streamed::new(&parts, v).unwrap(), Trailing::Hash).unwrap();
        let d: [u8; 32] = r.sha256.try_into().unwrap();
        small(&d, flip)
    }

    #[test]
    fn streamed_inspect_and_digest_equal_the_in_memory_ones() {
        let (all, v) = matching(None);
        for (cmd, json) in [
            ("inspect", false),
            ("inspect", true),
            ("digest", false),
            ("digest", true),
        ] {
            let a = args(cmd, json);
            let want = in_memory(&all, &a);
            let got = report(Virt { ..clone_of(&v) }, v.len, &a).unwrap();
            assert_eq!(got, want, "{cmd} json={json}");
        }
        let a = args("digest", false);
        assert_eq!(report(clone_of(&v), v.len, &a).unwrap().1, 0);
        assert!(
            report(clone_of(&v), v.len, &a)
                .unwrap()
                .0
                .contains("result: MATCH")
        );
    }

    fn clone_of(v: &Virt) -> Virt {
        let mut c = Virt::new(v.head.clone(), v.table.clone(), v.len);
        c.flip = v.flip;
        c
    }

    /// Every stale case of `cert.stale` (and the cases next to it that are not stale or are a cap), streamed and in
    /// memory: the same report or the same error.
    #[test]
    fn streamed_reports_equal_the_in_memory_ones_for_stale_certificate_entries() {
        let (good, _) = matching(None);
        let len = u32::try_from(good.len()).unwrap();
        let size = u32::from_le_bytes(good[CERT_ENTRY + 4..CERT_ENTRY + 8].try_into().unwrap());
        let at = len - size;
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
        // A well-formed 16-byte table planted at `off`, and the entry pointed at it.
        let planted = |off: u32| {
            let mut b = point(off, 16);
            let o = off as usize;
            b[o..o + 8].copy_from_slice(&[16, 0, 0, 0, 0, 2, 2, 0]);
            b
        };
        let cases = [
            (
                "size past the end",
                point(at, size + 8),
                Some("CertificateTableOutOfRange"),
            ),
            (
                "offset past the end",
                point(len + 8, size),
                Some("CertificateTableOutOfRange"),
            ),
            (
                "u32 wrap",
                point(u32::MAX - 7, 16),
                Some("CertificateTableOutOfRange"),
            ),
            (
                "entry below 8",
                entry_length(7),
                Some("CertificateTableMalformed"),
            ),
            (
                "lengths past the size",
                entry_length(size + 8),
                Some("CertificateTableMalformed"),
            ),
            (
                "in the headers",
                planted(0x1E0),
                Some("CertificateTableOverlapsImage"),
            ),
            (
                "in a section",
                planted(0x208),
                Some("CertificateTableOverlapsImage"),
            ),
            ("size zero", point(0x7FFF_0000, 0), None),
        ];
        for (name, bytes, violation) in cases {
            for (cmd, json) in [
                ("inspect", false),
                ("inspect", true),
                ("digest", false),
                ("digest", true),
            ] {
                let a = args(cmd, json);
                let want = in_memory(&bytes, &a);
                let got = report(Cursor::new(&bytes), u64::from(len), &a);
                assert_eq!(got.as_ref(), Ok(&want), "{name}: {cmd} json={json}");
            }
            let (out, _) = in_memory(&bytes, &args("inspect", false));
            match violation {
                Some(v) => assert!(out.contains(v), "{name}: {out}"),
                None => assert!(!out.contains("CertificateTable"), "{name}: {out}"),
            }
        }
        // Over the cap: an error on both paths, with the same words.
        let bytes = point(at, 65 << 20);
        let e = pekit::Image::parse(&bytes, &pekit::Limits::default()).unwrap_err();
        let got = report(Cursor::new(&bytes), u64::from(len), &args("digest", false));
        assert_eq!(got, Err(format!("not a readable PE image ({e:?})")));
    }

    #[test]
    fn a_changed_byte_in_the_middle_of_a_streamed_file_is_a_mismatch() {
        let (_, good) = matching(None);
        let mut bad = clone_of(&good);
        bad.flip = Some(0x10_0000 + 5);
        let (out, code) = report(bad, good.len, &args("digest", false)).unwrap();
        assert_eq!(code, 3, "{out}");
        assert!(out.contains("MISMATCH"));
    }

    #[test]
    fn a_file_over_the_in_memory_cap_is_hashed_in_bounded_reads() {
        // 600 MiB: over crate::MAX_FILE (512 MiB), no byte of it stored.
        let len: u64 = 600 << 20;
        assert!(len > crate::MAX_FILE);
        let t = table(&[7; 32]);
        let section = u32::try_from(len - 0x200 - t.len() as u64).unwrap();
        let mut v = Virt::new(head(section, len, t.len()), t.clone(), len);
        let parts = Parts::read(&mut v, len).unwrap();
        let read_by_parts = v.max_read;
        assert!(read_by_parts <= HEAD_CAP, "{read_by_parts}");
        let s = Streamed::new(&parts, v).unwrap();
        assert_eq!(s.certificates().unwrap().entries().len(), 1);
        let (mut calls, mut largest, mut sampled) = (0u64, 0usize, 0u64);
        let total = s
            .digest_update(Trailing::Hash, &mut |c| {
                calls += 1;
                largest = largest.max(c.len());
                sampled += u64::from(c[0]) + u64::from(c[c.len() - 1]);
            })
            .unwrap();
        // Everything except the 4-byte checksum, the 8-byte directory entry and the table.
        assert_eq!(total, len - 4 - 8 - t.len() as u64);
        assert!(largest <= CHUNK && calls > 9000, "{calls} {largest}");
        assert!(sampled > 0);
        // No read after the head and the table was bigger than one chunk.
        assert!(s.src.borrow().max_read <= HEAD_CAP);
    }

    #[test]
    fn what_is_over_a_cap_is_refused_before_it_is_read_or_allocated() {
        // Over the hard cap: nothing is read at all.
        let mut v = Virt::new(head(0, 0x200, 0), vec![], MAX_STREAM_FILE + 1);
        let e = Parts::read(&mut v, MAX_STREAM_FILE + 1).err().unwrap();
        assert!(e.contains("over the"), "{e}");
        assert_eq!(v.max_read, 0);
        // A certificate table over the 64 MiB cap: refused without reading it.
        let mut h = head(0, 0x1000, 0);
        h[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&0x200u32.to_le_bytes());
        h[CERT_ENTRY + 4..CERT_ENTRY + 8].copy_from_slice(&(65u32 << 20).to_le_bytes());
        let len = 1u64 << 30;
        let mut v = Virt::new(h.clone(), vec![], len);
        let e = Parts::read(&mut v, len).err().unwrap();
        assert!(e.contains("Limit"), "{e}");
        assert!(v.max_read <= HEAD_CAP);
        // A table that leaves the file is a stale entry, not an error: nothing is read or allocated for it.
        h[CERT_ENTRY + 4..CERT_ENTRY + 8].copy_from_slice(&0x1000u32.to_le_bytes());
        let mut v = Virt::new(h, vec![], 0x800);
        assert_eq!(Parts::read(&mut v, 0x800).unwrap().table.len(), 0);
        // Headers that do not end inside the head.
        let mut h = head(0, 3 << 20, 0);
        h[OPT + 60..OPT + 64].copy_from_slice(&(2u32 << 20).to_le_bytes());
        let mut v = Virt::new(h, vec![], 3 << 20);
        let p = Parts::read(&mut v, 3 << 20).unwrap();
        let e = Streamed::new(&p, v).err().unwrap();
        assert!(e.contains("first 1048576 bytes"), "{e}");
    }

    #[test]
    fn a_real_file_over_a_lowered_cap_gives_the_same_output_as_in_memory() {
        let (all, _) = matching(None);
        let path =
            std::env::temp_dir().join(format!("pekit-stream-test-{}.bin", std::process::id()));
        std::fs::write(&path, &all).unwrap();
        let mut ok = Ok(());
        for (cmd, json) in [("inspect", true), ("digest", false), ("digest", true)] {
            let mut a = args(cmd, json);
            a.file.clone_from(&path);
            let want = in_memory(&all, &a);
            let streamed = run_with(&a, 1024);
            let in_mem_cap = run_with(&a, u64::MAX);
            if streamed.as_ref().ok().and_then(Option::as_ref) != Some(&want)
                || in_mem_cap != Ok(None)
            {
                ok = Err(format!("{cmd} {json}: {streamed:?}"));
            }
        }
        std::fs::remove_file(&path).unwrap();
        ok.unwrap();
    }

    /// Gated (`PEKIT_REAL_DIR`): the streamed report of each real file equals the in-memory one.
    #[test]
    fn real_files_stream_to_the_same_report() {
        let Some(dir) = std::env::var_os("PEKIT_REAL_DIR") else {
            return;
        };
        let (mut seen, mut signed) = (0, 0);
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let Ok(all) = std::fs::read(e.path()) else {
                continue;
            };
            if all.len() > 40 << 20 || all.len() < 64 {
                continue;
            }
            let Ok(img) = pekit::Image::parse(&all, &pekit::Limits::default()) else {
                continue;
            };
            let a = args("digest", true);
            let want = in_memory(&all, &a);
            let got = report(std::fs::File::open(e.path()).unwrap(), all.len() as u64, &a).unwrap();
            assert_eq!(got, want, "{}", e.path().display());
            seen += 1;
            signed += usize::from(img.certificates().is_some());
        }
        eprintln!("streamed == in-memory on {seen} files ({signed} signed)");
    }
}
