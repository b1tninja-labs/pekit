//! A minimal, bounded BER reader, only enough to find the digest a signature blob carries in its
//! `SpcIndirectDataContent`. It is not a PKCS #7 parser and verifies nothing. Depth and child counts are capped so
//! hostile nesting cannot exhaust the stack or the heap.

const MAX_DEPTH: usize = 8;
const MAX_CHILDREN: usize = 64;

/// (tag, content, total length of the element), indefinite lengths included.
fn tlv(buf: &[u8], depth: usize) -> Option<(u8, &[u8], usize)> {
    if depth > MAX_DEPTH {
        return None;
    }
    let tag = *buf.first()?;
    let l0 = *buf.get(1)?;
    if l0 == 0x80 {
        let mut at = 2;
        let mut n = 0;
        while buf.get(at..at + 2)? != [0, 0] {
            at += tlv(buf.get(at..)?, depth + 1)?.2;
            n += 1;
            if n > 4096 {
                return None;
            }
        }
        return Some((tag, &buf[2..at], at + 2));
    }
    let (len, hdr) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n > 4 {
            return None;
        }
        let mut len = 0usize;
        for b in buf.get(2..2 + n)? {
            len = len.checked_mul(256)? + usize::from(*b);
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    Some((tag, buf.get(hdr..end)?, end))
}

fn children(content: &[u8], depth: usize) -> Vec<(u8, &[u8])> {
    let mut v = Vec::new();
    let mut at = 0;
    while at < content.len() && v.len() < MAX_CHILDREN {
        let Some((t, c, n)) = tlv(&content[at..], depth) else {
            break;
        };
        v.push((t, c));
        at += n;
    }
    v
}

/// The content type of `SpcIndirectDataContent`, 1.3.6.1.4.1.311.2.1.4 (docs/sources.md A3), as OID content bytes.
const SPC_INDIRECT_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];

const SEQUENCE: u8 = 0x30;
const EXPLICIT_0: u8 = 0xa0;
const OID: u8 = 0x06;
const OCTET_STRING: u8 = 0x04;

/// The content of the element at `index`, only when it carries `tag`.
fn nth<'a>(kids: &[(u8, &'a [u8])], index: usize, tag: u8) -> Option<&'a [u8]> {
    kids.get(index).filter(|k| k.0 == tag).map(|k| k.1)
}

/// The content of the single element that `buf` starts with, only when it carries `tag`.
fn open(buf: &[u8], tag: u8, depth: usize) -> Option<&[u8]> {
    tlv(buf, depth).filter(|e| e.0 == tag).map(|e| e.1)
}

/// The length of the outer element of a blob; anything after it is padding, or something that does not belong.
pub fn element_len(blob: &[u8]) -> Option<usize> {
    tlv(blob, 0).map(|e| e.2)
}

/// The (digest algorithm OID content bytes, digest) of the `SpcIndirectDataContent` inside an Authenticode
/// `SignedData` blob, or `None` when the blob does not have that shape (tags and the content type are checked).
pub fn signed_digest(blob: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let ci = open(blob, SEQUENCE, 0)?; // ContentInfo
    let sd = open(nth(&children(ci, 1), 1, EXPLICIT_0)?, SEQUENCE, 1)?; // SignedData
    let encap = children(nth(&children(sd, 2), 2, SEQUENCE)?, 3); // encapContentInfo
    if nth(&encap, 0, OID)? != SPC_INDIRECT_DATA {
        return None;
    }
    let spc = open(nth(&encap, 1, EXPLICIT_0)?, SEQUENCE, 3)?; // SpcIndirectDataContent
    let digest_info = children(nth(&children(spc, 4), 1, SEQUENCE)?, 5);
    let alg = children(nth(&digest_info, 0, SEQUENCE)?, 6);
    Some((
        nth(&alg, 0, OID)?.to_vec(),
        nth(&digest_info, 1, OCTET_STRING)?.to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use super::signed_digest;

    #[test]
    fn hostile_inputs_never_panic() {
        assert!(signed_digest(&[]).is_none());
        assert!(signed_digest(&[0x30]).is_none());
        // Deeply nested indefinite lengths: refused by the depth cap, not by overflowing the stack.
        let mut v = vec![];
        for _ in 0..100_000 {
            v.extend_from_slice(&[0x30, 0x80]);
        }
        assert!(signed_digest(&v).is_none());
        assert!(signed_digest(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0]).is_none());
        assert!(signed_digest(&[0x30, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9]).is_none());
    }

    #[test]
    fn finds_the_digest_in_a_hand_built_blob() {
        fn t(tag: u8, c: &[u8]) -> Vec<u8> {
            let mut v = vec![tag, u8::try_from(c.len()).unwrap()];
            v.extend_from_slice(c);
            v
        }
        let alg = t(
            0x30,
            &[t(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a]), t(0x05, &[])].concat(),
        );
        let digest_info = t(0x30, &[alg, t(0x04, &[7; 20])].concat());
        let spc = t(0x30, &[t(0x30, &[]), digest_info].concat());
        let encap = t(
            0x30,
            &[t(0x06, super::SPC_INDIRECT_DATA), t(0xa0, &spc)].concat(),
        );
        let sd = t(0x30, &[t(0x02, &[1]), t(0x31, &[]), encap].concat());
        let ci = t(0x30, &[t(0x06, &[1]), t(0xa0, &sd)].concat());
        let (oid, d) = signed_digest(&ci).unwrap();
        assert_eq!(oid, [0x2b, 0x0e, 0x03, 0x02, 0x1a]);
        assert_eq!(d, [7; 20]);
    }
}
