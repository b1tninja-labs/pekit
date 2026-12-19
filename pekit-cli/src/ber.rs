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

/// `szOID_NESTED_SIGNATURE`, 1.3.6.1.4.1.311.2.4.1, the type of an unsigned attribute whose value is a whole second
/// `ContentInfo` with its own `SignedData`. Not in the primarysource corpus: confirmed on real signed files
/// (docs/sources.md, "Nested signatures").
const NESTED_SIGNATURE: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01];

/// The most nested signatures taken from one blob, and how many levels down they are followed.
pub const MAX_NESTED: usize = 8;
pub const MAX_NESTED_LEVEL: u8 = 2;

/// id-signedData, 1.2.840.113549.1.7.2 (RFC 5652 section 5.1), as OID content bytes: the content type of the outer
/// `ContentInfo` of every signature blob.
const ID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const EXPLICIT_1: u8 = 0xa1;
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

/// Like [`children`], but each element is returned whole (header included), so it can be read again on its own.
fn children_whole(content: &[u8], depth: usize) -> Vec<(u8, &[u8], &[u8])> {
    let mut v = Vec::new();
    let mut at = 0;
    while at < content.len() && v.len() < MAX_CHILDREN {
        let Some((t, c, n)) = tlv(&content[at..], depth) else {
            break;
        };
        v.push((t, c, &content[at..at + n]));
        at += n;
    }
    v
}

/// The whole `ContentInfo` elements that sit in `szOID_NESTED_SIGNATURE` attributes of the first `SignerInfo`'s
/// unsigned attributes (RFC 5652 section 5.3 for the layout), without looking inside them. `None` when the blob does
/// not have the shape of a `SignedData` with a `SignerInfo`; an empty list when it has no such attribute.
fn nested_of(blob: &[u8]) -> Option<Vec<&[u8]>> {
    let ci = open(blob, SEQUENCE, 0)?;
    let sd = open(nth(&children(ci, 1), 1, EXPLICIT_0)?, SEQUENCE, 1)?;
    let kids = children(sd, 2);
    // signerInfos is the last SET after version, digestAlgorithms and encapContentInfo.
    let signers = kids.iter().skip(3).rev().find(|k| k.0 == SET)?.1;
    let signer = children(nth(&children(signers, 3), 0, SEQUENCE)?, 4);
    let mut out = Vec::new();
    let Some(attrs) = signer.iter().find(|k| k.0 == EXPLICIT_1) else {
        return Some(out);
    };
    for a in children(attrs.1, 5) {
        if a.0 != SEQUENCE {
            continue;
        }
        let kv = children(a.1, 6);
        if nth(&kv, 0, OID) != Some(NESTED_SIGNATURE) {
            continue;
        }
        let Some(values) = nth(&kv, 1, SET) else {
            continue;
        };
        for v in children_whole(values, 7) {
            if v.0 == SEQUENCE {
                out.push(v.2);
            }
        }
    }
    Some(out)
}

/// The nested signatures of a blob as (level, `ContentInfo` bytes), level 1 being those of the blob itself and level 2
/// those of a level 1 signature. No deeper, and at most [`MAX_NESTED`] in all; the flag says the cap cut some off.
pub fn nested_signatures(blob: &[u8]) -> (Vec<(u8, &[u8])>, bool) {
    let mut out: Vec<(u8, &[u8])> = Vec::new();
    let mut cut = false;
    let mut next = 0;
    let mut todo = vec![(0u8, blob)];
    while let Some((level, b)) = todo.get(next).copied() {
        next += 1;
        if level >= MAX_NESTED_LEVEL {
            continue;
        }
        let found = nested_of(b).unwrap_or_default();
        for n in found {
            if out.len() >= MAX_NESTED {
                cut = true;
                break;
            }
            out.push((level + 1, n));
            todo.push((level + 1, n));
        }
    }
    (out, cut)
}

/// The (digest algorithm OID content bytes, digest) of the `SpcIndirectDataContent` inside an Authenticode
/// `SignedData` blob, or `None` when the blob does not have that shape (tags and the content type are checked).
pub fn signed_digest(blob: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let ci = open(blob, SEQUENCE, 0)?; // ContentInfo
    let ci = children(ci, 1);
    if nth(&ci, 0, OID)? != ID_SIGNED_DATA {
        return None;
    }
    let sd = open(nth(&ci, 1, EXPLICIT_0)?, SEQUENCE, 1)?; // SignedData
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
    use super::{nested_signatures, signed_digest};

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
        assert_eq!(nested_signatures(&v).0.len(), 0);
        assert_eq!(nested_signatures(&[]).0.len(), 0);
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
        let ci = t(
            0x30,
            &[t(0x06, super::ID_SIGNED_DATA), t(0xa0, &sd)].concat(),
        );
        let (oid, d) = signed_digest(&ci).unwrap();
        assert_eq!(oid, [0x2b, 0x0e, 0x03, 0x02, 0x1a]);
        assert_eq!(d, [7; 20]);
        // The same blob under another outer content type is not a SignedData.
        let other = t(
            0x30,
            &[
                t(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
                ),
                t(0xa0, &sd),
            ]
            .concat(),
        );
        assert!(signed_digest(&other).is_none());
    }
}
