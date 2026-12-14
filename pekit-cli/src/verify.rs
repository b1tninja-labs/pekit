//! `pekit digest`: compute the Authenticode image digest and compare it with the digest recorded in the signature blob.
//! This is a digest comparison only. The PKCS #7 signature, the signer and the certificate chain are NOT verified.

use pekit::Image;
use pekit::digest::Trailing;

use crate::json::{J, hex};
use crate::{ber, sha1::Sha1, sha256::Sha256, sha512::Sha512};

pub const NOTICE: &str = "digest comparison only: the PKCS #7 signature, the signer and the certificate chain are NOT verified";

const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

pub struct Entry {
    pub entry_offset: u64,
    pub algorithm: Option<&'static str>,
    pub signed: Option<Vec<u8>>,
    pub computed: Option<Vec<u8>>,
    pub outcome: &'static str,
}

pub struct Report {
    pub entries: Vec<Entry>,
    pub trailing: Trailing,
    pub sha256: Vec<u8>,
    /// Bytes of the file that `--trailing skip` leaves out of the digest and the default does not.
    pub unhashed: u64,
    /// Things that a match does not cover.
    pub warnings: Vec<String>,
}

impl Report {
    /// One word for the whole file. A match needs every PKCS #7 entry to match: an entry that cannot be compared
    /// is never made up for by another one.
    pub fn result(&self) -> &'static str {
        let has = |o: &str| self.entries.iter().any(|e| e.outcome == o);
        if has("mismatch") {
            "mismatch"
        } else if self.entries.is_empty() {
            "unsigned"
        } else if has("unsupported-algorithm") {
            "unsupported-algorithm"
        } else if has("no-digest-found") {
            "no-digest-found"
        } else if self.unhashed > 0 {
            "partial-match"
        } else {
            "match"
        }
    }

    /// 0 for a match, 3 for any mismatch, 4 when the file could not be compared as a whole.
    pub fn exit_code(&self) -> u8 {
        match self.result() {
            "match" => 0,
            "mismatch" => 3,
            _ => 4,
        }
    }
}

fn warnings(img: &Image<'_>) -> Vec<String> {
    let mut w = Vec::new();
    let Some(t) = img.certificates() else {
        return w;
    };
    if !t.is_at_end_of(img.bytes().len()) {
        w.push("the certificate table is not at the end of the file".to_string());
    }
    let pkcs = t.entries().iter().filter(|e| e.is_pkcs_signed_data());
    let signed = pkcs.clone().count();
    if signed > 1 {
        w.push(format!("{signed} PKCS #7 entries: all of them must match"));
    }
    if t.len() > signed {
        w.push(format!(
            "{} certificate table entries are not PKCS #7 and are neither hashed nor compared",
            t.len() - signed
        ));
    }
    if pkcs
        .filter_map(|e| e.blob().get(ber::element_len(e.blob())?..))
        .any(|rest| rest.iter().any(|&b| b != 0))
    {
        w.push("a signature blob has non-zero bytes after its DER element".to_string());
    }
    w
}

fn hashed_len(img: &Image<'_>, t: Trailing) -> Result<u64, String> {
    let ranges = img.hash_ranges(t).map_err(|e| format!("{e:?}"))?;
    Ok(ranges.iter().map(|r| r.range.end - r.range.start).sum())
}

fn sha256_of(img: &Image<'_>, t: Trailing) -> Result<Vec<u8>, String> {
    let mut h = Sha256::new();
    img.digest_update(t, |c| h.update(c))
        .map_err(|e| format!("{e:?}"))?;
    Ok(h.finish().to_vec())
}

fn sha1_of(img: &Image<'_>, t: Trailing) -> Result<Vec<u8>, String> {
    let mut h = Sha1::new();
    img.digest_update(t, |c| h.update(c))
        .map_err(|e| format!("{e:?}"))?;
    Ok(h.finish())
}

fn sha512_of(img: &Image<'_>, t: Trailing, mut h: Sha512) -> Result<Vec<u8>, String> {
    img.digest_update(t, |c| h.update(c))
        .map_err(|e| format!("{e:?}"))?;
    Ok(h.finish())
}

pub fn run(img: &Image<'_>, trailing: Trailing) -> Result<Report, String> {
    let sha256 = sha256_of(img, trailing)?;
    // The others are computed once each, and only when an entry names them.
    let (mut sha1, mut sha384, mut sha512) = (None, None, None);
    let mut entries = Vec::new();
    if let Some(t) = img.certificates() {
        for e in t.entries().iter().filter(|e| e.is_pkcs_signed_data()) {
            let mut r = Entry {
                entry_offset: e.entry_offset(),
                algorithm: None,
                signed: None,
                computed: None,
                outcome: "no-digest-found",
            };
            if let Some((oid, signed)) = ber::signed_digest(e.blob()) {
                // Only a digest of a possible size is kept, so a huge OCTET STRING is never echoed.
                let want = [
                    (OID_SHA1, 20),
                    (OID_SHA256, 32),
                    (OID_SHA384, 48),
                    (OID_SHA512, 64),
                ]
                .iter()
                .find(|a| a.0 == oid)
                .map(|a| a.1);
                if want.map_or(signed.len() > 64, |n| signed.len() != n) {
                    entries.push(r);
                    continue;
                }
                r.signed = Some(signed);
                if oid == OID_SHA256 {
                    r.algorithm = Some("sha256");
                    r.computed = Some(sha256.clone());
                } else if oid == OID_SHA1 {
                    r.algorithm = Some("sha1");
                    if sha1.is_none() {
                        sha1 = Some(sha1_of(img, trailing)?);
                    }
                    r.computed.clone_from(&sha1);
                } else if oid == OID_SHA384 {
                    r.algorithm = Some("sha384");
                    if sha384.is_none() {
                        sha384 = Some(sha512_of(img, trailing, Sha512::new_384())?);
                    }
                    r.computed.clone_from(&sha384);
                } else if oid == OID_SHA512 {
                    r.algorithm = Some("sha512");
                    if sha512.is_none() {
                        sha512 = Some(sha512_of(img, trailing, Sha512::new())?);
                    }
                    r.computed.clone_from(&sha512);
                } else {
                    r.outcome = "unsupported-algorithm";
                }
                if let Some(c) = &r.computed {
                    r.outcome = if Some(c) == r.signed.as_ref() {
                        "match"
                    } else {
                        "mismatch"
                    };
                }
            }
            entries.push(r);
        }
    }
    let unhashed = hashed_len(img, Trailing::Hash)?.saturating_sub(hashed_len(img, trailing)?);
    Ok(Report {
        entries,
        trailing,
        sha256,
        unhashed,
        warnings: warnings(img),
    })
}

pub fn json(r: &Report) -> J {
    J::Obj(vec![
        ("notice", J::s(NOTICE)),
        ("signature_verified", J::Bool(false)),
        (
            "trailing",
            J::s(if r.trailing == Trailing::Hash {
                "hash"
            } else {
                "skip"
            }),
        ),
        ("computed_sha256", J::s(hex(&r.sha256))),
        (
            "signature_entries",
            J::Arr(
                r.entries
                    .iter()
                    .map(|e| {
                        J::Obj(vec![
                            ("entry_offset", J::Num(e.entry_offset)),
                            ("algorithm", J::opt_s(e.algorithm)),
                            (
                                "signed_digest",
                                e.signed.as_deref().map_or(J::Null, |d| J::s(hex(d))),
                            ),
                            (
                                "computed_digest",
                                e.computed.as_deref().map_or(J::Null, |d| J::s(hex(d))),
                            ),
                            ("outcome", J::s(e.outcome)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("unhashed_bytes", J::Num(r.unhashed)),
        (
            "warnings",
            J::Arr(r.warnings.iter().map(|w| J::s(w.as_str())).collect()),
        ),
        ("result", J::s(r.result())),
        ("exit_code", J::Num(u64::from(r.exit_code()))),
    ])
}

pub fn text(r: &Report) -> String {
    let mut o = format!("computed sha256 {}\n", hex(&r.sha256));
    if r.entries.is_empty() {
        o.push_str("no PKCS #7 signature entry: nothing to compare against\n");
    }
    for e in &r.entries {
        o.push_str(&format!(
            "entry at {:#x}: {} signed {} computed {} -> {}\n",
            e.entry_offset,
            e.algorithm.unwrap_or("(algorithm unknown or unsupported)"),
            e.signed.as_deref().map_or("-".into(), hex),
            e.computed.as_deref().map_or("-".into(), hex),
            e.outcome.to_uppercase()
        ));
    }
    if r.unhashed > 0 {
        o.push_str(&format!(
            "{} bytes are left out of the digest by --trailing skip\n",
            r.unhashed
        ));
    }
    for w in &r.warnings {
        o.push_str(&format!("warning: {w}\n"));
    }
    o.push_str(&format!("result: {}\n", r.result().to_uppercase()));
    o.push_str(&format!("{NOTICE}\n"));
    o
}
