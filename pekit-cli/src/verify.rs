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
}

impl Report {
    /// 0 when some entry matches and none mismatches, 3 on any mismatch, 4 when nothing could be compared.
    pub fn exit_code(&self) -> u8 {
        if self.entries.iter().any(|e| e.outcome == "mismatch") {
            3
        } else if self.entries.iter().any(|e| e.outcome == "match") {
            0
        } else {
            4
        }
    }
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
    Ok(Report {
        entries,
        trailing,
        sha256,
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
    o.push_str(&format!("{NOTICE}\n"));
    o
}
