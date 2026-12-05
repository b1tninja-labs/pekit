//! `pekit <file>`: print a PE file's headers, sections, certificate table and Authenticode SHA-256 as JSON.
//!
//! The library is sans-I/O; this binary does the I/O (it reads the whole file) and supplies SHA-256 (`sha256.rs`,
//! dependency-free). It extracts and hashes; it never verifies the signature (pekit's invariant 3).

mod sha256;

use std::fmt::Write;
use std::process::ExitCode;

use pekit::digest::Trailing;
use pekit::{Image, Limits};

fn esc(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => write!(o, "\\u{:04x}", c as u32).unwrap(),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn opt(s: Option<&str>) -> String {
    s.map_or_else(|| "null".into(), esc)
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

fn describe(buf: &[u8]) -> Result<String, String> {
    let img = Image::parse(buf, &Limits::default()).map_err(|e| format!("{e:?}"))?;
    let h = img.headers();
    let mut o = String::from("{\n");
    writeln!(
        o,
        "  \"machine\": {}, \"machine_name\": {},",
        h.machine(),
        opt(h.machine_name())
    )
    .unwrap();
    writeln!(
        o,
        "  \"pe32_plus\": {}, \"image_base\": {},",
        h.is_pe32_plus(),
        h.image_base()
    )
    .unwrap();
    writeln!(
        o,
        "  \"subsystem\": {}, \"subsystem_name\": {}, \"is_efi\": {},",
        h.subsystem(),
        opt(h.subsystem_name()),
        h.is_efi()
    )
    .unwrap();
    writeln!(
        o,
        "  \"characteristics\": {}, \"dll_characteristics\": {},",
        h.characteristics(),
        h.dll_characteristics()
    )
    .unwrap();
    writeln!(
        o,
        "  \"section_alignment\": {}, \"file_alignment\": {}, \"size_of_image\": {}, \"size_of_headers\": {}, \"checksum\": {},",
        h.section_alignment(), h.file_alignment(), h.size_of_image(), h.size_of_headers(), h.checksum()
    )
    .unwrap();
    let v: Vec<String> = h
        .violations()
        .iter()
        .map(|x| esc(&format!("{x:?}")))
        .collect();
    writeln!(o, "  \"violations\": [{}],", v.join(", ")).unwrap();
    o.push_str("  \"sections\": [\n");
    let secs: Vec<String> = img
        .sections()
        .sections()
        .iter()
        .map(|s| {
            format!(
                "    {{\"name\": {}, \"virtual_size\": {}, \"virtual_address\": {}, \"size_of_raw_data\": {}, \"pointer_to_raw_data\": {}, \"characteristics\": {}}}",
                esc(&String::from_utf8_lossy(s.name_bytes())),
                s.virtual_size, s.virtual_address, s.size_of_raw_data, s.pointer_to_raw_data, s.characteristics
            )
        })
        .collect();
    o.push_str(&secs.join(",\n"));
    o.push_str("\n  ],\n");
    let certs: Vec<String> = img.certificates().map_or_else(Vec::new, |t| {
        t.entries()
            .iter()
            .map(|e| {
                format!(
                    "    {{\"offset\": {}, \"length\": {}, \"revision\": {}, \"type\": {}, \"pkcs_signed_data\": {}, \"blob_bytes\": {}}}",
                    e.entry_offset(), e.length(), e.revision(), e.certificate_type(), e.is_pkcs_signed_data(), e.blob().len()
                )
            })
            .collect()
    });
    writeln!(
        o,
        "  \"certificates\": [{}{}],",
        if certs.is_empty() { "" } else { "\n" },
        certs.join(",\n")
    )
    .unwrap();
    let mut sha = sha256::Sha256::new();
    let digest = match img.digest_update(Trailing::Hash, |c| sha.update(c)) {
        Ok(n) => format!(
            "{{\"algorithm\": \"sha256\", \"trailing\": \"hash\", \"bytes\": {n}, \"value\": \"{}\"}}",
            hex(&sha.finish())
        ),
        Err(e) => format!("{{\"error\": {}}}", esc(&format!("{e:?}"))),
    };
    writeln!(o, "  \"authenticode_digest\": {digest}").unwrap();
    o.push('}');
    Ok(o)
}

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: pekit <file.exe|file.efi>");
        return ExitCode::from(2);
    };
    let buf = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("pekit: {path}: {e}");
            return ExitCode::from(1);
        }
    };
    match describe(&buf) {
        Ok(j) => {
            println!("{j}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("pekit: {path}: {e}");
            ExitCode::from(1)
        }
    }
}
