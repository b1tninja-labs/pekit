//! Read-only, sans-I/O PE/COFF reader: headers, sections, the certificate table and the Authenticode image digest, for .efi applications and Windows binaries

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "coffkit");
    }
}
