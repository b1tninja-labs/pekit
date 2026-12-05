//! Read-only, sans-I/O PE/COFF reader: headers, sections, the certificate table and the Authenticode image digest, for .efi applications and Windows binaries
//!
//! The caller supplies the whole image as a byte slice. Every offset and length read from the
//! file is checked against the slice and a cap in [`Limits`] before it sizes an allocation or a
//! loop. Facts come from `docs/sources.md` (`P*` for the PE format page, `A*` for the
//! Authenticode document).
#![no_std]

extern crate alloc;

pub mod bytes;
pub mod cert;
pub mod digest;
pub mod error;
pub mod header;
pub mod image;
pub mod limits;
pub mod section;

pub use error::{Error, Result};
pub use image::Image;
pub use limits::Limits;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "pekit");
    }
}
