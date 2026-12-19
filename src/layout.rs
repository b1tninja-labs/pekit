//! The layout of an image that is not held in memory: the digest ranges and the certificate table of a file of which
//! the caller keeps only the head and the table.
//!
//! [`Image`](crate::Image) borrows the whole file. A caller that streams a very large file reads the headers and the
//! section table (the head) and the certificate table by offset, passes them with the file's length to
//! [`Layout::parse`], and then reads each range of [`Layout::hash_ranges`] itself. The checks are the ones of
//! `Image::parse`, and the ranges are the ones of `Image::hash_ranges` (the same code), so the two give the same
//! digest input for the same file. The crate still does no I/O and names no hash algorithm.

use alloc::vec::Vec;

use crate::cert::CertificateTable;
use crate::digest::{HashRange, Trailing, ranges};
use crate::error::{Error, Result};
use crate::header::Headers;
use crate::image::cross_check;
use crate::limits::Limits;
use crate::section::SectionTable;

/// The parsed structure of a file whose bytes are not all in memory.
#[derive(Debug, Clone)]
pub struct Layout<'a> {
    file_len: u64,
    headers: Headers,
    sections: SectionTable,
    certificates: Option<CertificateTable<'a>>,
}

impl<'a> Layout<'a> {
    /// Parse and cross-check a file of `file_len` bytes from its `head` (the first bytes of the file: everything up to
    /// `SizeOfHeaders` and the section table) and the certificate table's bytes.
    ///
    /// `table` is exactly the bytes the certificate directory entry names (`Headers::certificate_directory`: file
    /// offset and size), or empty when the entry is absent or its size is 0. A caller reads it only after checking the
    /// directory size against `Limits::max_certificate_table`; this function checks it again.
    ///
    /// # Errors
    /// The errors of [`Headers::parse`], [`SectionTable::parse`] and [`CertificateTable::parse_window`]
    /// (the checks of `Image::parse`); [`Error::Truncated`] when `head` is longer than the file, does not hold
    /// `SizeOfHeaders` bytes, when a section's raw data or the certificate table leaves the file, or when `table` is not
    /// the length the directory names.
    pub fn parse(head: &[u8], file_len: u64, table: &'a [u8], limits: &Limits) -> Result<Self> {
        if head.len() as u64 > file_len {
            return Err(Error::Truncated);
        }
        let mut headers = Headers::parse(head, limits)?;
        let sections = SectionTable::parse(
            head,
            headers.section_table_offset(),
            headers.number_of_sections(),
            limits,
        )?;
        let forbidden = cross_check(&mut headers, &sections, head.len() as u64, file_len)?;
        let certificates = match headers.certificate_directory() {
            Some(d) if d.size != 0 => {
                if u64::from(d.virtual_address) + u64::from(d.size) > file_len {
                    return Err(Error::Truncated);
                }
                CertificateTable::parse_window(table, d.virtual_address, d.size, limits)?
            }
            _ => None,
        };
        if let Some(t) = &certificates {
            t.check_placement(&forbidden)?;
        }
        Ok(Self {
            file_len,
            headers,
            sections,
            certificates,
        })
    }

    /// The parsed headers.
    #[must_use]
    pub fn headers(&self) -> &Headers {
        &self.headers
    }

    /// The parsed section table.
    #[must_use]
    pub fn sections(&self) -> &SectionTable {
        &self.sections
    }

    /// The certificate table, when the file has one.
    #[must_use]
    pub fn certificates(&self) -> Option<&CertificateTable<'a>> {
        self.certificates.as_ref()
    }

    /// The length of the whole file, as the caller gave it.
    #[must_use]
    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    /// The byte ranges the Authenticode digest covers: the same list `Image::hash_ranges` gives for the whole file.
    ///
    /// # Errors
    /// The errors of `Image::hash_ranges`.
    pub fn hash_ranges(&self, trailing: Trailing) -> Result<Vec<HashRange>> {
        ranges(
            &self.headers,
            &self.sections,
            self.certificates.as_ref(),
            self.file_len,
            trailing,
        )
    }
}
