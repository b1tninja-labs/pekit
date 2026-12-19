//! One parsed image: headers, section table and certificate table, checked against each other.

use alloc::vec::Vec;
use core::ops::Range;

use crate::cert::CertificateTable;
use crate::error::{Error, Result};
use crate::header::{Headers, Violation};
use crate::limits::Limits;
use crate::section::SectionTable;

/// A PE image borrowed from the caller's buffer. For a file that is not held in memory see [`crate::layout::Layout`].
///
/// `parse` reads the headers, the section table and the certificate table, then checks the
/// cross-structure rules: the whole header span must lie inside the buffer, no non-empty section
/// raw range may overlap the headers or another section (`digest.overlap`, this crate's choice,
/// neither document states it), and the certificate table must not overlap the headers or any
/// section's raw data (`cert.placement`).
#[derive(Debug, Clone)]
pub struct Image<'a> {
    pub(crate) buf: &'a [u8],
    pub(crate) limits: Limits,
    headers: Headers,
    sections: SectionTable,
    certificates: Option<CertificateTable<'a>>,
}

/// The cross-structure checks of [`Image::parse`], for a file of `file_len` bytes of which the first `head_len` are in
/// memory (`head_len == file_len` for an image). Returns the ranges the certificate table must not overlap.
pub(crate) fn cross_check(
    headers: &mut Headers,
    sections: &SectionTable,
    head_len: u64,
    file_len: u64,
) -> Result<Vec<Range<u64>>> {
    let header_span = 0..u64::from(headers.size_of_headers());
    if header_span.end > head_len {
        return Err(Error::Truncated);
    }
    let mut forbidden: Vec<Range<u64>> = Vec::with_capacity(sections.len() + 1);
    forbidden.push(header_span.clone());
    let mut inside_headers = false;
    for s in sections.sections() {
        if s.has_raw_data() {
            let r = s.checked_raw_range_in(file_len)?;
            inside_headers |= r.start < header_span.end;
            forbidden.push(r);
        }
    }
    // Both happen in files Windows accepts as signed (docs/sources.md), so they are reported, not refused.
    if inside_headers {
        headers.report(Violation::SectionOverlapsHeaders);
    }
    if sections.raw_overlap() {
        headers.report(Violation::SectionsOverlap);
    }
    Ok(forbidden)
}

impl<'a> Image<'a> {
    /// Parse and cross-check `buf`.
    ///
    /// # Errors
    /// Any error of [`Headers::parse`], [`SectionTable::parse`] or
    /// [`CertificateTable::parse`]; [`Error::Truncated`] when `SizeOfHeaders` leaves the buffer;
    /// [`Error::Invalid`] when the certificate table overlaps the headers or a section's raw data. Section raw
    /// ranges that overlap the headers or each other are reported in [`Headers::violations`], not refused.
    pub fn parse(buf: &'a [u8], limits: &Limits) -> Result<Self> {
        let mut headers = Headers::parse(buf, limits)?;
        let sections = SectionTable::parse(
            buf,
            headers.section_table_offset(),
            headers.number_of_sections(),
            limits,
        )?;
        let forbidden = cross_check(&mut headers, &sections, buf.len() as u64, buf.len() as u64)?;
        let certificates = match headers.certificate_directory() {
            Some(d) => CertificateTable::parse(buf, d.virtual_address, d.size, limits)?,
            None => None,
        };
        if let Some(t) = &certificates {
            t.check_placement(&forbidden)?;
        }
        Ok(Self {
            buf,
            limits: *limits,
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

    /// The certificate table, when the image has one.
    #[must_use]
    pub fn certificates(&self) -> Option<&CertificateTable<'a>> {
        self.certificates.as_ref()
    }

    /// The whole image as the caller gave it.
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.buf
    }
}
