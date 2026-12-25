//! One parsed image: headers, section table and certificate table, checked against each other.

use alloc::vec::Vec;
use core::ops::Range;

use crate::cert::CertificateTable;
use crate::debug::{DEBUG_DIRECTORY_INDEX, DEBUG_ENTRY_SIZE, DebugDirectory};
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
/// section's raw data (`cert.placement`). A certificate directory entry that is stale (outside the file,
/// not walkable, or overlapping the image) is reported as a [`Violation`] and the image has no table
/// (`cert.stale`).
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

/// The certificate table the directory entry leads to, or `None` with a [`Violation`] when the entry is stale
/// (`cert.stale`): its range leaves the `file_len`-byte file, the bytes do not walk, or the table overlaps
/// `forbidden`. A cap is an error. `parse` is given the entry's file offset and size, and is called only for a range
/// inside the file and within the cap. [`Image`] and [`crate::layout::Layout`] share it, so the two agree.
pub(crate) fn certificate_table<'t>(
    headers: &mut Headers,
    forbidden: &[Range<u64>],
    file_len: u64,
    limits: &Limits,
    parse: impl FnOnce(u32, u32) -> Result<Option<CertificateTable<'t>>>,
) -> Result<Option<CertificateTable<'t>>> {
    let Some(d) = headers.certificate_directory().filter(|d| d.size != 0) else {
        return Ok(None);
    };
    if d.size > limits.max_certificate_table {
        return Err(Error::Limit("certificate table size"));
    }
    if u64::from(d.virtual_address) + u64::from(d.size) > file_len {
        headers.report(Violation::CertificateTableOutOfRange);
        return Ok(None);
    }
    match parse(d.virtual_address, d.size) {
        Ok(Some(t)) if t.check_placement(forbidden).is_err() => {
            headers.report(Violation::CertificateTableOverlapsImage);
            Ok(None)
        }
        Err(Error::Invalid(_)) => {
            headers.report(Violation::CertificateTableMalformed);
            Ok(None)
        }
        other => other,
    }
}

impl<'a> Image<'a> {
    /// Parse and cross-check `buf`.
    ///
    /// # Errors
    /// Any error of [`Headers::parse`], [`SectionTable::parse`] or
    /// [`CertificateTable::parse`]; [`Error::Truncated`] when `SizeOfHeaders` leaves the buffer;
    /// [`Error::Limit`] when the certificate table exceeds a cap. A stale certificate directory entry and section raw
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
        let certificates = certificate_table(
            &mut headers,
            &forbidden,
            buf.len() as u64,
            limits,
            |at, size| CertificateTable::parse(buf, at, size, limits),
        )?;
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

    /// The file offset of the `len` bytes at `rva`, through the section table; `None` when the RVA
    /// is in no section or the range leaves the section or the file
    /// ([`SectionTable::rva_to_file_offset`]).
    #[must_use]
    pub fn rva_to_file_offset(&self, rva: u32, len: u32) -> Option<u64> {
        self.sections.rva_to_file_offset(rva, len, self.buf.len())
    }

    /// The debug directory (data directory 6), or `Ok(None)` when there is none to read: the image
    /// has no such entry, its size is zero, fewer than 28 bytes (no whole entry), or its address
    /// cannot be mapped to file bytes.
    ///
    /// The entry's address is an RVA, mapped to the file through the section table (P25). The page
    /// allows a debug directory in no section (P25), and this crate does not guess where such a
    /// directory is in the file: an RVA in no section, a range crossing a section's file-backed end
    /// or one leaving the file is `Ok(None)`. The raw entry stays available from
    /// [`Headers::directory`](crate::header::Headers::directory).
    ///
    /// # Errors
    /// [`Error::Limit`] when the entry count exceeds `Limits::max_debug_entries`, checked before
    /// any mapping or read.
    pub fn debug_directory(&self) -> Result<Option<DebugDirectory<'a>>> {
        let Some(d) = self.headers.directory(DEBUG_DIRECTORY_INDEX) else {
            return Ok(None);
        };
        let count = u64::from(d.size) / DEBUG_ENTRY_SIZE;
        if count == 0 {
            return Ok(None);
        }
        if count > u64::from(self.limits.max_debug_entries) {
            return Err(Error::Limit("debug directory entries above the cap"));
        }
        let Some(off) = u32::try_from(count * DEBUG_ENTRY_SIZE)
            .ok()
            .and_then(|len| self.rva_to_file_offset(d.virtual_address, len))
        else {
            return Ok(None);
        };
        DebugDirectory::parse(self.buf, off, d.size, self.limits.max_debug_entries).map(Some)
    }

    /// The whole image as the caller gave it.
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.buf
    }
}
