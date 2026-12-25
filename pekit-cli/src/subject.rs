//! What `inspect` and `digest` need from a file, whether it is held in memory (`pekit::Image`) or read by offset
//! (`stream::Streamed`), so one report is written for both.

use pekit::Image;
use pekit::cert::CertificateTable;
use pekit::digest::{HashRange, Trailing};
use pekit::header::Headers;
use pekit::section::SectionTable;

/// A parsed PE file the commands can report on and hash.
pub trait Subject {
    /// The parsed headers.
    fn headers(&self) -> &Headers;
    /// The parsed section table.
    fn sections(&self) -> &SectionTable;
    /// The certificate table, when there is one.
    fn certificates(&self) -> Option<&CertificateTable<'_>>;
    /// The length of the whole file.
    fn file_len(&self) -> u64;
    /// The ranges the Authenticode digest covers.
    fn hash_ranges(&self, trailing: Trailing) -> Result<Vec<HashRange>, String>;
    /// Pass the digest input to `update` in order and return the number of bytes passed.
    fn digest_update(
        &self,
        trailing: Trailing,
        update: &mut dyn FnMut(&[u8]),
    ) -> Result<u64, String>;
}

impl Subject for Image<'_> {
    fn headers(&self) -> &Headers {
        Image::headers(self)
    }
    fn sections(&self) -> &SectionTable {
        Image::sections(self)
    }
    fn certificates(&self) -> Option<&CertificateTable<'_>> {
        Image::certificates(self)
    }
    fn file_len(&self) -> u64 {
        self.bytes().len() as u64
    }
    fn hash_ranges(&self, trailing: Trailing) -> Result<Vec<HashRange>, String> {
        Image::hash_ranges(self, trailing).map_err(|e| format!("{e:?}"))
    }
    fn digest_update(
        &self,
        trailing: Trailing,
        update: &mut dyn FnMut(&[u8]),
    ) -> Result<u64, String> {
        Image::digest_update(self, trailing, update).map_err(|e| format!("{e:?}"))
    }
}
