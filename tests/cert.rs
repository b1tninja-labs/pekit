//! Stubs for the attribute certificate table rows of `ROADMAP.md`. Each is `#[ignore]`d until its row is built;
//! fill them in, never delete them. Images are hand-built from `docs/sources.md`, none is from a real file.

#[test]
#[ignore = "cert.locate: not built (ROADMAP.md)"]
fn address_is_a_file_offset() {
    unimplemented!("cert.locate");
}

#[test]
#[ignore = "cert.locate: not built (ROADMAP.md)"]
fn size_zero_is_no_table() {
    unimplemented!("cert.locate");
}

#[test]
#[ignore = "cert.locate: not built (ROADMAP.md)"]
fn table_past_the_buffer_is_refused() {
    unimplemented!("cert.locate");
}

#[test]
#[ignore = "cert.walk: not built (ROADMAP.md)"]
fn two_entries_walk_to_the_directory_size() {
    unimplemented!("cert.walk");
}

#[test]
#[ignore = "cert.walk: not built (ROADMAP.md)"]
fn sum_mismatch_is_corrupt() {
    unimplemented!("cert.walk");
}

#[test]
#[ignore = "cert.walk: not built (ROADMAP.md)"]
fn length_below_eight_is_refused() {
    unimplemented!("cert.walk");
}

#[test]
#[ignore = "cert.walk: not built (ROADMAP.md)"]
fn padding_rounds_to_eight() {
    unimplemented!("cert.walk");
}

#[test]
#[ignore = "cert.blob: not built (ROADMAP.md)"]
fn blob_is_the_bytes_after_the_eight_byte_header() {
    unimplemented!("cert.blob");
}

#[test]
#[ignore = "cert.blob: not built (ROADMAP.md)"]
fn type_2_is_flagged_pkcs_signed_data() {
    unimplemented!("cert.blob");
}

#[test]
#[ignore = "cert.blob: not built (ROADMAP.md)"]
fn unknown_type_and_revision_are_kept_raw() {
    unimplemented!("cert.blob");
}

#[test]
#[ignore = "cert.placement: not built (ROADMAP.md)"]
fn table_overlapping_the_headers_is_refused() {
    unimplemented!("cert.placement");
}

#[test]
#[ignore = "cert.placement: not built (ROADMAP.md)"]
fn table_inside_a_section_is_refused() {
    unimplemented!("cert.placement");
}

#[test]
#[ignore = "cert.placement: not built (ROADMAP.md)"]
fn table_before_trailing_data_is_accepted() {
    unimplemented!("cert.placement");
}
