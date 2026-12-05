//! Stubs for the Authenticode image digest rows of `ROADMAP.md`. Each is `#[ignore]`d until its row is built;
//! fill them in, never delete them. Images are hand-built from `docs/sources.md`, none is from a real file.

#[test]
#[ignore = "digest.ranges: not built (ROADMAP.md)"]
fn ranges_for_a_minimal_image_by_hand() {
    unimplemented!("digest.ranges");
}

#[test]
#[ignore = "digest.exclusions: not built (ROADMAP.md)"]
fn checksum_change_keeps_the_digest() {
    unimplemented!("digest.exclusions");
}

#[test]
#[ignore = "digest.exclusions: not built (ROADMAP.md)"]
fn certificate_entry_and_table_change_keeps_the_digest() {
    unimplemented!("digest.exclusions");
}

#[test]
#[ignore = "digest.exclusions: not built (ROADMAP.md)"]
fn any_other_header_byte_changes_the_digest() {
    unimplemented!("digest.exclusions");
}

#[test]
#[ignore = "digest.sections: not built (ROADMAP.md)"]
fn sections_are_hashed_in_file_offset_order() {
    unimplemented!("digest.sections");
}

#[test]
#[ignore = "digest.sections: not built (ROADMAP.md)"]
fn a_zero_raw_size_section_is_skipped() {
    unimplemented!("digest.sections");
}

#[test]
#[ignore = "digest.overlap: not built (ROADMAP.md)"]
fn overlapping_raw_ranges_are_refused() {
    unimplemented!("digest.overlap");
}

#[test]
#[ignore = "digest.trailing: not built (ROADMAP.md)"]
fn trailing_data_follows_the_recorded_policy() {
    unimplemented!("digest.trailing");
}

#[test]
#[ignore = "digest.stream: not built (ROADMAP.md)"]
fn update_receives_the_ranges_in_order_in_bounded_chunks() {
    unimplemented!("digest.stream");
}

#[test]
#[ignore = "digest.stream: not built (ROADMAP.md)"]
fn total_length_equals_the_range_sum() {
    unimplemented!("digest.stream");
}

#[test]
#[ignore = "digest.unsigned: not built (ROADMAP.md)"]
fn unsigned_image_digest_is_over_all_non_excluded_bytes() {
    unimplemented!("digest.unsigned");
}

#[test]
#[ignore = "digest.vector: not built (ROADMAP.md)"]
fn real_signed_binaries_match_their_signed_digest() {
    unimplemented!("digest.vector");
}
