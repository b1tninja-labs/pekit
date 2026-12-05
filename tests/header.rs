//! Stubs for the dos, PE signature, COFF header and optional header rows of `ROADMAP.md`. Each is `#[ignore]`d until its row is built;
//! fill them in, never delete them. Images are hand-built from `docs/sources.md`, none is from a real file.

#[test]
#[ignore = "dos.lfanew: not built (ROADMAP.md)"]
fn dos_pointer_is_read_from_0x3c() {
    unimplemented!("dos.lfanew");
}

#[test]
#[ignore = "dos.lfanew: not built (ROADMAP.md)"]
fn pointer_past_the_buffer_is_refused() {
    unimplemented!("dos.lfanew");
}

#[test]
#[ignore = "dos.lfanew: not built (ROADMAP.md)"]
fn mz_check_is_a_recorded_crate_choice() {
    unimplemented!("dos.lfanew");
}

#[test]
#[ignore = "pe.signature: not built (ROADMAP.md)"]
fn wrong_signature_is_refused() {
    unimplemented!("pe.signature");
}

#[test]
#[ignore = "coff.header: not built (ROADMAP.md)"]
fn coff_fields_at_spec_offsets() {
    unimplemented!("coff.header");
}

#[test]
#[ignore = "coff.header: not built (ROADMAP.md)"]
fn machine_names_for_known_values_and_raw_for_unknown() {
    unimplemented!("coff.header");
}

#[test]
#[ignore = "coff.sections-cap: not built (ROADMAP.md)"]
fn more_than_the_section_cap_is_refused() {
    unimplemented!("coff.sections-cap");
}

#[test]
#[ignore = "opt.layout: not built (ROADMAP.md)"]
fn pe32_fields_at_spec_offsets() {
    unimplemented!("opt.layout");
}

#[test]
#[ignore = "opt.layout: not built (ROADMAP.md)"]
fn pe32plus_fields_at_spec_offsets() {
    unimplemented!("opt.layout");
}

#[test]
#[ignore = "opt.layout: not built (ROADMAP.md)"]
fn unknown_magic_is_unsupported() {
    unimplemented!("opt.layout");
}

#[test]
#[ignore = "opt.size: not built (ROADMAP.md)"]
fn optional_header_shorter_than_the_fixed_part_is_refused() {
    unimplemented!("opt.size");
}

#[test]
#[ignore = "opt.size: not built (ROADMAP.md)"]
fn directory_count_beyond_the_optional_header_is_clamped() {
    unimplemented!("opt.size");
}

#[test]
#[ignore = "opt.alignment: not built (ROADMAP.md)"]
fn file_alignment_out_of_range_is_refused() {
    unimplemented!("opt.alignment");
}

#[test]
#[ignore = "opt.alignment: not built (ROADMAP.md)"]
fn soft_violations_are_reported_not_fatal() {
    unimplemented!("opt.alignment");
}

#[test]
#[ignore = "opt.subsystem: not built (ROADMAP.md)"]
fn subsystem_names_from_the_page() {
    unimplemented!("opt.subsystem");
}
