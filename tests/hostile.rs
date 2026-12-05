//! Stubs for the hostile-input rows of `ROADMAP.md`. Each is `#[ignore]`d until its row is built;
//! fill them in, never delete them. Images are hand-built from `docs/sources.md`, none is from a real file.

#[test]
#[ignore = "hostile.alloc: not built (ROADMAP.md)"]
fn crafted_counts_and_lengths_error_without_allocating() {
    unimplemented!("hostile.alloc");
}

#[test]
#[ignore = "hostile.truncate: not built (ROADMAP.md)"]
fn truncation_and_bitflip_sweep_never_panics() {
    unimplemented!("hostile.truncate");
}

#[test]
#[ignore = "hostile.cert-loop: not built (ROADMAP.md)"]
fn degenerate_certificate_lengths_terminate() {
    unimplemented!("hostile.cert-loop");
}
