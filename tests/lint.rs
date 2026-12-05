//! Stubs for the lint rows of `ROADMAP.md`. Each is `#[ignore]`d until its row is built;
//! fill them in, never delete them. Images are hand-built from `docs/sources.md`, none is from a real file.

#[test]
#[ignore = "cert.no-pkcs7: not built (ROADMAP.md)"]
fn core_does_not_parse_pkcs7_and_has_no_dependencies() {
    unimplemented!("cert.no-pkcs7");
}

#[test]
#[ignore = "hostile.noio: not built (ROADMAP.md)"]
fn core_has_no_io_and_no_unsafe() {
    unimplemented!("hostile.noio");
}
