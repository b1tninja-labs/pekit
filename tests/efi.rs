//! Tests for the EFI rows of `ROADMAP.md`. Images are hand-built from `docs/sources.md`
//! (P5, P11); none is from a real file.

use pekit::Limits;
use pekit::header::Headers;

/// A minimal PE32+ image with the given Machine and Subsystem (P3, P9 offsets).
fn image(machine: u16, subsystem: u16) -> Vec<u8> {
    let lfanew = 0x40usize;
    let opt_at = lfanew + 24;
    let mut v = vec![0u8; opt_at + 112];
    v[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    v[lfanew..lfanew + 4].copy_from_slice(b"PE\0\0");
    v[lfanew + 4..lfanew + 6].copy_from_slice(&machine.to_le_bytes());
    v[lfanew + 20..lfanew + 22].copy_from_slice(&112u16.to_le_bytes());
    v[opt_at..opt_at + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    v[opt_at + 32..opt_at + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    v[opt_at + 36..opt_at + 40].copy_from_slice(&0x200u32.to_le_bytes());
    v[opt_at + 68..opt_at + 70].copy_from_slice(&subsystem.to_le_bytes());
    v
}

#[test]
fn subsystems_10_to_13_are_efi() {
    for sub in 0..=20u16 {
        let h = Headers::parse(&image(0x8664, sub), &Limits::default()).unwrap();
        assert_eq!(h.is_efi(), (10..=13).contains(&sub), "subsystem {sub}");
    }
    let h = Headers::parse(&image(0x8664, 0xFFFF), &Limits::default()).unwrap();
    assert!(!h.is_efi());
}

#[test]
fn machine_names_for_efi_values() {
    let efi = [
        (0x14c, "I386"),
        (0x8664, "AMD64"),
        (0x1c0, "ARM"),
        (0x1c4, "ARMNT"),
        (0xaa64, "ARM64"),
        (0xebc, "EBC"),
        (0x5032, "RISCV32"),
        (0x5064, "RISCV64"),
        (0x5128, "RISCV128"),
        (0x6232, "LOONGARCH32"),
        (0x6264, "LOONGARCH64"),
    ];
    for (m, n) in efi {
        let h = Headers::parse(&image(m, 10), &Limits::default()).unwrap();
        assert!(h.is_efi());
        assert_eq!(h.machine(), m);
        assert_eq!(h.machine_name(), Some(n));
    }
}

#[test]
#[ignore = "efi.real-image: not built (ROADMAP.md)"]
fn a_real_efi_application_reads() {
    unimplemented!("efi.real-image");
}
