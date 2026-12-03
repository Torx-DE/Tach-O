//! Tach-O library core: Mach-O parsing, symbol binding, bundle handling,
//! dependency analysis, segment mapping and the Landlock sandbox. See
//! `src/main.rs` for the `tacho` CLI.

pub mod bundle;
pub mod installer;
pub mod macho;
pub mod plist;
pub mod sandbox;
pub mod scan;

/// Parse a raw 64-bit Mach-O slice (test/programmatic helper).
pub fn parse_slice_for_tests(
    data: &[u8],
    path: &str,
) -> macho::Image {
    macho::parse_slice(data, path).expect("fixture must be a valid Mach-O slice")
}
