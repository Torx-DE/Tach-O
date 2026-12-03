# Reef dissection notes

Findings from taking apart the cutefish-reef payload, driven by the loader
and bridge milestones. Everything below was verified against the binaries
in the reef tree, not guessed from documentation.

## What the shims need from a dyld reimplementation

- All 117 shim frameworks carry classic `LC_DYLD_INFO` rebase streams
  (8 bytes to 27.8 kB per framework, CoreFoundation being the largest at
  4800 bytes).
- Swift-built shims (SwiftUI, Combine, Charts, TipKit, StoreKit,
  CryptoKit, WidgetKit and friends) additionally carry
  `LC_DYLD_CHAINED_FIXUPS`. The chained pointer format there is
  `DYLD_CHAINED_PTR_64_OFFSET` (format 2); the classic streams are still
  present, so both appliers are needed.

## Quirks found in the shims

- The chained-fixups import table in these shims deviates from the dyld
  specification: the name pool is suffix-shared, so name offsets land in
  the middle of earlier strings and standard dyld import decoding produces
  fragments. Our chained applier implements the standard encoding and
  flags this quirk; classic binds (which the same files also carry) are
  the reliable path until the pool encoding is fully reverse-engineered.
- Shim export tries come in two encodings: reef's length-prefixed variant
  and the standard dyld one. `exports::parse_exports` scores both walks
  and picks the plausible one.

## ObjC runtime

- There is no `libobjc.framework` shim. CoreFoundation and the other
  shims import `objc_msgSend`, `objc_msgSendSuper`, `objc_getClass` and
  `sel_registerName`, so reef must satisfy those imports from its ELF
  host side (its core is not part of this payload; `usr/libexec` only
  holds gpu-probe, hdiutil and icon-thumbnailer helpers).
- Because macOS x86_64 uses the same System V ABI as Linux, a Rust
  `extern "C"` function is ABI-compatible with what the shims import.
  The bridge in `src/macho/bridge.rs` exploits exactly that: it
  registers the classes, selectors and IMPs parsed from static metadata
  and exposes the four entry points under their real names.
- Registration counts on the real payload: CoreFoundation 61 classes /
  737 methods / 240 selectors; SwiftUI 187 classes / 531 selectors (its
  class method lists resolve empty because the ro-data name/method
  pointers are chained binds we cannot follow in-file yet).

## What this means for parity

reef's runtime glue is, in loader terms: map segments, apply rebase and
bind fixups, register ObjC metadata into a working runtime, and resolve
imports against the reimplemented frameworks. Tach-O now has all of those
pieces individually tested; the remaining gap is the symbol universe
(the reimplemented framework exports) that the resolver consults, and
executing shim IMPs whose internal calls need that universe.
