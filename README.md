# Tach-O

An open reimplementation of the Cutefish reef core. reef is the Mach-O
loader that lets Cutefish OS run macOS applications on Linux; Tach-O rebuilds
that machinery piece by piece in Rust, with no external crates.

[![CI](https://github.com/Torx-DE/Tach-O/actions/workflows/ci.yml/badge.svg)](https://github.com/Torx-DE/Tach-O/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Background

Cutefish OS ships a component called reef that runs macOS apps on Linux.
Reef is not an emulator. 
It is a userland reimplementation of dyld that loads Mach-O binaries inside one Linux process,
together with about 40 MB of reimplemented Apple frameworks compiled as
Mach-O shims, backed by two ELF host libraries for graphics and system
services. Tach-O implements the analysis core of that machinery and is
growing into a full loader.

## What works right now

- Mach-O parsing: fat archives, headers, load commands, segments, sections,
  dylibs, rpaths, ObjC section inventory
- Symbol binding: rebase opcode interpreter, classic bind / weak-bind /
  lazy-bind interpreters, chained fixups (import formats 0, 1 and 2)
- Export tables: the standard ld64 export trie plus the variant encoding the
  reef shims use, and `LC_SYMTAB` extraction for unstripped images
- Bundles: `.app` resolution, XML `Info.plist` reading, `@rpath`,
  `@loader_path` and `@executable_path` expansion
- Dependency analysis: a `list-missing` style analyzer with text and JSON
  output, mapping `/System/...` names onto a shim root
- Segment mapping dry run: reserves an anonymous region, copies each segment
  in with its requested protection and reports the layout
- Sandbox: a Landlock ruleset builder using raw syscalls, applied to the
  current process before spawning a command (needs kernel 5.13+)
- ObjC runtime bridge: classes, per-class method lists with IMP addresses
  (relative and classic encodings), selectors and string pools registered
  into a working runtime that exposes `objc_msgSend`, `objc_getClass`,
  `sel_registerName` and dispatches real IMPs in the mapped image
- Stub planning: imports from absent libraries, listed per library as the
  set a future runtime would satisfy with zero-return stubs

## Build

```sh
cargo build --release
# binary at target/release/tacho
```

No external crates, so any reasonably recent stable Rust works.

## Usage

```sh
tacho info <macho>            # header, segments, dylibs, rpaths, uuid
tacho imports <macho>         # imported symbols per library ordinal
tacho exports <macho>         # decode export table, auto-detects encoding
tacho exports --symtab <m>    # exports from LC_SYMTAB
tacho env <app.app>           # CFBundleIdentifier, CFBundleExecutable, LSEnvironment
tacho list-missing [--root DIR] [--json] <program or .app>
tacho map <macho>             # segment mapping dry run
tacho map --child <macho>     # same, inside a forked child process
tacho run <macho>             # map, apply fixups, jump to entry in a child
tacho bridge <macho>          # register ObjC metadata as the runtime
tacho bridge --call C s <m>   # dispatch one message in a child, print status
tacho objc -v <macho>         # classes, methods, IMP addresses
tacho objc --json <macho>     # the same data as a bridge table
tacho sandbox <path> <cmd>    # restrict fs access to <path>, run <cmd>
tacho objc <macho>            # ObjC classes, selectors, metadata pools
tacho stubs <macho>           # imports that would need zero-return stubs
```

## Repository layout

```
src/lib.rs             library root
src/macho/mod.rs       Mach-O and fat archive parsing, load commands
src/macho/bind.rs      rebase/bind opcodes, chained fixups, ordinals
src/macho/exports.rs   standard trie, reef variant trie, LC_SYMTAB
src/macho/loader.rs    segment mapping dry run, child-process mapping
src/macho/objc.rs      ObjC class and selector extraction
src/plist.rs           XML Info.plist reader
src/bundle.rs          .app resolution, path expansion, shim root mapping
src/scan.rs            dependency closure analyzer (text and JSON)
src/sandbox.rs         Landlock ruleset builder
tests/integration.rs   tests on synthetic fixtures
```

## Status and roadmap

1. Symbol universe: a resolver table fed by the reimplemented frameworks
   (or zero-return stubs) so shim binds resolve outside the image
2. Metaclass-aware dispatch and multiple registered images, so class
   methods and cross-framework lookups behave like a real runtime
3. Dependency-closure loading in the child: map an executable together
   with its shim frameworks, then transfer control

See NOTES.md for the reverse-engineering findings about reef and the
shim binaries that drive this roadmap.
3. A host bridge compatible with the `reef_appkit_host_interface` vtable so
   shim frameworks can render through Wayland and EGL
4. Avahi, RealtimeKit and journald service integration

## Acknowledgements

This project stands on a lot of open work:

- The Mach-O file format is publicly documented in Apple's open source
  releases (dyld and `mach-o/loader.h`, APSL). Format knowledge in this
  repository comes from that documentation and from observing binaries, not
  from any proprietary source.
- GNU binutils (objdump, readelf) made the static analysis of the original
  reef binary and its shim frameworks possible.
- The Rust compiler and cargo carry the whole build.
- Cutefish OS and its reef component are the compatibility target that
  motivates the project; thanks to everyone involved for shipping something
  interesting enough to take apart.

## Legal

This project is a clean-room reimplementation. No Apple or Cutefish code,
assets or data files are included, and none may be contributed. macOS is a
trademark of Apple Inc.; Tach-O is not affiliated with Apple or with the
Cutefish project.

## Contributing

Issues and PRs welcome. Please keep test fixtures synthetic and do not commit
proprietary binaries. Run `cargo test` before submitting.
