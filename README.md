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

## Installing apps, desktop style

`tacho-gui` is the Cutefish-style installer (dark mode): drop a .dmg on
the window (or pick one), it extracts with 7z, copies the .app bundle to
`~/Tach-O/Applications` and writes a `.desktop` launcher to
`~/.local/share/applications` that starts the app through the loader —
so installed apps appear in the normal application menu. One-time setup:
`tacho integrate` registers the GUI as the `.dmg` handler for Dolphin
and other freedesktop file managers. Failures surface the installer's
full operation log in a copyable pane. Headless equivalent:
`tacho install <dmg or .app>`.

## Status and roadmap

The loader milestones are in place: fixups (classic + chained), a
metaclass-aware ObjC runtime bridge, a symbol universe with W^X-safe
zero-return stubs, and dependency-closure loading with cross-image bind
resolution (an executable calls into a mapped dylib and the return value
becomes its exit status). Remaining:

1. Load real shim frameworks under the closure: CoreFoundation and
   friends depend on libc++abi, system malloc and other symbols whose
   hosts must come from the reef ELF side
2. Chained-fixup import pool quirk in the Swift shims (suffix-shared
   names) so SwiftUI-class shims get correct binds
3. Metaclass chains beyond direct isa targets (root-class back edges)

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
