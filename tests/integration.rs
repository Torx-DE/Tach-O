//! Integration tests with synthetic in-memory fixtures. The repository
//! deliberately contains no proprietary binaries; these tests build minimal
//! Mach-O images and export tables from scratch.

use tacho_lib::macho::exports::Export;
use tacho_lib::macho::Span;

fn put_u32(v: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Minimal Mach-O dylib: header + LC_ID_DYLIB + LC_LOAD_DYLIB + LC_SYMTAB
/// with two external symbols.
fn build_minimal_dylib() -> Vec<u8> {
    let mut d = Vec::new();
    put_u32(0xfeed_facf, &mut d); // magic
    put_u32(0x0100_0007, &mut d); // cputype x86_64
    put_u32(3, &mut d); // cpusubtype
    put_u32(6, &mut d); // filetype MH_DYLIB
    put_u32(3, &mut d); // ncmds
    put_u32(0, &mut d); // sizeofcmds (patched below)
    put_u32(0, &mut d); // flags
    put_u32(0, &mut d); // reserved

    let mut id = Vec::new();
    put_u32(0xd, &mut id); // LC_ID_DYLIB
    put_u32(48, &mut id); // cmdsize: 24 + name (padded)
    put_u32(24, &mut id); // name offset
    put_u32(0, &mut id);
    put_u32(0, &mut id);
    put_u32(0, &mut id);
    let mut idname = b"/usr/lib/libTest.dylib\0".to_vec();
    idname.resize(24, 0);
    id.extend_from_slice(&idname);

    let mut dep = Vec::new();
    put_u32(0xc, &mut dep); // LC_LOAD_DYLIB
    put_u32(48, &mut dep);
    put_u32(24, &mut dep);
    put_u32(0, &mut dep);
    put_u32(0, &mut dep);
    put_u32(0, &mut dep);
    let mut depname = b"/usr/lib/libOther.dylib\0".to_vec();
    depname.resize(24, 0);
    dep.extend_from_slice(&depname);

    let mut st = Vec::new();
    put_u32(0x2, &mut st); // LC_SYMTAB
    put_u32(24, &mut st);
    put_u32(0, &mut st); // symoff (patched below)
    put_u32(2, &mut st); // nsyms
    put_u32(0, &mut st); // stroff (patched below)
    put_u32(0, &mut st); // strsize

    let sizeofcmds = (id.len() + dep.len() + st.len()) as u32;
    d[20..24].copy_from_slice(&sizeofcmds.to_le_bytes()); // sizeofcmds field at offset 20
    d.extend_from_slice(&id);
    d.extend_from_slice(&dep);
    d.extend_from_slice(&st);

    let symoff = d.len() as u32;
    let strtab: Vec<u8> = b"\0_Foo\0_Bar\0".to_vec();
    for (strx, val) in [(1u32, 0x1000u64), (6u32, 0x2000u64)] {
        d.extend_from_slice(&strx.to_le_bytes()); // n_strx
        d.push(0x0f); // n_type: N_EXT | N_SECT
        d.push(1); // n_sect
        d.extend_from_slice(&0u16.to_le_bytes()); // n_desc
        d.extend_from_slice(&val.to_le_bytes()); // n_value
    }
    let stroff = d.len() as u32;
    d.extend_from_slice(&strtab);
    let st_pos = id.len() + dep.len() + 32;
    d[st_pos + 8..st_pos + 12].copy_from_slice(&symoff.to_le_bytes());
    d[st_pos + 16..st_pos + 20].copy_from_slice(&stroff.to_le_bytes());
    d[st_pos + 20..st_pos + 24].copy_from_slice(&(strtab.len() as u32).to_le_bytes());
    d
}

#[test]
fn minimal_dylib_parses() {
    let data = build_minimal_dylib();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    assert_eq!(img.filetype, 6);
    assert_eq!(img.install_name.as_deref(), Some("/usr/lib/libTest.dylib"));
    assert_eq!(img.dylibs.len(), 1);
    assert_eq!(img.dylibs[0].name, "/usr/lib/libOther.dylib");
    assert!(img.symtab.is_some());
}

#[test]
fn symtab_exports() {
    let data = build_minimal_dylib();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    let st = img.symtab.unwrap();
    let exps = tacho_lib::macho::exports::parse_symtab_exports(&data, st);
    let names: Vec<&str> = exps.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["_Foo", "_Bar"]);
    assert_eq!(exps[0].addr, 0x1000);
}

#[test]
fn reef_variant_trie_round_trip() {
    // Encode three symbols in the reef-variant export encoding:
    //   node = [tsize uleb][tdata][ncount uleb][edges × ncount]
    //   edge = [NUL-terminated name][absolute offset uleb]
    //   tdata = [flags u8][addr uleb]
    // Symbols: _Foo (0x1000), _FooBar (0x2000), _Bar (0x3000)
    //
    // Layout: root edges Foo->12 and Bar->27; node 12 is the _Foo terminal,
    // node 22 is _FooBar, node 27 is _Bar.
    let mut r = Vec::new();
    r.push(0u8); // root tsize
    r.push(2u8); // root ncount
    r.extend_from_slice(b"Foo\0");
    r.push(12u8);
    r.extend_from_slice(b"Bar\0");
    r.push(27u8);
    assert_eq!(r.len(), 12);
    r.push(3u8); // node12: tsize (flags + 2-byte uleb addr)
    r.push(0u8); // flags
    r.push(0x80u8); // uleb 0x1000 = [0x80, 0x20]
    r.push(0x20u8);
    r.push(1u8); // ncount
    r.extend_from_slice(b"Bar\0");
    r.push(22u8);
    assert_eq!(r.len(), 22);
    r.push(3u8); // node22: terminal _FooBar = 0x2000
    r.push(0u8);
    r.push(0x80u8);
    r.push(0x40u8);
    r.push(0u8); // ncount
    assert_eq!(r.len(), 27);
    r.push(3u8); // node27: terminal _Bar = 0x3000
    r.push(0u8);
    r.push(0x80u8);
    r.push(0x60u8);
    r.push(0u8);

    let span = Span { off: 0, size: r.len() as u64 };
    let exps = tacho_lib::macho::exports::parse_exports_variant(&r, span);
    let mut names: Vec<(String, u64)> =
        exps.iter().map(|e| (e.name.clone(), e.addr)).collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            ("Bar".to_string(), 0x3000),
            ("Foo".to_string(), 0x1000),
            ("FooBar".to_string(), 0x2000),
        ]
    );
}

#[test]
fn standard_trie_round_trip() {
    // Standard ld64 trie: edges [len][str][child uleb], terminal
    // [flags uleb][addr uleb][ordinal uleb]. Single symbol _A at 0x42.
    let mut r = Vec::new();
    r.push(0u8); // root terminal size
    r.push(1u8); // edge len
    r.push(b'A');
    r.push(5u8); // child offset
    r.push(0u8); // end of root edges
    r.push(3u8); // terminal size: flags + addr + ordinal (each 1-byte uleb)
    r.push(0u8); // flags
    r.push(0x42u8); // addr
    r.push(0u8); // ordinal
    r.push(0u8); // no more edges
    let span = Span { off: 0, size: r.len() as u64 };
    let exps = tacho_lib::macho::exports::parse_exports_standard(&r, span);
    assert_eq!(exps.len(), 1);
    assert_eq!(exps[0].name, "A");
    assert_eq!(exps[0].addr, 0x42);
}

#[test]
fn bundle_env_reads_xml_plist() {
    let dir = std::env::temp_dir().join("tacho-test-app.app/Contents");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("Info.plist"),
        r#"<?xml version="1.0"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>org.example.testapp</string>
  <key>CFBundleExecutable</key><string>TestApp</string>
  <key>LSEnvironment</key><dict>
    <key>PATH</key><string>/usr/bin</string>
    <key>ARDOUR_BUNDLED</key><string>1</string>
  </dict>
</dict></plist>"#,
    )
    .unwrap();
    let macos = dir.join("MacOS");
    std::fs::create_dir_all(&macos).unwrap();
    std::fs::write(macos.join("TestApp"), b"\0not-mach-o").unwrap();
    let app = dir.parent().unwrap().to_path_buf();
    let b = tacho_lib::bundle::load_bundle(&app).unwrap();
    assert_eq!(b.bundle_id.as_deref(), Some("org.example.testapp"));
    assert_eq!(b.executable_name.as_deref(), Some("TestApp"));
    assert_eq!(b.ls_environment.len(), 2);
    let _ : Option<Export> = None;
}
