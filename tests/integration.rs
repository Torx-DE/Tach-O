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
    put_u32(4, &mut d); // ncmds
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

    let sizeofcmds = (id.len() + dep.len() + st.len() + 48) as u32;
    d[20..24].copy_from_slice(&sizeofcmds.to_le_bytes()); // sizeofcmds field at offset 20
    d.extend_from_slice(&id);
    d.extend_from_slice(&dep);
    d.extend_from_slice(&st);

    // LC_DYLD_INFO: rebase off/size zero, bind off/size patched once the
    // stream is appended, weak/lazy/export off/size zero.
    let mut di = Vec::new();
    put_u32(0x20, &mut di); // LC_DYLD_INFO
    put_u32(48, &mut di); // cmdsize
    put_u32(0, &mut di); // rebase_off
    put_u32(0, &mut di); // rebase_size
    put_u32(0, &mut di); // bind_off (patched)
    put_u32(0, &mut di); // bind_size (patched)
    for _ in 0..6 {
        put_u32(0, &mut di); // weak/lazy/export off+size
    }
    let di_pos = d.len() as u32;
    d.extend_from_slice(&di);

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

    // bind stream: ordinal 1, symbol name, type pointer, addend 0,
    // segment 1 offset 0, then DO_BIND. SET_TYPE_IMM carries the type in
    // its immediate nibble, so there is no operand byte for it.
    let mut bs: Vec<u8> = vec![0x11]; // SET_DYLIB_ORDINAL_IMM, ordinal 1
    bs.push(0x40); // SET_SYMBOL_TRAILING_FLAGS
    bs.extend_from_slice(b"_Foo\0");
    bs.push(0x50); // SET_TYPE_IMM, type 0 = pointer
    bs.push(0x60); // SET_ADDEND_SLEB
    bs.push(0x00);
    bs.push(0x71); // SET_SEGMENT_AND_OFFSET_ULEB, segment 1, offset 0
    bs.push(0x00);
    bs.push(0x90); // DO_BIND
    let bind_off = d.len() as u32;
    d.extend_from_slice(&bs);
    d[di_pos as usize + 16..di_pos as usize + 20].copy_from_slice(&bind_off.to_le_bytes());
    d[di_pos as usize + 20..di_pos as usize + 24].copy_from_slice(&(bs.len() as u32).to_le_bytes());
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

/// A synthetic dylib with real ObjC metadata sections: a method name pool,
/// a selector reference array and one class with a relative method list
/// (two methods with IMP addresses), mirroring what modern clang emits.
/// File layout and vm layout coincide.
fn build_objc_dylib() -> Vec<u8> {
    const METHNAME_OFF: u64 = 344;
    const SELREFS_OFF: u64 = 356;
    const CLASSLIST_OFF: u64 = 364;
    const CLASS_OFF: u64 = 372;
    const RO_OFF: u64 = 412;
    const ML_OFF: u64 = 484;
    const TYPES_OFF: u64 = 516;
    const NAME_OFF: u64 = 520;
    const IMP_ALLOC: u64 = 0x1000;
    const IMP_INIT: u64 = 0x1010;

    let mut d = Vec::new();
    put_u32(0xfeed_facf, &mut d); // magic
    put_u32(0x0100_0007, &mut d); // cputype x86_64
    put_u32(3, &mut d); // cpusubtype
    put_u32(6, &mut d); // MH_DYLIB
    put_u32(1, &mut d); // ncmds
    put_u32(312, &mut d); // sizeofcmds: 72 + 3*80
    put_u32(0, &mut d); // flags
    put_u32(0, &mut d); // reserved

    let mut seg = Vec::new();
    put_u32(0x19, &mut seg); // LC_SEGMENT_64
    put_u32(312, &mut seg); // cmdsize
    seg.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0"); // segname, 16 bytes
    put_u32(0, &mut seg);
    put_u32(0, &mut seg); // vmaddr 0 (u64)
    let vmsize = 528u64;
    seg.extend_from_slice(&vmsize.to_le_bytes());
    seg.extend_from_slice(&0u64.to_le_bytes()); // fileoff
    seg.extend_from_slice(&vmsize.to_le_bytes()); // filesize
    put_u32(7, &mut seg); // maxprot
    put_u32(5, &mut seg); // initprot
    put_u32(3, &mut seg); // nsects
    put_u32(0, &mut seg); // flags
    for (name, addr, size) in [
        ("__objc_methname", METHNAME_OFF, 12u64),
        ("__objc_selrefs", SELREFS_OFF, 8),
        ("__objc_classlist", CLASSLIST_OFF, 8),
    ] {
        let mut nb = name.as_bytes().to_vec();
        nb.resize(16, 0);
        seg.extend_from_slice(&nb);
        seg.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
        seg.extend_from_slice(&addr.to_le_bytes()); // section addr (u64)
        seg.extend_from_slice(&size.to_le_bytes());
        seg.extend_from_slice(&(addr as u32).to_le_bytes()); // file offset
        seg.extend_from_slice(&4u32.to_le_bytes()); // align
        seg.extend_from_slice(&0u32.to_le_bytes()); // reloff
        seg.extend_from_slice(&0u32.to_le_bytes()); // nreloc
        seg.extend_from_slice(&0u32.to_le_bytes()); // flags
        seg.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        seg.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        seg.extend_from_slice(&0u32.to_le_bytes()); // reserved3
    }
    d.extend_from_slice(&seg);
    assert_eq!(d.len(), 344);

    d.extend_from_slice(b"alloc\0init\0\0"); // 344..356, method name pool
    d.extend_from_slice(&METHNAME_OFF.to_le_bytes()); // selrefs[0] -> "alloc"
    d.extend_from_slice(&CLASS_OFF.to_le_bytes()); // classlist[0]
    // class_t: isa, super, cache, vtable, data
    d.extend_from_slice(&[0u8; 32]);
    d.extend_from_slice(&RO_OFF.to_le_bytes());
    // class_ro_t: flags, instanceStart, instanceSize, reserved, ivarLayout,
    // name (+24), baseMethods (+32), baseProtocols..baseProperties (+40..72)
    d.extend_from_slice(&[0u8; 24]);
    d.extend_from_slice(&NAME_OFF.to_le_bytes());
    d.extend_from_slice(&ML_OFF.to_le_bytes());
    d.extend_from_slice(&[0u8; 32]);
    // method_list_t: entsize|flags, count; relative methods flag = bit 31
    d.extend_from_slice(&0x8000_0000u32.to_le_bytes());
    d.extend_from_slice(&2u32.to_le_bytes());
    // entries are 12 bytes: name i32 at +0, types i32 at +4, imp i32 at
    // +8, each relative to its own vmaddr. Entry 1 at 492, entry 2 at 504.
    d.extend_from_slice(&((METHNAME_OFF as i64 - 492) as i32).to_le_bytes());
    d.extend_from_slice(&((TYPES_OFF as i64 - 496) as i32).to_le_bytes());
    d.extend_from_slice(&((IMP_ALLOC as i64 - 500) as i32).to_le_bytes());
    // entry 2 at 504 ("init" starts 6 bytes into the pool)
    d.extend_from_slice(&((METHNAME_OFF as i64 + 6 - 504) as i32).to_le_bytes());
    d.extend_from_slice(&((TYPES_OFF as i64 - 508) as i32).to_le_bytes());
    d.extend_from_slice(&((IMP_INIT as i64 - 512) as i32).to_le_bytes());
    d.extend_from_slice(b"@:\0\0"); // 516..520, method types
    d.extend_from_slice(b"MyClass\0");
    assert_eq!(d.len(), 528);
    d
}

#[test]
fn objc_extracts_classes_methods_and_selectors() {
    use tacho_lib::macho::objc::ObjcInfo;
    let data = build_objc_dylib();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    let info: ObjcInfo = tacho_lib::macho::objc::extract(&img, &data);
    assert_eq!(info.classes.len(), 1);
    assert_eq!(info.classes[0].name, "MyClass");
    let m: Vec<(String, u64)> = info.classes[0]
        .methods
        .iter()
        .map(|m| (m.sel.clone(), m.imp))
        .collect();
    assert_eq!(
        m,
        vec![
            ("alloc".to_string(), 0x1000),
            ("init".to_string(), 0x1010),
        ]
    );
    assert_eq!(info.selectors, vec!["alloc"]);
    assert_eq!(info.method_names, vec!["alloc", "init"]);
    // the bridge table carries the same data as JSON
    let js = info.to_json();
    assert!(js.contains("\"name\": \"MyClass\""));
    assert!(js.contains("0x1000"));
}

#[test]
fn chained_pointer_decoding() {
    use tacho_lib::macho::objc::decode_ptr;
    // plain pointer, high bits zero
    assert_eq!(decode_ptr(0x1000), Some(0x1000));
    // chained rebase: next bits above 36, target in the low 36 bits
    let chained = (11u64 << 36) | 0x2000;
    assert_eq!(decode_ptr(chained), Some(0x2000));
    // top bit set: bind entry, nothing to resolve in-file
    assert_eq!(decode_ptr(1u64 << 63), None);
    assert_eq!(decode_ptr(0), None);
}

#[test]
fn child_mapping_reports_and_fails_cleanly() {
    use tacho_lib::macho::loader;
    let data = build_objc_dylib();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    let out = loader::map_in_child(&img, &data).expect("child mapping must succeed");
    assert!(out.contains("__TEXT"), "report names the segment: {out}");

    let bare = build_minimal_dylib();
    let img = tacho_lib::parse_slice_for_tests(&bare, "mem");
    assert!(matches!(
        loader::map_in_child(&img, &bare),
        Err(loader::MapError::ChildFailed(_))
    ));
}

#[test]
fn stub_plan_flags_absent_library() {
    let dir = std::env::temp_dir().join("tacho-stub-test");
    std::fs::create_dir_all(&dir).unwrap();
    let lib = dir.join("libTest.dylib");
    std::fs::write(&lib, build_minimal_dylib()).unwrap();
    let groups = tacho_lib::scan::stub_plan(&lib, &dir).unwrap();
    let other = groups
        .iter()
        .find(|g| g.lib == "/usr/lib/libOther.dylib")
        .expect("dependency library shows up as a group");
    assert!(!other.resolved, "absent dependency is unresolved");
    assert_eq!(other.symbols, vec!["_Foo"]);
}

/// A synthetic MH_EXECUTE: __TEXT at 0x100000 with a Linux exit(42) at the
/// LC_MAIN entry offset, __DATA at 0x200000 holding one self-referential
/// pointer covered by a classic rebase stream. Mapping at the preferred
/// base gives slide 0, so the guest runs exactly as linked.
fn build_run_exec() -> Vec<u8> {
    const ENTRY_OFF: u64 = 256;
    const DATA_OFF: u64 = 512;

    let mut d = Vec::new();
    put_u32(0xfeed_facf, &mut d); // magic
    put_u32(0x0100_0007, &mut d); // cputype x86_64
    put_u32(3, &mut d); // cpusubtype
    put_u32(2, &mut d); // MH_EXECUTE
    put_u32(4, &mut d); // ncmds
    put_u32(216, &mut d); // 72 + 72 + 48 + 24
    put_u32(0, &mut d); // flags
    put_u32(0, &mut d); // reserved

    // __TEXT
    let mut seg = Vec::new();
    put_u32(0x19, &mut seg);
    put_u32(72, &mut seg);
    seg.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
    seg.extend_from_slice(&0x10_0000u64.to_le_bytes()); // vmaddr
    seg.extend_from_slice(&512u64.to_le_bytes()); // vmsize
    seg.extend_from_slice(&0u64.to_le_bytes()); // fileoff
    seg.extend_from_slice(&512u64.to_le_bytes()); // filesize
    put_u32(7, &mut seg); // maxprot
    put_u32(5, &mut seg); // initprot r-x
    put_u32(0, &mut seg); // nsects
    put_u32(0, &mut seg); // flags
    // __DATA
    put_u32(0x19, &mut seg);
    put_u32(72, &mut seg);
    seg.extend_from_slice(b"__DATA\0\0\0\0\0\0\0\0\0\0");
    seg.extend_from_slice(&0x20_0000u64.to_le_bytes()); // vmaddr
    seg.extend_from_slice(&16u64.to_le_bytes()); // vmsize
    seg.extend_from_slice(&DATA_OFF.to_le_bytes()); // fileoff
    seg.extend_from_slice(&8u64.to_le_bytes()); // filesize
    put_u32(7, &mut seg); // maxprot
    put_u32(3, &mut seg); // initprot rw-
    put_u32(0, &mut seg); // nsects
    put_u32(0, &mut seg); // flags
    d.extend_from_slice(&seg);

    // LC_DYLD_INFO, rebase stream patched below
    let mut di = Vec::new();
    put_u32(0x20, &mut di); // LC_DYLD_INFO
    put_u32(48, &mut di);
    put_u32(0, &mut di); // rebase_off (patched)
    put_u32(0, &mut di); // rebase_size (patched)
    for _ in 0..8 {
        put_u32(0, &mut di);
    }
    let di_pos = d.len();
    d.extend_from_slice(&di);

    // LC_MAIN
    put_u32(0x8000_0028, &mut d);
    put_u32(24, &mut d);
    d.extend_from_slice(&ENTRY_OFF.to_le_bytes()); // entryoff
    d.extend_from_slice(&0u64.to_le_bytes()); // stacksize

    // guest code: exit(42)
    while d.len() < ENTRY_OFF as usize {
        d.push(0x90); // nop padding
    }
    d.extend_from_slice(&[0xbf, 0x2a, 0x00, 0x00, 0x00]); // mov edi, 42
    d.extend_from_slice(&[0xb8, 0x3c, 0x00, 0x00, 0x00]); // mov eax, 60
    d.extend_from_slice(&[0x0f, 0x05]); // syscall

    // __DATA: one pointer covered by the rebase stream
    while d.len() < DATA_OFF as usize {
        d.push(0);
    }
    d.extend_from_slice(&0x20_0000u64.to_le_bytes()); // unslid self-pointer

    // rebase stream: SET_TYPE_IMM pointer, SET_SEGMENT_AND_OFFSET seg 1
    // off 0, DO_REBASE
    let mut bs: Vec<u8> = vec![0x11]; // SET_TYPE_IMM, type 1 = pointer
    bs.push(0x21); // SET_SEGMENT_AND_OFFSET_ULEB, segment 1
    bs.push(0x00); // offset 0
    bs.push(0x50); // DO_REBASE
    let rb_off = d.len() as u32;
    d.extend_from_slice(&bs);
    d[di_pos + 8..di_pos + 12].copy_from_slice(&rb_off.to_le_bytes());
    d[di_pos + 12..di_pos + 16].copy_from_slice(&(bs.len() as u32).to_le_bytes());
    d
}

#[test]
fn entry_transfer_guest_exits_42() {
    use tacho_lib::macho::loader;
    let data = build_run_exec();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    let code = loader::run_in_child(&img, &data).expect("guest must run");
    assert_eq!(code, 42);
}

#[test]
fn run_reports_missing_entry() {
    use tacho_lib::macho::loader::MapError;
    let bare = build_objc_dylib();
    let img = tacho_lib::parse_slice_for_tests(&bare, "mem");
    assert!(matches!(
        tacho_lib::macho::loader::run_in_child(&img, &bare),
        Err(MapError::NoEntry)
    ));
}

#[test]
fn rebases_follow_the_slide() {
    use tacho_lib::macho::loader;
    let data = build_run_exec();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");

    // preferred base claimed: slide 0, pointer unchanged
    let m = loader::map_image_with(&img, &data, Some(0x100000)).unwrap();
    assert_eq!(m.slide, 0);
    assert_eq!(loader::apply_rebases(&img, &data, &m), 1);
    let fixed = unsafe {
        std::ptr::read_volatile((m.base as u64 + 0x100000) as *const u64)
    };
    assert_eq!(fixed, 0x200000);

    // anonymous reservation: the stored pointer moves with the slide
    let m = loader::map_image(&img, &data).unwrap();
    loader::apply_rebases(&img, &data, &m);
    let slid = unsafe {
        std::ptr::read_volatile((m.base as u64 + 0x100000) as *const u64)
    };
    assert_eq!(slid, 0x200000 + m.slide);
}
