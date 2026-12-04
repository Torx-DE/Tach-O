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

/// A shim dylib: LC_ID_DYLIB carries the System install name it stands
/// in for, and the exports trie publishes one symbol. Base 0 (vmaddrs ==
/// file offsets), like build_objc_dylib.
fn build_shim_dylib(install_name: &str, export: &str, addr: u64) -> Vec<u8> {
    let mut d = Vec::new();
    put_u32(0xfeed_facf, &mut d);
    put_u32(0x0100_0007, &mut d);
    put_u32(3, &mut d);
    put_u32(6, &mut d); // MH_DYLIB
    put_u32(4, &mut d); // ncmds: ID + TEXT + DATA + EXPORTS_TRIE
    put_u32(0, &mut d); // sizeofcmds patched below
    put_u32(0, &mut d);
    put_u32(0, &mut d);

    let mut name = install_name.as_bytes().to_vec();
    name.push(0);
    while name.len() % 4 != 0 {
        name.push(0);
    }
    let mut id = Vec::new();
    put_u32(0xd, &mut id); // LC_ID_DYLIB
    put_u32((24 + name.len()) as u32, &mut id);
    put_u32(24, &mut id);
    put_u32(0, &mut id);
    put_u32(0, &mut id);
    put_u32(0, &mut id);
    id.extend_from_slice(&name);
    d.extend_from_slice(&id);

    for (segname, vmaddr, filesize, prot) in [
        (b"__TEXT\0\0\0\0\0\0\0\0\0\0", 0u64, 0x800u64, 5u32),
        (b"__DATA\0\0\0\0\0\0\0\0\0\0", 0x800u64, 16u64, 3u32),
    ] {
        let mut seg = Vec::new();
        put_u32(0x19, &mut seg);
        put_u32(72, &mut seg);
        seg.extend_from_slice(segname);
        seg.extend_from_slice(&vmaddr.to_le_bytes());
        seg.extend_from_slice(&filesize.to_le_bytes());
        seg.extend_from_slice(&vmaddr.to_le_bytes()); // fileoff == vmaddr
        seg.extend_from_slice(&filesize.to_le_bytes());
        put_u32(7, &mut seg);
        put_u32(prot, &mut seg);
        put_u32(0, &mut seg);
        put_u32(0, &mut seg);
        d.extend_from_slice(&seg);
    }
    let et_pos = d.len();
    put_u32(0x8000_0033, &mut d);
    put_u32(16, &mut d);
    for _ in 0..2 {
        put_u32(0, &mut d);
    }
    let cmdsize = (d.len() - 32) as u32;
    d[20..24].copy_from_slice(&cmdsize.to_le_bytes());
    let trie = export_trie_one(export, addr);
    let trie_off = d.len() as u32;
    d.extend_from_slice(&trie);
    d[et_pos + 8..et_pos + 12].copy_from_slice(&trie_off.to_le_bytes());
    d[et_pos + 12..et_pos + 16].copy_from_slice(&(trie.len() as u32).to_le_bytes());
    while d.len() < 0x810 {
        d.push(0);
    }
    d
}

/// An executable that imports NSApplicationMain from the AppKit System
/// framework and binds one __DATA slot to it (classic dyld_info stream).
fn build_shim_exec() -> Vec<u8> {
    const APPKIT: &str = "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit";
    let mut d = Vec::new();
    put_u32(0xfeed_facf, &mut d);
    put_u32(0x0100_0007, &mut d);
    put_u32(3, &mut d);
    put_u32(2, &mut d); // MH_EXECUTE
    put_u32(4, &mut d); // ncmds: LOAD_DYLIB + TEXT + DATA + DYLD_INFO
    put_u32(0, &mut d); // sizeofcmds patched below
    put_u32(0, &mut d);
    put_u32(0, &mut d);

    let mut name = APPKIT.as_bytes().to_vec();
    name.push(0);
    while name.len() % 4 != 0 {
        name.push(0);
    }
    let mut ld = Vec::new();
    put_u32(0xc, &mut ld); // LC_LOAD_DYLIB
    put_u32((24 + name.len()) as u32, &mut ld);
    put_u32(24, &mut ld);
    put_u32(0, &mut ld);
    put_u32(0, &mut ld);
    put_u32(0, &mut ld);
    ld.extend_from_slice(&name);
    d.extend_from_slice(&ld);

    for (segname, vmaddr, filesize, prot) in [
        (b"__TEXT\0\0\0\0\0\0\0\0\0\0", 0x10_0000u64, 512u64, 5u32),
        (b"__DATA\0\0\0\0\0\0\0\0\0\0", 0x20_0000u64, 16u64, 3u32),
    ] {
        let mut seg = Vec::new();
        put_u32(0x19, &mut seg);
        put_u32(72, &mut seg);
        seg.extend_from_slice(segname);
        seg.extend_from_slice(&vmaddr.to_le_bytes());
        seg.extend_from_slice(&filesize.to_le_bytes());
        seg.extend_from_slice(&(if vmaddr == 0x10_0000 { 0u64 } else { 512u64 }).to_le_bytes());
        seg.extend_from_slice(&filesize.to_le_bytes());
        put_u32(7, &mut seg);
        put_u32(prot, &mut seg);
        put_u32(0, &mut seg);
        put_u32(0, &mut seg);
        d.extend_from_slice(&seg);
    }
    let di_pos = d.len();
    put_u32(0x20, &mut d); // LC_DYLD_INFO
    put_u32(48, &mut d);
    for _ in 0..10 {
        put_u32(0, &mut d);
    }
    let cs = (d.len() - 32) as u32;
    d[20..24].copy_from_slice(&cs.to_le_bytes());
    while d.len() < 256 {
        d.push(0);
    }
    let bind_off = d.len() as u32;
    let mut bs = Vec::new();
    bs.push(0x11); // SET_DYLIB_ORDINAL_IMM (opcode 1, ordinal in the high nibble)
    bs.push(0x40); // SET_SYMBOL_TRAILING_FLAGS_IMM
    bs.extend_from_slice(b"NSApplicationMain\0");
    bs.push(0x71); // SET_SEGMENT_AND_OFFSET_ULEB, segment 1
    bs.push(0x00);
    bs.push(0x80); // DO_BIND
    d.extend_from_slice(&bs);
    while d.len() < 512 {
        d.push(0);
    }
    d.extend_from_slice(&[0u8; 16]);
    d[di_pos + 16..di_pos + 20].copy_from_slice(&bind_off.to_le_bytes());
    d[di_pos + 20..di_pos + 24].copy_from_slice(&(bs.len() as u32).to_le_bytes());
    d
}

#[test]
fn shim_closure_maps_system_frameworks() {
    use tacho_lib::bundle;
    let data = build_shim_exec();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    let dir = std::env::temp_dir().join(format!("tacho-shim-root-{}", std::process::id()));
    let fw = dir.join("System/Library/Frameworks/AppKit.framework/Versions/C");
    std::fs::create_dir_all(&fw).unwrap();
    let shim = fw.join("AppKit");
    std::fs::write(
        &shim,
        build_shim_dylib(
            "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
            "NSApplicationMain",
            0x100,
        ),
    )
    .unwrap();
    let add = bundle::shim_closure(&img, &[], &dir);
    assert_eq!(add, vec![shim.clone()], "AppKit dep maps into the shim root");
    // once the shim is a parsed dep, the same call reports nothing new
    let shim_bytes = std::fs::read(&shim).unwrap();
    let shim_img = tacho_lib::parse_slice_for_tests(&shim_bytes, "shim");
    let add2 = bundle::shim_closure(&img, &[(shim_img, shim_bytes)], &dir);
    assert!(add2.is_empty(), "satisfied names are not re-added");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn shim_dep_resolves_appkit_bind() {
    use tacho_lib::macho::{loader, symbols};
    let exec_data = build_shim_exec();
    let exec = tacho_lib::parse_slice_for_tests(&exec_data, "mem");
    let shim_data = build_shim_dylib(
        "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
        "NSApplicationMain",
        0x100,
    );
    let shim = tacho_lib::parse_slice_for_tests(&shim_data, "shim");
    let m = loader::map_image_with(&exec, &exec_data, Some(0x100000)).unwrap();
    let ms = loader::map_image(&shim, &shim_data).unwrap();
    let deps = vec![(shim, shim_data)];
    let mut stubs = symbols::StubTable::new();
    let slides = [ms.slide];
    let resolver = symbols::closure_resolver(&deps, &slides, &mut stubs);
    let resolve: loader::Resolver<'_> = &resolver;
    loader::apply_binds(&exec, &exec_data, &m, resolve);
    let slot = unsafe { std::ptr::read_volatile((m.base as u64 + 0x100000) as *const u64) };
    assert_eq!(
        slot,
        ms.base as u64 + 0x100,
        "AppKit bind resolves against the shim's export, not a stub"
    );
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
    // all vmaddrs == file offsets (image base 0); the +48 shift vs the
    // original layout makes room for the dyld_info rebase command
    const METHNAME_OFF: u64 = 392;
    const SELREFS_OFF: u64 = 404;
    const CLASSLIST_OFF: u64 = 412;
    const CLASS_OFF: u64 = 440;
    const RO_OFF: u64 = 480;
    const ML_OFF: u64 = 532;
    const TYPES_OFF: u64 = 564;
    const NAME_OFF: u64 = 568;
    const IMP_INIT: u64 = 584;
    const META_OFF: u64 = 660;
    const META_RO_OFF: u64 = 700;
    const META_ML_OFF: u64 = 748;
    const IMP_CLASS_ALLOC: u64 = 776;

    let mut d = Vec::new();
    put_u32(0xfeed_facf, &mut d); // magic
    put_u32(0x0100_0007, &mut d); // cputype x86_64
    put_u32(3, &mut d); // cpusubtype
    put_u32(6, &mut d); // MH_DYLIB
    put_u32(2, &mut d); // ncmds
    put_u32(360, &mut d); // sizeofcmds: 72 + 3*80 + 48
    put_u32(0, &mut d); // flags
    put_u32(0, &mut d); // reserved

    let mut seg = Vec::new();
    put_u32(0x19, &mut seg); // LC_SEGMENT_64
    put_u32(312, &mut seg); // cmdsize
    seg.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
    put_u32(0, &mut seg);
    put_u32(0, &mut seg); // vmaddr 0 (u64)
    let vmsize = 792u64;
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
        ("__objc_classlist", CLASSLIST_OFF, 16),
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
    // LC_DYLD_INFO: rebase stream relocates the class's isa field (vm 440)
    let di_pos = d.len();
    let mut di = Vec::new();
    put_u32(0x20, &mut di); // LC_DYLD_INFO
    put_u32(48, &mut di);
    for _ in 0..10 {
        put_u32(0, &mut di);
    }
    d.extend_from_slice(&di);
    assert_eq!(d.len(), 392);

    d.extend_from_slice(b"alloc\0init\0\0"); // 392..404, method name pool
    d.extend_from_slice(&METHNAME_OFF.to_le_bytes()); // selrefs[0] -> "alloc"
    // classlist: [0] the class, [1] its metaclass; the class's isa field
    // points at the metaclass so dispatch can tell them apart
    d.extend_from_slice(&CLASS_OFF.to_le_bytes()); // classlist[0]
    d.extend_from_slice(&META_OFF.to_le_bytes()); // classlist[1]
    // rebase stream parked in the 428..440 gap: SET_TYPE_POINTER,
    // SET_SEGMENT_AND_OFFSET seg 0 off 440, DO_REBASE
    let rb_off = d.len() as u32;
    d.extend_from_slice(&[0x11, 0x20, 0xb8, 0x03, 0x50]);
    d[di_pos + 8..di_pos + 12].copy_from_slice(&rb_off.to_le_bytes());
    d[di_pos + 12..di_pos + 16].copy_from_slice(&5u32.to_le_bytes());
    while d.len() < CLASS_OFF as usize {
        d.push(0);
    }
    // class_t: isa, super, cache, vtable, ro ptr at +32
    d.extend_from_slice(&META_OFF.to_le_bytes()); // isa -> metaclass
    d.extend_from_slice(&[0u8; 24]);
    d.extend_from_slice(&RO_OFF.to_le_bytes());
    // class_ro_t: name at +24, baseMethods at +32, ends at ML_OFF
    d.extend_from_slice(&[0u8; 24]);
    d.extend_from_slice(&NAME_OFF.to_le_bytes());
    d.extend_from_slice(&ML_OFF.to_le_bytes());
    d.extend_from_slice(&[0u8; 12]);
    // method_list_t: relative methods (flag bit 31); the class carries
    // only -init; +alloc lives on the metaclass
    d.extend_from_slice(&0x8000_0000u32.to_le_bytes());
    d.extend_from_slice(&1u32.to_le_bytes());
    // entry at 540: name relative to 540, types to 544, imp to 548
    d.extend_from_slice(&((METHNAME_OFF as i64 + 6 - 540) as i32).to_le_bytes());
    d.extend_from_slice(&((TYPES_OFF as i64 - 544) as i32).to_le_bytes());
    d.extend_from_slice(&((IMP_INIT as i64 - 548) as i32).to_le_bytes());
    while d.len() < TYPES_OFF as usize {
        d.push(0);
    }
    d.extend_from_slice(b"@:\0\0"); // 564..568, method types
    d.extend_from_slice(b"MyClass\0");
    // IMP stub: -init returns 11 so dispatch tests can observe it
    while d.len() < IMP_INIT as usize {
        d.push(0x90);
    }
    d.extend_from_slice(&[0xb8, 0x0b, 0x00, 0x00, 0x00, 0xc3]); // mov eax,11; ret
    // metaclass class_t at 660: isa 0, ro at 700; its method list holds
    // the class method +alloc with its own IMP
    while d.len() < META_OFF as usize {
        d.push(0);
    }
    d.extend_from_slice(&[0u8; 32]); // isa, super, cache, vtable
    d.extend_from_slice(&META_RO_OFF.to_le_bytes()); // ro ptr at +32
    while d.len() < META_RO_OFF as usize {
        d.push(0);
    }
    d.extend_from_slice(&[0u8; 24]);
    d.extend_from_slice(&NAME_OFF.to_le_bytes()); // ro2 name at +24
    d.extend_from_slice(&META_ML_OFF.to_le_bytes()); // ro2 methods at +32
    d.extend_from_slice(&[0u8; 8]); // ro2 must end exactly at META_ML_OFF
    while d.len() < META_ML_OFF as usize {
        d.push(0);
    }
    d.extend_from_slice(&0x8000_0000u32.to_le_bytes()); // relative methods
    d.extend_from_slice(&1u32.to_le_bytes());
    // entry at 756: name relative to 756, types to 760, imp to 764
    d.extend_from_slice(&((METHNAME_OFF as i64 - 756) as i32).to_le_bytes());
    d.extend_from_slice(&((TYPES_OFF as i64 - 760) as i32).to_le_bytes());
    d.extend_from_slice(&((IMP_CLASS_ALLOC as i64 - 764) as i32).to_le_bytes());
    while d.len() < IMP_CLASS_ALLOC as usize {
        d.push(0x90);
    }
    d.extend_from_slice(&[0xb8, 0x0d, 0x00, 0x00, 0x00, 0xc3]); // mov eax,13; ret
    // file must cover the declared filesize or the loader skips the copy
    while d.len() < 792 {
        d.push(0);
    }
    d
}

#[test]
fn objc_extracts_classes_methods_and_selectors() {
    use tacho_lib::macho::objc::ObjcInfo;
    let data = build_objc_dylib();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    let info: ObjcInfo = tacho_lib::macho::objc::extract(&img, &data);
    assert_eq!(info.classes.len(), 2, "class plus its metaclass");
    assert_eq!(info.classes[0].name, "MyClass");
    let m: Vec<(String, u64)> = info.classes[0]
        .methods
        .iter()
        .map(|m| (m.sel.clone(), m.imp))
        .collect();
    assert_eq!(info.classes[0].vmaddr, 440);
    assert_eq!(info.classes[0].meta_vmaddr, 660);
    assert_eq!(m, vec![("init".to_string(), 584)]);
    let mm: Vec<(String, u64)> = info.classes[1]
        .methods
        .iter()
        .map(|m| (m.sel.clone(), m.imp))
        .collect();
    assert_eq!(info.classes[1].vmaddr, 660);
    assert_eq!(info.classes[1].meta_vmaddr, 0);
    assert_eq!(mm, vec![("alloc".to_string(), 776)]);
    assert_eq!(info.selectors, vec!["alloc"]);
    assert_eq!(info.method_names, vec!["alloc", "init"]);
    // the bridge table carries the same data as JSON
    let js = info.to_json();
    assert!(js.contains("\"name\": \"MyClass\""));
    assert!(js.contains("0x248"));
    assert!(js.contains("0x308"));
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
fn entry_transfer_guest_exits_42() {
    use tacho_lib::macho::loader;
    let data = build_run_exec();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    let code = loader::run_in_child(&img, &data).expect("guest must run");
    assert_eq!(code, 42);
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
/// uleb128 writer for hand-built export tries and chain entries.
fn put_uleb(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

/// Export trie with a single regular symbol at `addr`.
fn export_trie_two(n1: &str, a1: u64, n2: &str, a2: u64) -> Vec<u8> {
    let mut trie = Vec::new();
    trie.push(0x00); // root: no terminal data
    trie.push(0x02); // two edges
    let mut terms: Vec<Vec<u8>> = Vec::new();
    for addr in [a1, a2] {
        let mut term = Vec::new();
        term.push(0x00); // EXPORT_SYMBOL_FLAGS_KIND_REGULAR
        put_uleb(addr, &mut term);
        terms.push(term);
    }
    // children follow both edges: child i at root + edge bytes + sum(sizes)
    let child1 = 2 + (n1.len() + 2) + (n2.len() + 2);
    let child2 = child1 + terms[0].len() + 2;
    trie.extend_from_slice(n1.as_bytes());
    trie.push(0);
    trie.push(child1 as u8);
    trie.extend_from_slice(n2.as_bytes());
    trie.push(0);
    trie.push(child2 as u8);
    for term in &terms {
        trie.push(term.len() as u8);
        trie.extend_from_slice(term);
        trie.push(0x00); // terminal nodes still carry an edge count (zero)
    }
    trie
}

fn export_trie_one(name: &str, addr: u64) -> Vec<u8> {
    let mut trie = Vec::new();
    trie.push(0x00); // root: no terminal data
    trie.push(0x01); // one edge
    trie.extend_from_slice(name.as_bytes());
    trie.push(0); // NUL-terminated edge label
    trie.push((name.len() + 4) as u8); // child node offset (2 hdr + len + NUL + this byte)
    let mut child = Vec::new();
    let mut term = Vec::new();
    term.push(0x00); // EXPORT_SYMBOL_FLAGS_KIND_REGULAR
    put_uleb(addr, &mut term);
    child.push(term.len() as u8);
    child.extend_from_slice(&term);
    child.push(0x00); // terminal nodes still carry an edge count (zero)
    trie.extend_from_slice(&child);
    trie
}

/// A thin MH_EXECUTE image with __TEXT at 0x100000 and __DATA at 0x200000,
/// classic dyld_info bind stream, and one exported symbol _Foo at the
/// image base. Used for bind application tests.
fn build_bind_exec() -> Vec<u8> {
    let mut d = Vec::new();
    put_u32(0xfeed_facf, &mut d);
    put_u32(0x0100_0007, &mut d); // cputype x86_64
    put_u32(3, &mut d); // cpusubtype
    put_u32(2, &mut d); // MH_EXECUTE
    put_u32(4, &mut d); // ncmds
    put_u32(208, &mut d); // 72 + 72 + 48 + 16
    put_u32(0, &mut d);
    put_u32(0, &mut d);

    for (segname, vmaddr, filesize) in [
        (b"__TEXT\0\0\0\0\0\0\0\0\0\0", 0x10_0000u64, 512u64),
        (b"__DATA\0\0\0\0\0\0\0\0\0\0", 0x20_0000u64, 16u64),
    ] {
        let mut seg = Vec::new();
        put_u32(0x19, &mut seg);
        put_u32(72, &mut seg);
        seg.extend_from_slice(segname);
        seg.extend_from_slice(&vmaddr.to_le_bytes());
        seg.extend_from_slice(&filesize.to_le_bytes()); // vmsize
        seg.extend_from_slice(&(if vmaddr == 0x10_0000 { 0u64 } else { 512u64 }).to_le_bytes());
        seg.extend_from_slice(&filesize.to_le_bytes());
        put_u32(7, &mut seg);
        put_u32(if vmaddr == 0x10_0000 { 5 } else { 3 }, &mut seg);
        put_u32(0, &mut seg);
        put_u32(0, &mut seg);
        d.extend_from_slice(&seg);
    }
    // LC_DYLD_INFO, bind stream patched below
    let di_pos = d.len();
    put_u32(0x20, &mut d); // LC_DYLD_INFO
    put_u32(48, &mut d); // cmdsize
    for _ in 0..10 {
        put_u32(0, &mut d);
    }
    // LC_DYLD_EXPORTS_TRIE, offsets patched below
    let et_pos = d.len();
    put_u32(0x8000_0033, &mut d); // LC_DYLD_EXPORTS_TRIE
    put_u32(16, &mut d); // cmdsize
    for _ in 0..2 {
        put_u32(0, &mut d);
    }
    assert_eq!(d.len(), 240);

    let trie = export_trie_one("_Foo", 0x10_0000);
    let trie_off = d.len() as u32;
    d.extend_from_slice(&trie);

    // bind stream: bind __DATA slot 0 to self "_Foo", slot 8 to weak
    // "_Bar" that nothing provides
    while d.len() < 256 {
        d.push(0);
    }
    let bind_off = d.len() as u32;
    let mut bs: Vec<u8> = vec![0x40]; // SET_SYMBOL_TRAILING_FLAGS_IMM
    bs.extend_from_slice(b"_Foo\0");
    bs.push(0x71); // SET_SEGMENT_AND_OFFSET_ULEB, segment 1
    bs.push(0x00);
    bs.push(0x80); // DO_BIND
    bs.push(0x41); // weak symbol flag
    bs.extend_from_slice(b"_Bar\0");
    bs.push(0x71);
    bs.push(0x08);
    bs.push(0x80);
    d.extend_from_slice(&bs);

    // __DATA contents: two zero slots
    while d.len() < 512 {
        d.push(0);
    }
    d.extend_from_slice(&[0u8; 16]);

    d[di_pos + 16..di_pos + 20].copy_from_slice(&bind_off.to_le_bytes());
    d[di_pos + 20..di_pos + 24].copy_from_slice(&(bs.len() as u32).to_le_bytes());
    d[et_pos + 8..et_pos + 12].copy_from_slice(&trie_off.to_le_bytes());
    d[et_pos + 12..et_pos + 16].copy_from_slice(&(trie.len() as u32).to_le_bytes());
    d
}

#[test]
fn binds_resolve_self_exports_and_report_missing() {
    use tacho_lib::macho::loader;
    let data = build_bind_exec();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    let m = loader::map_image_with(&img, &data, Some(0x100000)).unwrap();
    assert_eq!(m.slide, 0);
    let noop: loader::Resolver<'_> = &|_l, _n| None;
    let counts = loader::apply_binds(&img, &data, &m, noop);

    assert_eq!(counts.resolved, 1, "self export must resolve");
    assert_eq!(counts.weak_unresolved, 1, "weak absent must be tolerated");
    assert!(counts.missing.is_empty(), "weak unresolved is not a missing strong import");
    let slot0 = unsafe { std::ptr::read_volatile((m.base as u64 + 0x100000) as *const u64) };
    assert_eq!(slot0, 0x10_0000, "self bind writes the slid vmaddr");
    let slot1 = unsafe { std::ptr::read_volatile((m.base as u64 + 0x100008) as *const u64) };
    assert_eq!(slot1, 0, "unresolved weak binds are zeroed");
}

/// Executable with chained fixups (PTR_64_OFFSET): a rebase chain entry
/// and a bind chain entry into __DATA, standard dyld encoding.
fn build_chained_exec() -> Vec<u8> {
    let mut d = Vec::new();
    put_u32(0xfeed_facf, &mut d);
    put_u32(0x0100_0007, &mut d);
    put_u32(3, &mut d);
    put_u32(2, &mut d); // MH_EXECUTE
    put_u32(4, &mut d); // ncmds
    put_u32(208, &mut d);
    put_u32(0, &mut d);
    put_u32(0, &mut d);

    for (segname, vmaddr, filesize) in [
        (b"__TEXT\0\0\0\0\0\0\0\0\0\0", 0x10_0000u64, 512u64),
        (b"__DATA\0\0\0\0\0\0\0\0\0\0", 0x20_0000u64, 24u64),
    ] {
        let mut seg = Vec::new();
        put_u32(0x19, &mut seg);
        put_u32(72, &mut seg);
        seg.extend_from_slice(segname);
        seg.extend_from_slice(&vmaddr.to_le_bytes());
        seg.extend_from_slice(&filesize.to_le_bytes());
        seg.extend_from_slice(&(if vmaddr == 0x10_0000 { 0u64 } else { 512u64 }).to_le_bytes());
        seg.extend_from_slice(&filesize.to_le_bytes());
        put_u32(7, &mut seg);
        put_u32(if vmaddr == 0x10_0000 { 5 } else { 3 }, &mut seg);
        put_u32(0, &mut seg);
        put_u32(0, &mut seg);
        d.extend_from_slice(&seg);
    }
    let cf_pos = d.len();
    put_u32(0x8000_0034, &mut d); // LC_DYLD_CHAINED_FIXUPS
    put_u32(16, &mut d); // cmdsize
    for _ in 0..2 {
        put_u32(0, &mut d);
    }
    let et_pos = d.len();
    put_u32(0x8000_0033, &mut d); // LC_DYLD_EXPORTS_TRIE
    put_u32(16, &mut d); // cmdsize
    for _ in 0..2 {
        put_u32(0, &mut d);
    }

    let trie = export_trie_two("_Foo", 0x10_0000, "_Foo2", 0x10_0004);
    let trie_off = d.len() as u32;
    d.extend_from_slice(&trie);
    // chained fixups blob
    let cf_off = d.len() as u32;
    let mut blob: Vec<u8> = Vec::new();
    // header: version, starts_off, imports_off, symbols_off, count, fmt, symfmt
    blob.extend_from_slice(&0u32.to_le_bytes()); // version
    blob.extend_from_slice(&28u32.to_le_bytes()); // starts_offset
    blob.extend_from_slice(&64u32.to_le_bytes()); // imports_offset
    blob.extend_from_slice(&72u32.to_le_bytes()); // symbols_offset
    blob.extend_from_slice(&2u32.to_le_bytes()); // imports_count
    blob.extend_from_slice(&1u32.to_le_bytes()); // imports_format: DYLD_CHAINED_IMPORT (1-based)
    blob.extend_from_slice(&0u32.to_le_bytes()); // symbols_format
    assert_eq!(blob.len(), 28);
    // starts_in_image: seg_count, seg_info_offset[1]
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&8u32.to_le_bytes()); // segment table at blob+28+8
    // starts_in_segment, real dyld layout: size, page_size, segment_index,
    // segment_offset u32, pointer_format u32, reserved u32, count, starts[]
    blob.extend_from_slice(&24u32.to_le_bytes()); // size = 22 + 2*pages
    blob.extend_from_slice(&4096u16.to_le_bytes()); // page size
    blob.extend_from_slice(&0u16.to_le_bytes()); // segment_index
    blob.extend_from_slice(&0x10_0000u32.to_le_bytes()); // segment_offset: vm - mach header
    blob.extend_from_slice(&0u32.to_le_bytes()); // DYLD_CHAINED_PTR_64_OFFSET
    blob.extend_from_slice(&0u32.to_le_bytes()); // reserved
    blob.extend_from_slice(&1u16.to_le_bytes()); // page_starts_count
    blob.extend_from_slice(&0u16.to_le_bytes()); // page 0 starts at offset 0
    assert_eq!(blob.len(), 60);
    while blob.len() < 64 {
        blob.push(0);
    }
    // import records: ord 0 (self), name offsets relative to the symbol
    // pool; the second exercises bit 9 (the 23-bit name_offset field)
    blob.extend_from_slice(&0u32.to_le_bytes()); // _Foo at pool+0
    blob.extend_from_slice(&((77u32 << 9) | 0u32).to_le_bytes()); // _Foo2 at pool+77
    assert_eq!(blob.len(), 72);
    blob.extend_from_slice(b"_Foo\0");
    while blob.len() < 72 + 77 {
        blob.push(0);
    }
    blob.extend_from_slice(b"_Foo2\0");
    d.extend_from_slice(&blob);

    // __DATA: three encoded chain entries, dyld PTR_64_OFFSET layout:
    // bind bit 63, ordinal in the low 24 bits, next 12 bits at 51..63
    // with a 4-byte stride
    while d.len() < 512 {
        d.push(0);
    }
    let target = 0x10_0000u64; // __DATA vm offset from the mach header
    let rebase = (2u64 << 51) | target; // next=2 slots (8 bytes) ahead, bind=0
    d.extend_from_slice(&rebase.to_le_bytes());
    let chained_bind = (2u64 << 51) | (1u64 << 63); // import 0, next=2
    d.extend_from_slice(&chained_bind.to_le_bytes());
    let chained_bind2 = (1u64 << 63) | 1; // import 1, next=0: chain end
    d.extend_from_slice(&chained_bind2.to_le_bytes());

    d[cf_pos + 8..cf_pos + 12].copy_from_slice(&cf_off.to_le_bytes());
    d[cf_pos + 12..cf_pos + 16].copy_from_slice(&(blob.len() as u32).to_le_bytes());
    d[et_pos + 8..et_pos + 12].copy_from_slice(&trie_off.to_le_bytes());
    d[et_pos + 12..et_pos + 16].copy_from_slice(&(trie.len() as u32).to_le_bytes());
    d
}

#[test]
fn chained_fixups_apply_rebases_and_binds() {
    use tacho_lib::macho::loader;
    let data = build_chained_exec();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    let m = loader::map_image_with(&img, &data, Some(0x100000)).unwrap();
    let noop: loader::Resolver<'_> = &|_l, _n| None;
    let counts = loader::apply_chained_fixups(&img, &data, &m, noop);
    assert_eq!(counts.resolved, 3, "rebase plus two chained self binds");
    let slot0 = unsafe { std::ptr::read_volatile((m.base as u64 + 0x100000) as *const u64) };
    assert_eq!(slot0, 0x20_0000, "PTR_64_OFFSET rebase restores the vmaddr");
    let slot1 = unsafe { std::ptr::read_volatile((m.base as u64 + 0x100008) as *const u64) };
    assert_eq!(slot1, 0x10_0000, "chained bind resolves against self exports");
    let slot2 = unsafe { std::ptr::read_volatile((m.base as u64 + 0x100010) as *const u64) };
    assert_eq!(slot2, 0x10_0004, "bind name offset honors the 23-bit field");
}

#[test]
fn bridge_dispatch_calls_real_imps() {
    use tacho_lib::macho::{bridge, loader};
    let data = build_objc_dylib();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    let m = loader::map_image(&img, &data).unwrap();
    loader::apply_rebases(&img, &data, &m);
    loader::seal_protections(&m);
    let rt = bridge::build(&img, &data, &m);
    assert_eq!(rt.classes.len(), 2);
    let cls_addr = bridge::class_by_name(&rt, "MyClass")
        .expect("class lookup must skip the metaclass");
    let meta_addr = cls_addr + 660 - 440;
    assert!(rt.is_meta.contains(&meta_addr));
    eprintln!("dbg: cls={cls_addr:#x} keys={:?}", rt.classes.iter().map(|(a,c)|(a, c.name.clone(), c.methods.clone())).collect::<Vec<_>>());
    unsafe {
        let sel_alloc = bridge::tacho_sel_registerName(b"alloc\0".as_ptr());
        let sel_init = bridge::tacho_sel_registerName(b"init\0".as_ptr());
        // a fake instance whose isa is the class
        let inst = Box::into_raw(Box::new([cls_addr as u64; 1]));
        let obj = inst as usize;
        let r = bridge::dispatch_with(Some(&rt), obj, sel_init, 0, 0);
        assert_eq!(r, 11, "instance method dispatches through the class");
        let r = bridge::dispatch_with(Some(&rt), obj, sel_alloc, 0, 0);
        assert_eq!(r, 0, "the class itself has no instance +alloc");
        // the class object dispatches through its metaclass
        let r = bridge::dispatch_with(Some(&rt), cls_addr, sel_alloc, 0, 0);
        assert_eq!(r, 13, "class method dispatches through the metaclass");
        let r = bridge::dispatch_with(Some(&rt), cls_addr, sel_init, 0, 0);
        assert_eq!(r, 0, "the metaclass has no -init");
        let r = bridge::dispatch_with(Some(&rt), cls_addr, 0, 0, 0);
        assert_eq!(r, 0, "null selector dispatches nothing");
        let r = bridge::dispatch_with(Some(&rt), 0, sel_alloc, 0, 0);
        assert_eq!(r, 0, "nil object returns nil");
        drop(Box::from_raw(inst));
    }
}

#[test]
fn bridge_call_in_child_dispatches_in_child() {
    use tacho_lib::macho::loader;
    let data = build_objc_dylib();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    let code = loader::bridge_call_in_child(&img, &data, "MyClass", "alloc")
        .expect("child dispatch must run");
    assert_eq!(code, 13, "class method dispatches via the metaclass");
    let code = loader::bridge_call_in_child(&img, &data, "MyClass", "init")
        .expect("child dispatch must run");
    assert_eq!(code, 0, "class object has no -init");
    let code = loader::bridge_call_in_child(&img, &data, "MyClass", "nope")
        .expect("child dispatch must run");
    assert_eq!(code, 0, "unknown selector yields nil");
    let r = loader::bridge_call_in_child(&img, &data, "NoSuchClass", "alloc");
    assert!(matches!(r, Ok(128)), "unknown class is reported distinctly");
}

/// A tiny executable that calls through a bind slot at vm 0x200000 and
/// exits with whatever the callee returned: entry does
/// `call [rip+rel] ; mov edi,eax ; mov eax,60 ; syscall`.
fn build_call_exec() -> Vec<u8> {
    let mut d = Vec::new();
    put_u32(0xfeed_facf, &mut d);
    put_u32(0x0100_0007, &mut d);
    put_u32(3, &mut d);
    put_u32(2, &mut d); // MH_EXECUTE
    put_u32(5, &mut d); // ncmds
    put_u32(260, &mut d); // 72+72+44+48+24
    put_u32(0, &mut d);
    put_u32(0, &mut d);
    // __TEXT at 0x100000, entry code; __DATA at 0x200000, bind slot
    for (segname, vmaddr, filesize, fileoff, initprot) in [
        (b"__TEXT\0\0\0\0\0\0\0\0\0\0", 0x10_0000u64, 336u64, 0u64, 7u32),
        (b"__DATA\0\0\0\0\0\0\0\0\0\0", 0x20_0000u64, 16u64, 340u64, 3u32),
    ] {
        let mut seg = Vec::new();
        put_u32(0x19, &mut seg);
        put_u32(72, &mut seg);
        seg.extend_from_slice(segname);
        seg.extend_from_slice(&vmaddr.to_le_bytes());
        seg.extend_from_slice(&filesize.to_le_bytes());
        seg.extend_from_slice(&fileoff.to_le_bytes());
        seg.extend_from_slice(&filesize.to_le_bytes());
        put_u32(7, &mut seg);
        put_u32(initprot, &mut seg);
        put_u32(0, &mut seg);
        put_u32(0, &mut seg);
        d.extend_from_slice(&seg);
    }
    // LC_LOAD_DYLIB "@rpath/Dep.dylib"
    let mut ld = Vec::new();
    put_u32(0xc, &mut ld);
    put_u32(44, &mut ld);
    put_u32(24, &mut ld); // name offset
    put_u32(0, &mut ld); // timestamp
    put_u32(0, &mut ld); // current version
    put_u32(0, &mut ld); // compat version
    ld.extend_from_slice(b"@rpath/Dep.dylib\0\0\0\0"); // 17 -> 20 bytes
    d.extend_from_slice(&ld);
    assert_eq!(d.len(), 220);
    let di_pos = d.len();
    put_u32(0x20, &mut d); // LC_DYLD_INFO
    put_u32(48, &mut d); // cmdsize
    for _ in 0..10 {
        put_u32(0, &mut d);
    }
    // LC_MAIN: entry at file offset 292 (past the load commands)
    put_u32(0x8000_0028, &mut d);
    put_u32(24, &mut d);
    d.extend_from_slice(&292u64.to_le_bytes());
    d.extend_from_slice(&0u64.to_le_bytes());
    assert_eq!(d.len(), 292);

    // entry code at 292 (vm 0x100124): call [rip+rel32] -> 0x200000,
    // then exit(rax)
    let entry_vm = 0x10_0000u64 + 292;
    let rel = (0x20_0000i64 - (entry_vm as i64 + 6)) as i32;
    let mut code: Vec<u8> = vec![0xff, 0x15, 0, 0, 0, 0];
    code[2..6].copy_from_slice(&rel.to_le_bytes());
    code.extend_from_slice(&[0x89, 0xc7]); // mov edi, eax
    code.extend_from_slice(&[0xb8, 0x3c, 0x00, 0x00, 0x00]); // mov eax,60
    code.extend_from_slice(&[0x0f, 0x05]); // syscall
    d.extend_from_slice(&code);
    assert_eq!(d.len(), 307);

    // bind stream: __DATA slot 0 (vm 0x200000) <- Dep.dylib!_DepFn
    while d.len() < 312 {
        d.push(0);
    }
    let bind_off = d.len() as u32;
    let mut bs: Vec<u8> = vec![0x11]; // SET_DYLIB_ORDINAL_IMM 1
    bs.push(0x40); // SET_SYMBOL_TRAILING_FLAGS_IMM
    bs.extend_from_slice(b"_DepFn\0");
    bs.push(0x71); // SET_SEGMENT_AND_OFFSET seg 1
    bs.push(0x00);
    bs.push(0x80); // DO_BIND
    d.extend_from_slice(&bs);
    d[di_pos + 16..di_pos + 20].copy_from_slice(&bind_off.to_le_bytes());
    d[di_pos + 20..di_pos + 24].copy_from_slice(&(bs.len() as u32).to_le_bytes());

    // __DATA slot contents (fileoff 340)
    while d.len() < 340 + 16 {
        d.push(0);
    }
    d
}

/// The dependency dylib: exports _DepFn at vm 32, whose code returns 9.
fn build_dep_dylib() -> Vec<u8> {
    let mut d = Vec::new();
    put_u32(0xfeed_facf, &mut d);
    put_u32(0x0100_0007, &mut d);
    put_u32(3, &mut d);
    put_u32(6, &mut d); // MH_DYLIB
    put_u32(3, &mut d); // ncmds
    put_u32(132, &mut d); // 72+44+16
    put_u32(0, &mut d);
    put_u32(0, &mut d);
    let mut seg = Vec::new();
    put_u32(0x19, &mut seg);
    put_u32(72, &mut seg);
    seg.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
    seg.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
    seg.extend_from_slice(&64u64.to_le_bytes()); // vmsize
    seg.extend_from_slice(&164u64.to_le_bytes()); // fileoff: past the cmds
    seg.extend_from_slice(&64u64.to_le_bytes()); // filesize
    put_u32(7, &mut seg);
    put_u32(5, &mut seg);
    put_u32(0, &mut seg);
    put_u32(0, &mut seg);
    d.extend_from_slice(&seg);
    // LC_ID_DYLIB "@rpath/Dep.dylib"
    let mut id = Vec::new();
    put_u32(0xd, &mut id);
    put_u32(44, &mut id);
    put_u32(24, &mut id);
    put_u32(0, &mut id);
    put_u32(0, &mut id);
    put_u32(0, &mut id);
    id.extend_from_slice(b"@rpath/Dep.dylib\0\0\0\0");
    d.extend_from_slice(&id);
    let et_pos = d.len();
    put_u32(0x8000_0033, &mut d); // LC_DYLD_EXPORTS_TRIE
    put_u32(16, &mut d); // cmdsize
    for _ in 0..2 {
        put_u32(0, &mut d);
    }
    assert_eq!(d.len(), 164);
    let trie = export_trie_one("_DepFn", 32);
    let trie_off = d.len() as u32;
    d.extend_from_slice(&trie);
    d[et_pos + 8..et_pos + 12].copy_from_slice(&trie_off.to_le_bytes());
    d[et_pos + 12..et_pos + 16].copy_from_slice(&(trie.len() as u32).to_le_bytes());
    // _DepFn code at vm 32 (= file 196 with fileoff 164): return 9
    while d.len() < 196 {
        d.push(0x90);
    }
    d.extend_from_slice(&[0xb8, 0x09, 0x00, 0x00, 0x00, 0xc3]); // mov eax,9; ret
    while d.len() < 164 + 64 {
        d.push(0);
    }
    d
}


#[test]
fn closure_run_calls_into_dependency() {
    use tacho_lib::macho::loader;
    let exec = build_call_exec();
    let dep = build_dep_dylib();
    let img = tacho_lib::parse_slice_for_tests(&exec, "mem");
    let dimg = tacho_lib::parse_slice_for_tests(&dep, "mem");
    // with the dependency mapped, the bind resolves to its export and the
    // entry's call returns 9, which becomes the guest's exit status
    let code = loader::run_with_closure(&img, &exec, &[(dimg, dep)])
        .expect("closure run must succeed");
    assert_eq!(code, 9, "cross-image call through a resolved bind");
    // without it, the bind degrades to a zero-return stub
    let bare = build_call_exec();
    let code = loader::run_with_closure(&img, &bare, &[])
        .expect("stub run must not fault");
    assert_eq!(code, 0, "missing dependency returns the stub's zero");
}

#[test]
fn dump_closure_fixtures_tmp() {
    std::fs::write("/tmp/ex.bin", build_call_exec()).unwrap();
    std::fs::write("/tmp/dep.bin", build_dep_dylib()).unwrap();
}


// ---------- installer / desktop integration ----------

fn make_fake_app(dir: &std::path::Path) -> std::path::PathBuf {
    let app = dir.join("Demo.app");
    std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    std::fs::write(
        app.join("Contents/Info.plist"),
        r#"<?xml version="1.0"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Demo</string>
<key>CFBundleExecutable</key><string>demo-bin</string>
<key>CFBundleIdentifier</key><string>org.example.demo</string>
</dict></plist>
"#,
    )
    .unwrap();
    std::fs::write(app.join("Contents/MacOS/demo-bin"), b"fake").unwrap();
    app
}

#[test]
fn installer_installs_bundle_and_writes_launcher() {
    use tacho_lib::installer;
    let tmp = std::env::temp_dir().join(format!("tacho-inst-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let apps = tmp.join("Tach-O/Applications");
    let desktops = tmp.join("share/applications");
    let src = make_fake_app(&tmp);
    let out = installer::install(&src, &apps, &desktops, "tacho").expect("install ok");
    assert_eq!(out.name, "Demo");
    assert_eq!(out.app_dir, apps.join("Demo.app"));
    assert!(apps.join("Demo.app/Contents/MacOS/demo-bin").exists());
    assert_eq!(out.exec_path, apps.join("Demo.app/Contents/MacOS/demo-bin"));
    let dt = std::fs::read_to_string(out.desktop_path.clone()).unwrap();
    assert!(out.desktop_path.ends_with("share/applications/tach-o-Demo.desktop"));
    assert!(dt.contains("[Desktop Entry]"));
    assert!(dt.contains("Name=Demo"));
    assert!(dt.contains("Exec=tacho launch \""));
    assert!(dt.contains("demo-bin\""));
    // reinstall replaces the old copy instead of failing
    let out2 = installer::install(&src, &apps, &desktops, "tacho").expect("reinstall ok");
    assert_eq!(out2.app_dir, apps.join("Demo.app"));
}

#[test]
fn installer_reports_failure_with_log() {
    use tacho_lib::installer;
    let tmp = std::env::temp_dir().join(format!("tacho-inst2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let bad = tmp.join("not-a-dmg.txt");
    std::fs::write(&bad, b"garbage").unwrap();
    let f = installer::install(
        &bad,
        &tmp.join("apps"),
        &tmp.join("desktops"),
        "tacho",
    )
    .expect_err("non-dmg input must fail");
    assert!(f.log.iter().any(|l| l.contains("error:")));
    assert!(f.log.iter().any(|l| l.contains("not a .dmg")));
}

#[test]
fn installer_gui_mime_entry_registers_dmg_handler() {
    use tacho_lib::installer;
    let tmp = std::env::temp_dir().join(format!("tacho-inst3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let p = installer::integrate_gui(&tmp, "tach-o-gui").expect("integrate ok");
    assert!(p.ends_with("tach-o-gui.desktop"));
    let dt = std::fs::read_to_string(&p).unwrap();
    assert!(dt.contains("MimeType=application/x-apple-diskimage"));
    assert!(dt.contains("Exec=tach-o-gui"));
}

#[test]
fn installer_quotes_paths_for_desktop_exec() {
    use tacho_lib::installer;
    let q = installer::exec_quote(std::path::Path::new("/home/u/My Apps/Demo.app"));
    assert_eq!(q, "\"/home/u/My Apps/Demo.app\"");
    let q2 = installer::exec_quote(std::path::Path::new("/tmp/a\"b"));
    assert_eq!(q2, "\"/tmp/a\\\"b\"");
}

#[test]
fn installer_preserves_framework_symlinks() {
    use tacho_lib::installer;
    let tmp = std::env::temp_dir().join(format!("tacho-inst4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    // bundle with a framework-versioned symlink layout, like every macOS
    // framework: Versions/Current -> A plus top-level links into it
    let app = tmp.join("Link.app");
    std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    std::fs::write(
        app.join("Contents/Info.plist"),
        r#"<?xml version="1.0"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Link</string>
<key>CFBundleExecutable</key><string>link-bin</string>
</dict></plist>"#,
    )
    .unwrap();
    std::fs::write(app.join("Contents/MacOS/link-bin"), b"fake").unwrap();
    let fw = app.join("Contents/Frameworks/Fw.framework");
    std::fs::create_dir_all(fw.join("Versions/A/Resources")).unwrap();
    std::fs::write(fw.join("Versions/A/Fw"), b"lib").unwrap();
    std::fs::write(fw.join("Versions/A/Resources/Info.plist"), b"<plist/>").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("A", fw.join("Versions/Current")).unwrap();
        std::os::unix::fs::symlink("Versions/Current/Fw", fw.join("Fw")).unwrap();
        std::os::unix::fs::symlink(
            "Versions/Current/Resources",
            fw.join("Resources"),
        )
        .unwrap();
    }
    let apps = tmp.join("Tach-O/Applications");
    let out =
        installer::install(&app, &apps, &tmp.join("share/applications"), "tacho")
            .expect("install with symlinks ok");
    #[cfg(unix)]
    {
        let installed = apps.join("Link.app/Contents/Frameworks/Fw.framework");
        // links preserved as links, not resolved into copies
        let md = std::fs::symlink_metadata(installed.join("Fw")).unwrap();
        assert!(md.file_type().is_symlink());
        assert_eq!(
            std::fs::read_link(installed.join("Fw")).unwrap(),
            std::path::PathBuf::from("Versions/Current/Fw")
        );
        assert_eq!(
            std::fs::read_link(installed.join("Versions/Current")).unwrap(),
            std::path::PathBuf::from("A")
        );
        // and the links still resolve to the real payload
        assert_eq!(std::fs::read(installed.join("Fw")).unwrap(), b"lib");
        assert_eq!(
            std::fs::read(installed.join("Resources/Info.plist")).unwrap(),
            b"<plist/>"
        );
    }
}

#[test]
fn bundle_libraries_find_frameworks_through_symlinks() {
    use tacho_lib::bundle;
    use std::path::PathBuf;
    let tmp = std::env::temp_dir().join(format!("tacho-libs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let app = tmp.join("Demo.app");
    std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    std::fs::write(app.join("Contents/Info.plist"), "<plist/>").unwrap();
    // macOS framework layout: payload in Versions/A, aliases on top
    let fw = app.join("Contents/Frameworks/Fw.framework");
    std::fs::create_dir_all(fw.join("Versions/A/Resources")).unwrap();
    std::fs::write(fw.join("Versions/A/Fw"),
                   b"\xcf\xfa\xed\xfe(payload)").unwrap();
    std::os::unix::fs::symlink("A", fw.join("Versions/Current")).unwrap();
    std::os::unix::fs::symlink("Versions/Current/Fw", fw.join("Fw")).unwrap();
    // a loose dylib next to the framework, and a non-Mach-O file to skip
    std::fs::create_dir_all(app.join("Contents/Frameworks")).unwrap();
    std::fs::write(app.join("Contents/Frameworks/Extra.dylib"),
                   b"\xcf\xfa\xed\xfe(extra)").unwrap();
    std::fs::write(app.join("Contents/Frameworks/notes.txt"), b"not macho").unwrap();
    let libs = bundle::bundle_libraries(&app);
    assert_eq!(libs.len(), 2, "framework payload + loose dylib, deduped: {libs:?}");
    let canon: Vec<PathBuf> = libs.iter()
        .map(|p| std::fs::canonicalize(p).unwrap())
        .collect();
    // the framework payload appears exactly once (Fw and Versions/A/Fw
    // are the same file), regardless of which alias survived the sort
    assert!(canon.contains(&fw.join("Versions/A/Fw").canonicalize().unwrap()));
    assert!(canon.contains(&app.join("Contents/Frameworks/Extra.dylib")
        .canonicalize().unwrap()));
}

/// Like build_run_exec but the guest dereferences null at entry: exactly
/// what a real macOS binary does when its runtime glue is stubbed out.
fn build_fault_exec() -> Vec<u8> {
    const ENTRY_OFF: u64 = 256;
    let mut d = Vec::new();
    put_u32(0xfeed_facf, &mut d); // magic
    put_u32(0x0100_0007, &mut d); // cputype x86_64
    put_u32(3, &mut d); // cpusubtype
    put_u32(2, &mut d); // MH_EXECUTE
    put_u32(2, &mut d); // ncmds
    put_u32(96, &mut d); // 72 + 24
    put_u32(0, &mut d); // flags
    put_u32(0, &mut d); // reserved

    // __TEXT only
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
    d.extend_from_slice(&seg);

    // LC_MAIN
    put_u32(0x8000_0028, &mut d);
    put_u32(24, &mut d);
    d.extend_from_slice(&ENTRY_OFF.to_le_bytes()); // entryoff
    d.extend_from_slice(&0u64.to_le_bytes()); // stacksize

    // guest code: mov rax, [0] -> SIGSEGV with fault address 0
    while d.len() < ENTRY_OFF as usize {
        d.push(0x90); // nop padding
    }
    d.extend_from_slice(&[0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00]);
    d
}

#[test]
fn guest_faults_become_coded_exits() {
    use tacho_lib::macho::loader;
    let data = build_fault_exec();
    let img = tacho_lib::parse_slice_for_tests(&data, "mem");
    // the child installs a SIGSEGV handler before the jump: the fault at
    // guest pc becomes exit(128+11) with the fault line on stderr, so the
    // parent can report a code instead of a bare kill
    let code = loader::run_in_child(&img, &data)
        .expect("fault handler converts the signal into an exit code");
    assert_eq!(code, 128 + 11);
}
