//! Tach-O: open reimplementation of the Cutefish reef core (Mach-O loader tooling).
//!
//! Subcommands (mirroring reef's own CLI surface):
//!   info <macho>                     dump header/segments/dylibs/rpaths
//!   imports <macho>                  list imported symbols (bind / chained fixups)
//!   exports <macho>                  walk the export trie
//!   env <app.app>                    show CFBundleIdentifier / LSEnvironment
//!                                    (what reef exports into the process)
//!   list-missing [--root DIR] [--json] <program-or-.app>
//!                                    dependency closure and absent libraries
//!   map [--child] <macho>            segment mapping dry run, optionally forked
//!   sandbox <path> <cmd>             landlock fs restriction, then run
//!   objc <macho>                     ObjC classes, selectors, metadata pools
//!   stubs [--root DIR] <macho>       imports that would need stubs

use tacho_lib::{bundle, installer, macho, macho::bridge, sandbox, scan};

use macho::{bind, loader, FatFile, MachError, CPU_X86_64};
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// println that ignores write errors (e.g. SIGPIPE when piping to head)
macro_rules! outln {
    ($($t:tt)*) => {{
        let mut o = std::io::stdout();
        let _ = writeln!(o, $($t)*);
    }};
}
macro_rules! outp {
    ($($t:tt)*) => {{
        let mut o = std::io::stdout();
        let _ = write!(o, $($t)*);
        let _ = o.flush();
    }};
}

fn die(msg: &str) -> ! {
    eprintln!("tacho: {msg}");
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        std::process::exit(2);
    }
    match args[0].as_str() {
        "info" => cmd_info(&args[1..]),
        "imports" => cmd_imports(&args[1..]),
        "exports" => cmd_exports(&args[1..]),
        "env" => cmd_env(&args[1..]),
        "list-missing" => cmd_list_missing(&args[1..]),
        "map" => cmd_map(&args[1..]),
        "run" => cmd_run(&args[1..]),
        "bridge" => cmd_bridge(&args[1..]),
        "sandbox" => cmd_sandbox(&args[1..]),
        "objc" => cmd_objc(&args[1..]),
        "stubs" => cmd_stubs(&args[1..]),
        "install" => cmd_install(&args[1..]),
        "launch" => cmd_launch(&args[1..]),
        "integrate" => cmd_integrate(&args[1..]),
        "--help" | "-h" | "help" => print_usage(),
        _ => die(&format!("unknown command {}", args[0])),
    }
}

fn print_usage() {
    outln!(
        "Usage: tacho <info|imports|exports|env|list-missing|map|run|bridge|sandbox|objc|stubs|install|launch|integrate> [args...]\n\
         \n\
           info <macho>\n\
           imports <macho>\n\
           exports <macho>\n\
           env <app.app>\n\
           list-missing [--root DIR] [--json] <program or .app>\n\
           map [--child] <macho>       segment mapping dry run, optionally forked\n\
           run [--lib <dylib>]... <macho or .app>\n\
                                       map the executable plus its dependency\n\
                                       closure, apply fixups, jump to entry\n\
           bridge [--call Class sel] <macho>\n\
                                       register ObjC metadata as the runtime;\n\
                                       --call dispatches a message in a child\n\
           sandbox <path> <cmd>        restrict fs access to <path>, then run <cmd>\n\
           objc [-v|--json] <macho>    classes, methods, selectors, metadata pools\n\
           stubs [--root DIR] <macho>  imports that would need zero-return stubs\n\
           install <dmg or .app>       extract (7z) and copy to ~/Tach-O/Applications,\n\
                                       write a .desktop launcher\n\
           launch [--lib <dylib>]... <app or macho>\n\
                                       start an installed app through the loader\n\
           integrate                   make the GUI the .dmg handler (double-click)"
    );

}

fn cmd_map(args: &[String]) {
    let mut child = false;
    let mut file = None;
    for a in args {
        match a.as_str() {
            "--child" => child = true,
            other => file = Some(other.to_string()),
        }
    }
    let Some(f) = file else { die("map: need a file") };
    let (data, img) = load_any(Path::new(&f));
    let res = if child {
        match loader::map_in_child(&img, &data) {
            Ok(s) => Ok(s),
            Err(e) => die(&format!("map: {e}")),
        }
    } else {
        loader::report(&img, &data)
    };
    match res {
        Ok(s) => outln!("{s}"),
        Err(e) => die(&format!("map: {e}")),
    }
}

fn cmd_objc(args: &[String]) {
    let mut verbose = false;
    let mut json = false;
    let mut file = None;
    for a in args {
        match a.as_str() {
            "-v" | "--verbose" => verbose = true,
            "--json" => json = true,
            other => file = Some(other.to_string()),
        }
    }
    let Some(f) = file else { die("objc: need a file") };
    let (data, img) = load_any(Path::new(&f));
    let info = macho::objc::extract(&img, &data);
    if json {
        outln!("{}", info.to_json());
    } else {
        outln!("{}", info.report(verbose));
    }
}

fn cmd_bridge(args: &[String]) {
    let mut call: Option<(String, String)> = None;
    let mut file = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--call" => {
                let cls = it.next().cloned().unwrap_or_default();
                let sel = it.next().cloned().unwrap_or_default();
                if cls.is_empty() || sel.is_empty() {
                    die("bridge: --call needs a class and a selector");
                }
                call = Some((cls, sel));
            }
            other => file = Some(other.to_string()),
        }
    }
    let Some(f) = file else { die("bridge: need a file") };
    let (data, img) = load_any(Path::new(&f));
    if let Some((cls, sel)) = call {
        match loader::bridge_call_in_child(&img, &data, &cls, &sel) {
            Ok(code) => outln!("dispatch {cls} {sel} -> status {code}"),
            Err(e) => die(&format!("bridge: {e}")),
        }
        return;
    }
    let m = match loader::map_image(&img, &data) {
        Ok(m) => m,
        Err(e) => die(&format!("bridge: {e}")),
    };
    let (c, mth, sels) = bridge::install(&img, &data, &m);
    outln!("registered {c} classes, {mth} methods, {sels} selectors");
    if let Some(rt) = bridge::registered() {
        for (addr, cls) in rt.classes.iter().take(5) {
            outln!("  {} at 0x{:x} ({} methods)", cls.name, addr, cls.methods.len());
        }
        let sample = bridge::runtime_symbols();
        for (name, addr) in sample {
            outln!("  {} -> 0x{:x}", name, addr);
        }
    }
}

/// A .app bundle passed to run resolves to its main executable, so
/// `tacho run CotEditor.app` works like `tacho run .../MacOS/CotEditor`.
fn resolve_run_target(p: &Path) -> PathBuf {
    if installer::is_app_dir(p) {
        let b = match bundle::load_bundle(p) {
            Ok(b) => b,
            Err(e) => die(&format!("run: {e}")),
        };
        if let Some(exec) = b.executable_path {
            return exec;
        }
        die("run: bundle has no main executable (CFBundleExecutable)");
    }
    p.to_path_buf()
}

fn cmd_run(args: &[String]) {
    let mut libs: Vec<String> = Vec::new();
    let mut file = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--lib" => libs.push(it.next().cloned().unwrap_or_default()),
            other => file = Some(other.to_string()),
        }
    }
    let Some(f) = file else { die("run: need a file") };
    let (data, img) = load_any(&resolve_run_target(&expand_tilde(&f)));
    let mut deps: Vec<(macho::Image, Vec<u8>)> = Vec::new();
    for p in &libs {
        let (dd, di) = load_any(Path::new(p));
        deps.push((di, dd));
    }
    complete_shim_closure(&img, &mut deps, "run");
    match loader::run_with_closure(&img, &data, &deps) {
        Ok(code) => outln!("guest exited with {}", code),
        Err(e) => die(&format!("run: {e}")),
    }
}

#[allow(dead_code)]
fn cmd_run_old(args: &[String]) {
    if args.is_empty() {
        die("run: need a file");
    }
    let (data, img) = load_any(Path::new(&args[0]));
    match loader::run_in_child(&img, &data) {
        Ok(code) => outln!("guest exited with status {code}"),
        Err(e) => die(&format!("run: {e}")),
    }
}

fn cmd_stubs(args: &[String]) {
    let mut root = PathBuf::from("/usr/lib/cutefish-reef");
    let mut file = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--root" => {
                root = PathBuf::from(it.next().expect("--root needs a value"));
            }
            other => file = Some(other.to_string()),
        }
    }
    let Some(f) = file else { die("stubs: need a file") };
    let groups = match scan::stub_plan(Path::new(&f), &root) {
        Ok(g) => g,
        Err(e) => die(&format!("stubs: {e}")),
    };
    for g in &groups {
        if g.resolved {
            let tag = if g.via_shim { " (shim)" } else { "" };
            outln!("{}: resolved{tag}", g.lib);
        } else {
            outln!(
                "{}: absent, {} import(s) would be stubbed",
                g.lib,
                g.symbols.len()
            );
            for sym in &g.symbols {
                outln!("  stub: {sym} -> zero-return");
            }
        }
    }
}

fn cmd_sandbox(args: &[String]) {
    if args.is_empty() {
        die("sandbox: need a path and a command");
    }
    let root = args[0].clone();
    let cmd = &args[1..];
    if cmd.is_empty() {
        die("sandbox: need a command to run");
    }
    let ver = sandbox::abi_version();
    if ver <= 0 {
        die(&format!("sandbox: landlock not available on this kernel (needs 5.13+)"));
    }
    outln!("landlock abi {ver}, restricting to {root}");
    if let Err(e) = sandbox::restrict_readonly(&[root]) {
        die(&format!("sandbox: {e}"));
    }
    let status = std::process::Command::new(&cmd[0]).args(&cmd[1..]).status();
    match status {
        Ok(st) => std::process::exit(st.code().unwrap_or(1)),
        Err(e) => die(&format!("sandbox: exec {}: {e}", cmd[0])),
    }
}

fn load_any(path: &Path) -> (Vec<u8>, macho::Image) {
    match scan::load_image(path) {
        Ok(v) => v,
        Err(MachError::FatNoSlice(cpu)) => {
            die(&format!("{}: {}", path.display(), MachError::FatNoSlice(cpu)))
        }
        Err(e) => die(&format!("{}: {}", path.display(), e)),
    }
}

fn cmd_info(args: &[String]) {
    if args.is_empty() {
        die("info: need a file");
    }
    let (data, img) = load_any(Path::new(&args[0]));
    let fat = FatFile::parse(&data).ok();
    if let Some(f) = fat {
        if !f.slices.is_empty() {
            outln!("fat file with {} slice(s):", f.slices.len());
            for (cpu, off, size) in &f.slices {
                outln!("  cpu 0x{cpu:x} offset {off} size {size}");
            }
        }
    }
    outln!("path: {}", img.path);
    outln!("cputype: 0x{:x} (x86_64 = 0x{:x})", img.cputype, CPU_X86_64);
    outln!("filetype: {}", img.filetype);
    outln!("flags: 0x{:x}", img.flags);
    if let Some(u) = img.uuid {
        let hex: Vec<String> = u.iter().map(|b| format!("{b:02x}")).collect();
        outln!("uuid: {}", hex.join(""));
    }
    if let Some((maj, min, patch)) = img.minos {
        outln!("platform: {} minos: {maj}.{min}.{patch}", img.platform.unwrap_or(0));
    }
    if let Some(e) = img.entry_off {
        outln!("entry: file offset 0x{e:x}");
    }
    outln!("segments:");
    for s in &img.segments {
        outln!(
            "  {:<16} vm 0x{:012x}-0x{:012x} file 0x{:08x} ({} bytes, {} sections, prot {:o})",
            s.name,
            s.vmaddr,
            s.vmaddr + s.vmsize,
            s.fileoff,
            s.filesize,
            s.nsects,
            s.initprot
        );
    }
    if !img.rpaths.is_empty() {
        outln!("rpaths:");
        for r in &img.rpaths {
            outln!("  {r}");
        }
    }
    outln!("dylibs:");
    for d in &img.dylibs {
        let tag = if d.weak { " (weak)" } else { "" };
        outln!("  {}{tag}", d.name);
    }
    if !img.objc_sections.is_empty() {
        outln!("objc sections: {}", img.objc_sections.join(", "));
    }
    let _ = data;
}

fn cmd_imports(args: &[String]) {
    if args.is_empty() {
        die("imports: need a file");
    }
    let (data, img) = load_any(Path::new(&args[0]));
    let ordmap = bind::ordinal_map(&img);
    let imports = bind::collect_imports(&img, &data);
    let mut uniq = std::collections::BTreeMap::new();
    for i in &imports {
        let lib = ordmap
            .get(&i.lib_ordinal)
            .cloned()
            .unwrap_or_else(|| bind::ordinal_name(i.lib_ordinal, &img, &[]));
        uniq.entry(lib)
            .or_insert_with(Vec::new)
            .push(i.name.clone());
    }
    for (lib, mut syms) in uniq {
        syms.sort();
        syms.dedup();
        outln!("{lib}: {} symbols", syms.len());
        for s in &syms {
            outln!("  {s}");
        }
    }
}

fn cmd_exports(args: &[String]) {
    let mut file = None;
    let mut use_symtab = false;
    for a in args {
        match a.as_str() {
            "--symtab" => use_symtab = true,
            v if !v.starts_with("--") => file = Some(v.to_string()),
            _ => {}
        }
    }
    let file = match file { Some(f) => f, None => die("exports: need a file") };
    let (data, img) = load_any(Path::new(&file));
    if use_symtab {
        if let Some(st) = img.symtab {
            let exps = macho::exports::parse_symtab_exports(&data, st);
            outln!("{} exports (LC_SYMTAB)", exps.len());
            for e in &exps {
                outln!("  0x{:016x} flags 0x{:x} {}", e.addr, e.flags, e.name);
            }
            return;
        }
        die("no LC_SYMTAB (stripped image)");
    }
    let trie = img
        .exports_trie
        .or_else(|| img.dyld_info.as_ref().map(|d| d.export));
    if let Some(span) = trie {
        let exps = macho::exports::parse_exports(&data, span);
        outln!("{} exports", exps.len());
        for e in &exps {
            outln!("  0x{:016x} flags 0x{:x} {}", e.addr, e.flags, e.name);
        }
    } else {
        die("no export table (LC_DYLD_EXPORTS_TRIE / LC_DYLD_INFO export span)");
    }
}

fn cmd_env(args: &[String]) {
    if args.is_empty() {
        die("env: need a .app bundle");
    }
    let p = PathBuf::from(&args[0]);
    let b = match bundle::load_bundle(&p) {
        Ok(b) => b,
        Err(e) => die(&e),
    };
    outln!("bundle: {}", b.path.display());
    if let Some(id) = &b.bundle_id {
        outln!("CFBundleIdentifier: {id}");
    }
    if let Some(ex) = &b.executable_name {
        outln!("CFBundleExecutable: {ex}");
    }
    if let Some(ep) = &b.executable_path {
        outln!("executable: {}", ep.display());
    }
    // reef exports each LSEnvironment entry into the process, per its
    // "reef: LSEnvironment %s %s" log line.
    if !b.ls_environment.is_empty() {
        outln!("LSEnvironment:");
        for (k, v) in &b.ls_environment {
            outln!("  {k}={v}");
        }
    }
    let other: Vec<(&String, &String)> = b
        .info
        .map
        .iter()
        .filter(|(k, _)| !k.contains('.'))
        .collect();
    if !other.is_empty() {
        outln!("other Info.plist keys:");
        for (k, v) in other {
            outln!("  {k} = {v}");
        }
    }
}

fn cmd_list_missing(args: &[String]) {
    let mut json = false;
    let mut root: Option<String> = None;
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--root" if i + 1 < args.len() => {
                root = Some(args[i + 1].clone());
                i += 1;
            }
            "--root" => die("--root needs a value"),
            v if v.starts_with("--root=") => root = Some(v[7..].to_string()),
            v if v.starts_with("--image-map=") => {} // accepted, ignored
            v if !v.starts_with("--") && target.is_none() => target = Some(v.to_string()),
            _ => {}
        }
        i += 1;
    }
    let target = match target { Some(t) => t, None => die("list-missing: need a program or .app") };
    let target_path = PathBuf::from(&target);

    // A .app bundle: resolve to its executable first (reef does this too).
    let start = if bundle::is_bundle_dir(&target_path) {
        match bundle::load_bundle(&target_path) {
            Ok(b) => b.executable_path.unwrap_or(target_path),
            Err(e) => die(&e),
        }
    } else {
        target_path
    };

    let shim_root = PathBuf::from(root.unwrap_or_else(|| bundle::DEFAULT_SHIM_ROOT.into()));
    let report = scan::list_missing(&start, &shim_root);
    if json {
        outp!("{}", report.to_json());
    } else {
        outln!("root: {}", report.root);
        outln!("images: {}", report.images.len());
        for img in &report.images {
            outln!("  {img}");
        }
        outln!("absent libraries: {}", report.missing.len());
        for m in &report.missing {
            if let Some(shim) = &m.shim_found {
                outln!(
                    "  {} (shim: {})",
                    m.install_name, shim
                );
            } else {
                let w = if m.weak { " (weak)" } else { "" };
                outln!(
                    "  {}{w}  referenced from {}  searched: {}",
                    m.install_name,
                    if m.referenced_from.is_empty() {
                        "<root>"
                    } else {
                        &m.referenced_from
                    },
                    m.searched.join(", ")
                );
            }
        }
        if !report.errors.is_empty() {
            outln!("errors:");
            for e in &report.errors {
                outln!("  {e}");
            }
        }
    }
}

/// Expand a leading `~/` or bare `~` to $HOME. Quoted "~" paths arrive
/// unexpanded from shells and from desktop files alike.
fn expand_tilde(p: &str) -> PathBuf {
    if p == "~" {
        return PathBuf::from(std::env::var("HOME").unwrap_or_default());
    }
    if let Some(rest) = p.strip_prefix("~/") {
        return PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(rest);
    }
    PathBuf::from(p)
}

fn cmd_install(args: &[String]) {
    if args.is_empty() {
        die("install: need a .dmg image or an .app bundle");
    }
    // reject flags instead of treating them as file names: "install -o X"
    // used to try to install a file literally named "-o"
    let mut positional: Vec<&String> = Vec::new();
    for a in args {
        if a.len() > 1 && a.starts_with('-') {
            die(&format!(
                "install: unknown flag {a} (install takes a .dmg or .app; \
                 it installs to ~/Tach-O/Applications)"
            ));
        }
        positional.push(a);
    }
    let src = expand_tilde(positional[0]);
    let (apps_root, desktop_dir) = installer::default_paths();
    match installer::install(&src, &apps_root, &desktop_dir, "tacho") {
        Ok(o) => {
            outln!("installed {} ({})", o.name, o.app_dir.display());
            outln!("launcher: {}", o.desktop_path.display());
        }
        Err(f) => {
            for l in &f.log {
                outln!("{l}");
            }
            std::process::exit(1);
        }
    }
}

fn cmd_launch(args: &[String]) {
    let mut libs: Vec<String> = Vec::new();
    let mut file = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--lib" => libs.push(it.next().cloned().unwrap_or_default()),
            other => file = Some(other.to_string()),
        }
    }
    let Some(f) = file else { die("launch: need an .app bundle or a Mach-O") };
    let p = expand_tilde(&f);
    // .app bundles: start Contents/MacOS/<CFBundleExecutable> and pick up
    // the bundle's own frameworks plus its LSEnvironment
    if installer::is_app_dir(&p) {
        let b = match bundle::load_bundle(&p) {
            Ok(b) => b,
            Err(e) => die(&format!("launch: {e}")),
        };
        for (k, v) in &b.ls_environment {
            std::env::set_var(k, v);
        }
        for lib in bundle::bundle_libraries(&p) {
            libs.push(lib.to_string_lossy().into_owned());
        }
        let Some(exec) = b.executable_path else {
            die("launch: bundle has no main executable");
        };
        return launch_exec(&exec, &libs);
    }
    launch_exec(&p, &libs)
}

/// Complete the dependency closure against the reef shim root: System
/// frameworks the bundle does not ship resolve against re-implemented
/// shims, which is what gives the guest a working AppKit bootstrap
/// (NSApplicationMain and the event loop) instead of zero-return stubs.
/// Shims pull in further shims, so iterate to a fixpoint.
fn complete_shim_closure(
    img: &macho::Image,
    deps: &mut Vec<(macho::Image, Vec<u8>)>,
    cmd: &str,
) {
    // TACHO_SHIM_ROOT overrides the install location — handy for testing
    // against an extracted reef tree without installing it
    let shim_root = std::env::var("TACHO_SHIM_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(bundle::DEFAULT_SHIM_ROOT));
    if !shim_root.is_dir() {
        return;
    }
    for _ in 0..8 {
        let add = bundle::shim_closure(img, deps, &shim_root);
        if add.is_empty() {
            break;
        }
        for p in add {
            if std::env::var("TACHO_BRIDGE_LOG").as_deref() == Ok("1") {
                outln!("stage: shim dep {}", p.display());
            }
            // load_any dies on hard errors, so any shim reaching here loads
            let (dd, di) = load_any(&p);
            deps.push((di, dd));
        }
    }
}

fn launch_exec(exec: &PathBuf, libs: &[String]) {
    let (data, img) = load_any(exec);
    let mut deps: Vec<(macho::Image, Vec<u8>)> = Vec::new();
    for l in libs {
        let path = PathBuf::from(l);
        if path.exists() {
            let (dd, di) = load_any(&path);
            deps.push((di, dd));
        } else {
            outln!("launch: dependency {} not found, skipping", path.display());
        }
    }
    complete_shim_closure(&img, &mut deps, "launch");
    match loader::run_with_closure(&img, &data, &deps) {
        Ok(code) => outln!("guest exited with status {code}"),
        Err(e) => die(&format!("launch: {e}")),
    }
}

fn cmd_integrate(_args: &[String]) {
    let (_, desktop_dir) = installer::default_paths();
    match installer::integrate_gui(&desktop_dir, "tach-o-gui") {
        Ok(p) => outln!(
            "registered {} as the .dmg handler (double-click in the file \
             manager now opens the Tach-O GUI)",
            p.display()
        ),
        Err(e) => die(&format!("integrate: {e}")),
    }
}
