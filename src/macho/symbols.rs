//! Symbol universe: what binds resolve against when the image itself
//! doesn't define the symbol. Three layers, tried in order:
//! 1. sibling images in the load closure, matched by install name,
//!    answered from their exports
//! 2. the ObjC bridge's runtime symbols (objc_msgSend and friends)
//! 3. interned zero-return stubs, so a missing framework degrades into
//!    "call goes through, returns nil" instead of an immediate fault

use crate::macho::{bridge, exports, Image};

/// A page of `xor eax,eax; ret` stubs, one per missing symbol. The page
/// is leaked for the life of the process, like a real runtime's
/// trampolines.
pub struct StubTable {
    page: usize,
    next: std::cell::Cell<usize>,
}

const STUB: &[u8] = &[0x31, 0xc0, 0xc3]; // xor eax,eax; ret

/// 1 MiB of stubs (~349k entries). A single page capped the table at
/// 1364 stubs, and real executables intern thousands at once —
/// CotEditor references 4071 missing system symbols, and the first call
/// to a stub past the page end fetched from unmapped memory.
const STUB_REGION: usize = 0x10_0000;

impl StubTable {
    /// Filled with the stub pattern while writable and then sealed
    /// read-execute: works under W^X policies that refuse RWX maps, and
    /// every stub is identical so interning never writes.
    pub fn new() -> StubTable {
        let page = libc_mmap_anon(STUB_REGION);
        unsafe {
            let mut off = 0usize;
            while off + STUB.len() <= STUB_REGION {
                std::ptr::copy_nonoverlapping(
                    STUB.as_ptr(),
                    (page + off) as *mut u8,
                    STUB.len(),
                );
                off += STUB.len();
            }
            libc_mprotect(page, STUB_REGION, PROT_READ | PROT_EXEC);
        }
        StubTable { page, next: std::cell::Cell::new(3) }
    }

    /// Base address of the stub region (for crash-reporter mapping).
    pub fn page(&self) -> usize {
        self.page
    }

    /// Length of the stub region.
    pub const fn region_len() -> usize {
        STUB_REGION
    }

    /// Address of a fresh zero-return stub. Interior mutability keeps the
    /// resolver closure a plain Fn. When the region runs out, the last
    /// stub is reused: every stub behaves identically (zero-return), so
    /// sharing one is always better than an unmapped address.
    pub fn intern(&self, _sym: &str) -> u64 {
        let n = self.next.get();
        if n + STUB.len() <= STUB_REGION {
            self.next.set(n + STUB.len());
            (self.page + n) as u64
        } else {
            (self.page + STUB_REGION - STUB.len()) as u64
        }
    }
}


fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Look up `sym` in a sibling image's exports (trie plus symtab),
/// returned as a runtime address (vmaddr + slide).
pub fn dep_export(
    dep: &(Image, Vec<u8>),
    slide: u64,
    sym: &str,
) -> Option<u64> {
    let (img, data) = dep;
    if let Some(span) = &img.exports_trie {
        for e in exports::parse_exports(data, *span) {
            if e.name == sym {
                return Some(e.addr + slide);
            }
        }
    }
    if let Some(symtab) = &img.symtab {
        for e in exports::parse_symtab_exports(data, *symtab) {
            if e.name == sym {
                return Some(e.addr + slide);
            }
        }
    }
    None
}

/// Does `dep` claim the install name `lib` (exact, basename, or suffix)?
pub fn dep_matches(dep: &(Image, Vec<u8>), lib: &str) -> bool {
    let Some(inst) = &dep.0.install_name else {
        return false;
    };
    inst == lib || basename(inst) == basename(lib) || lib.ends_with(inst)
}

/// Build the resolver closure used across the load closure. `deps` maps
/// install names to mapped dep images with their slides; unmatched and
/// missing symbols fall through to stubs, and ObjC runtime entry points
/// are always available.
pub fn closure_resolver<'a>(
    deps: &'a [(Image, Vec<u8>)],
    slides: &'a [u64],
    stubs: &'a mut StubTable,
) -> impl Fn(&str, &str) -> Option<u64> + 'a {
    // parse each dep's exports once, up front. Doing it per lookup made
    // resolution quadratic in the closure size: with the reef shims
    // loaded (90+ images, tries with tens of thousands of exports) the
    // fixup pass spun for minutes before ever reaching the entry point.
    let mut maps: Vec<std::collections::HashMap<String, u64>> = Vec::new();
    for (i, (di, dd)) in deps.iter().enumerate() {
        let mut m = std::collections::HashMap::new();
        if let Some(span) = &di.exports_trie {
            for e in exports::parse_exports(dd, *span) {
                m.entry(e.name.clone()).or_insert(e.addr + slides[i]);
            }
        }
        if let Some(symtab) = &di.symtab {
            for e in exports::parse_symtab_exports(dd, *symtab) {
                m.entry(e.name.clone()).or_insert(e.addr + slides[i]);
            }
        }
        maps.push(m);
    }
    move |lib, sym| {
        // two-level lookup: the matched dep, then what it re-exports. The
        // Foundation shim re-exports libswiftFoundation, and importers bind
        // Swift-overlay symbols against Foundation's install name — real
        // dyld follows that re-export chain, so must we.
        for (i, dep) in deps.iter().enumerate() {
            if dep_matches(dep, lib) {
                if let Some(&a) = maps[i].get(sym) {
                    return Some(a);
                }
                for rname in dep.0.dylibs.iter().filter(|d| d.reexport).map(|d| &d.name) {
                    for (j, d2) in deps.iter().enumerate() {
                        if j != i && dep_matches(d2, rname) {
                            if let Some(&a) = maps[j].get(sym) {
                                return Some(a);
                            }
                        }
                    }
                }
            }
        }
        // flat fallback across the whole closure: some shims bind against
        // a re-export chain the ordinal does not name directly
        for m in &maps {
            if let Some(&a) = m.get(sym) {
                return Some(a);
            }
        }
        if let Some(addr) = start_shim(sym) {
            return Some(addr);
        }
        if let Some((_, addr)) =
            bridge::runtime_symbols().into_iter().find(|(n, _)| *n == sym)
        {
            return Some(addr as u64);
        }
        bridge::log_miss("stub", sym, &format!("from {lib}"));
        Some(stubs.intern(sym))
    }
}

/// Guest command-line arguments the start shims answer with. Set by the
/// loader before fixup application; argv points at a leaked
/// [path, NULL] array so it stays valid for the guest's lifetime.
static GUEST_ARGC: std::sync::atomic::AtomicI32 =
    std::sync::atomic::AtomicI32::new(1);
static GUEST_ARGV: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Populate the guest's view of argc/argv (Mach-O convention: no leading
/// program name is assumed by the Swift shims; they answer verbatim).
pub fn set_guest_args(argc: i32, argv: usize) {
    use std::sync::atomic::Ordering::Relaxed;
    GUEST_ARGC.store(argc, Relaxed);
    GUEST_ARGV.store(argv as u64, Relaxed);
}

/// Shims the executable's start flow needs before any framework works:
/// the Swift `main` wrapper reads CommandLine.argc/unsafeArgv and calls
/// _exit with the result, and without real shims the zero-return stubs
/// make the glue fall through into unrelated code (the pc=0 fault).
/// NSApplicationMain and friends still stub to zero-return.
fn start_shim(sym: &str) -> Option<u64> {
    const SWIFT_ARGC: &str = "_$ss11CommandLineO4argcs5Int32VvgZ";
    const SWIFT_ARGV: &str = "_$ss11CommandLineO10unsafeArgvSpySpys4Int8VGSgGvgZ";
    match sym {
        SWIFT_ARGC => Some(shim_guest_argc as extern "C" fn() -> i32 as usize as u64),
        SWIFT_ARGV => Some(shim_guest_argv as extern "C" fn() -> usize as usize as u64),
        "_exit" | "exit" => Some(shim_guest_exit as extern "C" fn(i32) -> i32 as usize as u64),
        _ => None,
    }
}

extern "C" fn shim_guest_argc() -> i32 {
    GUEST_ARGC.load(std::sync::atomic::Ordering::Relaxed)
}

extern "C" fn shim_guest_argv() -> usize {
    GUEST_ARGV.load(std::sync::atomic::Ordering::Relaxed) as usize
}

extern "C" fn shim_guest_exit(code: i32) -> i32 {
    extern "C" {
        fn exit(code: i32) -> !;
    }
    unsafe { exit(code) }
}

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;

fn libc_mmap_anon(len: usize) -> usize {
    extern "C" {
        fn mmap(
            addr: *mut u8,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            off: i64,
        ) -> *mut u8;
    }
    const MAP_PRIVATE: i32 = 0x02;
    const MAP_ANONYMOUS: i32 = 0x20;
    let p = unsafe {
        mmap(
            std::ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if p as isize == -1 {
        Box::leak(vec![0u8; len].into_boxed_slice()).as_ptr() as usize
    } else {
        p as usize
    }
}

fn libc_mprotect(addr: usize, len: usize, prot: i32) {
    extern "C" {
        fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    }
    unsafe { mprotect(addr as *mut u8, len, prot) };
}
