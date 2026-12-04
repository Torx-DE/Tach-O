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
    move |lib, sym| {
        for (i, dep) in deps.iter().enumerate() {
            if dep_matches(dep, lib) {
                if let Some(a) = dep_export(dep, slides[i], sym) {
                    return Some(a);
                }
            }
        }
        if let Some((_, addr)) =
            bridge::runtime_symbols().into_iter().find(|(n, _)| *n == sym)
        {
            return Some(addr as u64);
        }
        Some(stubs.intern(sym))
    }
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
