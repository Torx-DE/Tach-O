//! Segment mapping dry run.
//!
//! Reads a Mach-O image, reserves an anonymous memory region covering its
//! virtual address span and copies each segment in with the protection the
//! header asks for. Nothing is executed; this exercises exactly the mapping
//! arithmetic a real loader needs, and surfaces bad vmaddr/fileoff values
//! before any of the harder machinery is attempted.

use crate::macho::{bind, bridge, exports, symbols, Image};
use std::fmt;

extern "C" {
    fn mmap(
        addr: *mut u8,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        off: i64,
    ) -> *mut u8;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn fork() -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn syscall(num: i64, ...) -> i64;
    fn close(fd: i32) -> i32;
    fn waitpid(pid: i32, status: *mut i32, opts: i32) -> i32;
    fn sigaction(
        sig: i32,
        act: *const SigAction,
        old: *mut SigAction,
    ) -> i32;
    fn _exit(code: i32) -> !;
}

/// glibc's struct sigaction on x86_64: handler, 128-byte sigset, flags,
/// restorer. glibc fills in its own restorer, unlike the raw syscall.
#[repr(C)]
pub struct SigAction {
    pub handler: usize,
    pub mask: [u64; 16],
    pub flags: i32,
    pub restorer: usize,
}

const SA_SIGINFO: i32 = 4;

/// Slide of the image currently executing in a child, so the fault
/// handler can translate a faulting PC back to a guest vmaddr.
static FAULT_SLIDE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Child mappings the crash reporter can symbolize against: flat table
/// of (child start, child end, guest vmaddr base, name pointer) records.
/// Images leak their name string so the handler can read it without
/// allocation. Registered before the guest starts; read-only at fault
/// time, so plain Relaxed loads are enough.
static FAULT_MAPS: [std::sync::atomic::AtomicU64; 40] = [
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
];
static FAULT_MAPS_N: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Register a child mapping with the crash reporter. `vm_lo` is the
/// guest vmaddr that maps to `start`; a zero `vm_lo` marks non-image
/// maps like the stub table (reported as raw offsets only).
pub fn register_fault_map(
    start: usize,
    len: usize,
    vm_lo: u64,
    name: &str,
) {
    use std::sync::atomic::Ordering::Relaxed;
    let i = FAULT_MAPS_N.load(Relaxed) as usize;
    if (i + 1) * 4 > FAULT_MAPS.len() {
        return;
    }
    let name: &'static str = Box::leak(name.to_string().into_boxed_str());
    FAULT_MAPS[i * 4].store(start as u64, Relaxed);
    FAULT_MAPS[i * 4 + 1].store((start + len) as u64, Relaxed);
    FAULT_MAPS[i * 4 + 2].store(vm_lo, Relaxed);
    FAULT_MAPS[i * 4 + 3].store(name.as_ptr() as u64, Relaxed);
    FAULT_MAPS_N.store((i + 1) as u64, Relaxed);
}

/// Async-signal-safe crash report: the faulting PC as the child sees it,
/// the guest vmaddr it corresponds to (pc - slide), the faulting data
/// address, all sixteen GPRs and — for a call through a null pointer —
/// the return address the call pushed onto the stack, then
/// exit(128+signal) so the parent reports a code instead of a bare kill.
/// x86_64 Linux only: gregs sit at offset 40 of ucontext_t (uc_flags 8 +
/// uc_link 8 + uc_stack 24) in the order R8..R15, RDI, RSI, RBP, RBX,
/// RDX, RAX, RCX, RSP, with RIP at offset 168, and si_addr at offset 16
/// of siginfo_t.
extern "C" fn fault_handler(sig: i32, info: *mut u8, ctx: *mut u8) {
    unsafe {
        let g = |i: usize| -> u64 {
            if ctx.is_null() {
                0
            } else {
                *(ctx.add(40 + i * 8) as *const u64)
            }
        };
        let pc = if ctx.is_null() {
            0
        } else {
            *(ctx.add(168) as *const u64)
        };
        let addr = if info.is_null() {
            0
        } else {
            *(info.add(16) as *const u64)
        };
        let slide = FAULT_SLIDE.load(std::sync::atomic::Ordering::Relaxed);
        let guest = pc.wrapping_sub(slide);
        let mut buf = [0u8; 2048];
        let mut n = 0usize;
        put_str(&mut buf, &mut n, b"tacho: guest fault: signal ");
        put_num(&mut buf, &mut n, sig as u64);
        put_str(&mut buf, &mut n, b" pc=");
        put_hex(&mut buf, &mut n, pc);
        put_str(&mut buf, &mut n, b" guest=");
        put_hex(&mut buf, &mut n, guest);
        put_str(&mut buf, &mut n, b" addr=");
        put_hex(&mut buf, &mut n, addr);
        put_str(&mut buf, &mut n, b"\n");
        const NAMES: [&[u8]; 16] = [
            b"r8", b"r9", b"r10", b"r11", b"r12", b"r13", b"r14", b"r15",
            b"rdi", b"rsi", b"rbp", b"rbx", b"rdx", b"rax", b"rcx", b"rsp",
        ];
        for (i, name) in NAMES.iter().enumerate() {
            put_str(&mut buf, &mut n, b"  ");
            put_str(&mut buf, &mut n, name);
            put_str(&mut buf, &mut n, b"=");
            put_hex(&mut buf, &mut n, g(i));
            if i % 4 == 3 {
                put_str(&mut buf, &mut n, b"\n");
            }
        }
        // symbolize an address against the registered child mappings
        let lookup = |v: u64| -> Option<(u64, u64, &'static str)> {
            let count = FAULT_MAPS_N.load(std::sync::atomic::Ordering::Relaxed) as usize;
            for i in 0..count {
                let start = FAULT_MAPS[i * 4].load(std::sync::atomic::Ordering::Relaxed);
                let end = FAULT_MAPS[i * 4 + 1].load(std::sync::atomic::Ordering::Relaxed);
                if start != 0 && v >= start && v < end {
                    let vm_lo = FAULT_MAPS[i * 4 + 2].load(std::sync::atomic::Ordering::Relaxed);
                    let p = FAULT_MAPS[i * 4 + 3].load(std::sync::atomic::Ordering::Relaxed)
                        as *const u8;
                    // leaked names are plain utf8; read up to 40 bytes
                    let mut l = 0usize;
                    while l < 40 && *p.add(l) != 0 {
                        l += 1;
                    }
                    let name = std::str::from_utf8_unchecked(
                        std::slice::from_raw_parts(p, l),
                    );
                    return Some((vm_lo, v - start, name));
                }
            }
            None
        };
        // pc == 0 means a call through a null pointer: the return
        // address of the very call that failed is on top of the stack
        if pc == 0 {
            let rsp = g(15);
            if rsp >= 0x1000 && rsp & 7 == 0 {
                let ra = *(rsp as *const u64);
                put_str(&mut buf, &mut n, b"  caller: [rsp]=");
                put_hex(&mut buf, &mut n, ra);
                if let Some((vm_lo, off, name)) = lookup(ra) {
                    put_str(&mut buf, &mut n, b" in ");
                    put_str(&mut buf, &mut n, name.as_bytes());
                    put_str(&mut buf, &mut n, b"+");
                    put_hex(&mut buf, &mut n, off);
                    if vm_lo != 0 {
                        put_str(&mut buf, &mut n, b" guest ");
                        put_hex(&mut buf, &mut n, vm_lo + off);
                    }
                }
                put_str(&mut buf, &mut n, b"\n");
            }
        }
        // registers that land inside a mapping are code/heap pointers
        // worth symbolizing (return addresses in dep images etc.)
        for (i, name) in NAMES.iter().enumerate() {
            if let Some((vm_lo, off, mname)) = lookup(g(i)) {
                put_str(&mut buf, &mut n, b"  ");
                put_str(&mut buf, &mut n, name);
                put_str(&mut buf, &mut n, b" in ");
                put_str(&mut buf, &mut n, mname.as_bytes());
                put_str(&mut buf, &mut n, b"+");
                put_hex(&mut buf, &mut n, off);
                if vm_lo != 0 {
                    put_str(&mut buf, &mut n, b" guest ");
                    put_hex(&mut buf, &mut n, vm_lo + off);
                }
                put_str(&mut buf, &mut n, b"\n");
            }
        }
        // poor-man's backtrace: the first stack slots, unfiltered, so
        // null return slots show their position in the frame chain
        let rsp = g(15);
        if rsp >= 0x1000 {
            for k in 0..24u64 {
                let v = *((rsp + k * 8) as *const u64);
                if v < 0x10000 && v != 0 {
                    continue;
                }
                if let Some((vm_lo, off, name)) = lookup(v) {
                    put_str(&mut buf, &mut n, b"  bt[");
                    put_num(&mut buf, &mut n, k);
                    put_str(&mut buf, &mut n, b"]=");
                    put_hex(&mut buf, &mut n, v);
                    put_str(&mut buf, &mut n, b" in ");
                    put_str(&mut buf, &mut n, name.as_bytes());
                    put_str(&mut buf, &mut n, b"+");
                    put_hex(&mut buf, &mut n, off);
                    if vm_lo != 0 {
                        put_str(&mut buf, &mut n, b" guest ");
                        put_hex(&mut buf, &mut n, vm_lo + off);
                    }
                    put_str(&mut buf, &mut n, b"\n");
                } else {
                    put_str(&mut buf, &mut n, b"  bt[");
                    put_num(&mut buf, &mut n, k);
                    put_str(&mut buf, &mut n, b"]=");
                    put_hex(&mut buf, &mut n, v);
                    put_str(&mut buf, &mut n, b"\n");
                }
            }
        }
        // write(2) via the raw syscall: declaring an extern named
        // `write` clashes with the standard library's runtime symbol
        syscall(1, 2i64, buf.as_ptr(), n as usize);
        _exit(128 + sig);
    }
}

fn put_str(buf: &mut [u8], n: &mut usize, s: &[u8]) {
    for (i, b) in s.iter().enumerate() {
        if *n + i < buf.len() {
            buf[*n + i] = *b;
        }
    }
    *n += s.len();
}

fn put_hex(buf: &mut [u8], n: &mut usize, mut v: u64) {
    let digits = b"0123456789abcdef";
    let mut tmp = [0u8; 16];
    let mut i = 0;
    while v > 0 {
        tmp[i] = digits[(v & 0xf) as usize];
        v >>= 4;
        i += 1;
    }
    if i == 0 {
        tmp[0] = b'0';
        i = 1;
    }
    let mut out = [0u8; 17];
    out[0] = b'0';
    out[1] = b'x';
    for (j, d) in tmp[..i].iter().rev().enumerate() {
        out[2 + j] = *d;
    }
    put_str(buf, n, &out[..2 + i]);
}

fn put_num(buf: &mut [u8], n: &mut usize, v: u64) {
    let mut tmp = [0u8; 20];
    let mut i = 0;
    let mut v = v;
    while v > 0 {
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
        i += 1;
    }
    if i == 0 {
        tmp[0] = b'0';
        i = 1;
    }
    let mut rev = [0u8; 20];
    for (j, d) in tmp[..i].iter().rev().enumerate() {
        rev[j] = *d;
    }
    put_str(buf, n, &rev[..i]);
}

/// Install the crash reporter for the signals a guest can raise.
fn install_fault_reporter(slide: u64) {
    let act = SigAction {
        handler: fault_handler as extern "C" fn(i32, *mut u8, *mut u8) as usize,
        mask: [0; 16],
        flags: SA_SIGINFO,
        restorer: 0,
    };
    for sig in [4, 7, 8, 11] {
        // SIGILL, SIGBUS, SIGFPE, SIGSEGV
        unsafe { sigaction(sig, &act, std::ptr::null_mut()) };
    }
    FAULT_SLIDE.store(slide, std::sync::atomic::Ordering::Relaxed);
}

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_FIXED: i32 = 0x10;
const MAP_FAILED: isize = -1;

#[derive(Debug)]
pub enum MapError {
    MmapFailed(i32),
    MprotectFailed(i32),
    NoSegments,
    ChildFailed(i32),
    PipeFailed(i32),
    NoEntry,
    ChildSignaled(i32),
}

impl fmt::Display for MapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MapError::MmapFailed(e) => write!(f, "mmap failed (errno {e})"),
            MapError::MprotectFailed(e) => {
                write!(f, "mprotect failed (errno {e})")
            }
            MapError::NoSegments => write!(f, "image has no loadable segments"),
            MapError::ChildFailed(code) => {
                write!(f, "child mapper exited with status {code}")
            }
            MapError::PipeFailed(e) => write!(f, "pipe failed (errno {e})"),
            MapError::NoEntry => write!(f, "image has no entry point"),
            MapError::ChildSignaled(sig) => {
                write!(f, "guest killed by signal {sig}")
            }
        }
    }
}

/// One mapped segment.
#[derive(Clone, Debug)]
pub struct MappedSegment {
    pub name: String,
    /// Address inside our reservation where the segment landed.
    pub mapped_addr: usize,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub prot: i32,
}

/// Result of a dry run.
pub struct MappedImage {
    pub base: usize,
    pub total: usize,
    pub slide: u64,
    pub segments: Vec<MappedSegment>,
}

fn prot_of(initprot: u32) -> i32 {
    let mut p = 0;
    if initprot & 1 != 0 {
        p |= PROT_READ;
    }
    if initprot & 2 != 0 {
        p |= PROT_WRITE;
    }
    if initprot & 4 != 0 {
        p |= PROT_EXEC;
    }
    if p == 0 {
        p = PROT_READ;
    }
    p
}

fn page_align(n: u64) -> u64 {
    // typical x86_64 page size
    (n + 0xfff) & !0xfff
}

/// Map the image's segments into an anonymous reservation.
///
/// Only file-backed bytes are copied; zero-fill (bss) stays as the fresh
/// anonymous pages, same as a real loader would arrange.
pub fn map_image(img: &Image, data: &[u8]) -> Result<MappedImage, MapError> {
    map_image_with(img, data, None)
}

/// Like map_image, but first tries to claim the image's preferred base
/// address with MAP_FIXED so the slide is zero. A failed claim falls back
/// to an anonymous reservation with a real slide, which is exactly what a
/// loader must handle for a slid image.
pub fn map_image_with(
    img: &Image,
    data: &[u8],
    preferred: Option<u64>,
) -> Result<MappedImage, MapError> {
    let loadable: Vec<_> = img
        .segments
        .iter()
        .filter(|s| s.vmsize > 0 && s.filesize > 0)
        .collect();
    if loadable.is_empty() {
        return Err(MapError::NoSegments);
    }
    let lo = loadable.iter().map(|s| s.vmaddr).min().unwrap();
    let hi = loadable
        .iter()
        .map(|s| s.vmaddr + s.vmsize)
        .max()
        .unwrap();
    let total = (page_align(hi - lo) as usize) + 0x1000;
    let flags = MAP_PRIVATE | MAP_ANONYMOUS;
    let mut base = match preferred {
        // below the usual mmap minimum nothing fixed can be claimed
        Some(p) if p >= 0x1000 => {
            let b = unsafe {
                mmap(
                    p as *mut u8,
                    total,
                    PROT_READ | PROT_WRITE,
                    flags | MAP_FIXED,
                    -1,
                    0,
                )
            };
            if b as isize == MAP_FAILED {
                std::ptr::null_mut()
            } else {
                b
            }
        }
        _ => std::ptr::null_mut(),
    };
    if base.is_null() {
        base = unsafe {
            mmap(std::ptr::null_mut(), total, PROT_READ | PROT_WRITE, flags, -1, 0)
        };
    }
    if base as isize == MAP_FAILED {
        return Err(MapError::MmapFailed(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)));
    }
    let slide = base as u64 - lo;
    let mut out = Vec::new();
    for seg in loadable {
        let dst = (seg.vmaddr + slide) as usize;
        let n = seg.filesize as usize;
        let src = seg.fileoff as usize;
        if src + n <= data.len() {
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr().add(src), dst as *mut u8, n);
            }
        }
        // protections are NOT applied here: dyld applies fixups while
        // every page is writable and seals segments afterwards
        let p = prot_of(seg.initprot);
        out.push(MappedSegment {
            name: seg.name.clone(),
            mapped_addr: dst,
            vmaddr: seg.vmaddr,
            vmsize: seg.vmsize,
            prot: p,
        });
    }
    Ok(MappedImage {
        base: base as usize,
        total,
        slide,
        segments: out,
    })
}

fn prot_str(p: i32) -> &'static str {
    match p {
        1 => "r--",
        2 => "-w-",
        3 => "rw-",
        4 => "--x",
        5 => "r-x",
        6 => "-wx",
        7 => "rwx",
        _ => "---",
    }
}

/// Human-readable dump of a dry run.
pub fn report(img: &Image, data: &[u8]) -> Result<String, MapError> {
    let m = map_image(img, data)?;
    Ok(format_report(&m))
}

fn format_report(m: &MappedImage) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "mapped {} bytes at 0x{:x} (slide 0x{:x})\n",
        m.total, m.base, m.slide
    ));
    for seg in &m.segments {
        s.push_str(&format!(
            "  {} vmaddr 0x{:x} size 0x{:x} -> 0x{:x} {}\n",
            seg.name,
            seg.vmaddr,
            seg.vmsize,
            seg.mapped_addr,
            prot_str(seg.prot)
        ));
    }
    s
}

/// Run the mapping inside a forked child and get its report back over a
/// pipe. This is the shape the real loader will take: the child ends up
/// owning the mapped image and eventually jumps to the entry point, while
/// the parent stays clean for the next attempt. Nothing is executed yet;
/// the child maps, reports and exits.
pub fn map_in_child(img: &Image, data: &[u8]) -> Result<String, MapError> {
    let mut fds = [0i32; 2];
    if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
        return Err(MapError::PipeFailed(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        ));
    }
    let (rd, wr) = (fds[0], fds[1]);
    let pid = unsafe { fork() };
    if pid < 0 {
        return Err(MapError::PipeFailed(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        ));
    }
    if pid == 0 {
        // child: map, write the report or an error string, then exit
        unsafe { close(rd) };
        let text = match map_image(img, data) {
            Ok(m) => format_report(&m),
            Err(e) => format!("error: {e}"),
        };
        let bytes = text.as_bytes();
        let mut done = 0usize;
        while done < bytes.len() {
            // SYS_write = 1 on x86_64
            let n = unsafe {
                syscall(1, wr, bytes[done..].as_ptr(), bytes.len() - done)
            };
            if n <= 0 {
                break;
            }
            done += n as usize;
        }
        unsafe { close(wr) };
        unsafe { _exit(if text.starts_with("error:") { 1 } else { 0 }) };
    }
    unsafe { close(wr) };
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        // SYS_read = 0 on x86_64
        let n = unsafe { syscall(0, rd, tmp.as_mut_ptr(), tmp.len()) };
        if n <= 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n as usize]);
    }
    unsafe { close(rd) };
    let mut status = 0i32;
    unsafe { waitpid(pid, &mut status, 0) };
    let text = String::from_utf8_lossy(&buf).into_owned();
    if text.starts_with("error:") {
        Err(MapError::ChildFailed(status))
    } else {
        Ok(text)
    }
}

/// Apply classic rebase fixups to a mapped image: every pointer-type
/// rebase location gets its stored vmaddr adjusted by the slide. Returns
/// the number of locations fixed up. Chained-fixup images are handled by
/// dyld on macOS and by our chained parser elsewhere; this covers the
/// classic dyld_info rebase stream.
pub fn apply_rebases(img: &Image, data: &[u8], m: &MappedImage) -> usize {
    let Some(info) = &img.dyld_info else {
        return 0;
    };
    let loadable: Vec<_> = img
        .segments
        .iter()
        .filter(|s| s.vmsize > 0 && s.filesize > 0)
        .collect();
    if loadable.is_empty() {
        return 0;
    }
    let lo = loadable.iter().map(|s| s.vmaddr).min().unwrap();
    let mut n = 0usize;
    for rb in bind::parse_rebases(img, data, info.rebase) {
        if rb.kind != bind::REBASE_TYPE_POINTER {
            continue;
        }
        let p = (m.base as u64 + rb.vmaddr - lo) as *mut u64;
        unsafe {
            *p += m.slide;
        }
        n += 1;
    }
    n
}

/// Apply classic bind fixups and everything around them to a mapped image.
/// Self-referencing binds resolve against the image's own exports and move
/// with the slide; external ordinals go to the resolver, which for now is
/// the host symbol universe (reef answers these the same way, from its
/// reimplemented frameworks and ELF side). Unresolved strong imports are
/// written as 0 and reported.
pub type Resolver<'a> = &'a dyn Fn(&str, &str) -> Option<u64>;

/// Counts from applying bind fixups.
#[derive(Debug, Default)]
pub struct BindCounts {
    pub resolved: usize,
    pub weak_unresolved: usize,
    pub missing: Vec<String>,
}

impl Image {
    /// name -> vmaddr for every symbol this image defines: trie exports
    /// plus external symtab entries. This is what self-referencing binds
    /// resolve against.
    pub fn self_exports(&self, data: &[u8]) -> std::collections::BTreeMap<String, u64> {
        let mut out = std::collections::BTreeMap::new();
        if let Some(span) = &self.exports_trie {
            // shim tries come in two encodings (reef's length-prefixed
            // variant and the standard dyld one); parse_exports detects it
            for e in exports::parse_exports(data, *span) {
                out.entry(e.name).or_insert(e.addr);
            }
        }
        if let Some(symtab) = &self.symtab {
            for e in exports::parse_symtab_exports(data, *symtab) {
                out.entry(e.name).or_insert(e.addr);
            }
        }
        out
    }
}

fn resolve_one(
    img: &Image,
    self_exports: &std::collections::BTreeMap<String, u64>,
    resolve: Resolver<'_>,
    import: &bind::Import,
) -> Option<u64> {
    match import.lib_ordinal {
        bind::BIND_SPECIAL_SELF => self_exports.get(&import.name).copied(),
        bind::BIND_SPECIAL_WEAK_LOOKUP | bind::BIND_SPECIAL_FLAT_LOOKUP => None,
        o => {
            let lib = bind::ordinal_name(o, img, &[]);
            resolve(&lib, &import.name)
        }
    }
}

fn bind_location(
    img: &Image,
    m: &MappedImage,
    lo: u64,
    seg_idx: usize,
    seg_off: u64,
) -> Option<*mut u64> {
    let seg = img.segments.get(seg_idx)?;
    if seg.vmsize == 0 || seg_off + 8 > seg.vmsize {
        return None;
    }
    let vm = seg.vmaddr + seg_off;
    if vm < lo {
        return None;
    }
    Some((m.base as u64 + vm - lo) as *mut u64)
}

/// Apply classic bind fixups (bind, weak_bind and lazy_bind streams) to a
/// mapped image.
pub fn apply_binds(
    img: &Image,
    data: &[u8],
    m: &MappedImage,
    resolve: Resolver<'_>,
) -> BindCounts {
    let mut counts = BindCounts::default();
    let Some(info) = &img.dyld_info else {
        return counts;
    };
    let loadable: Vec<_> = img
        .segments
        .iter()
        .filter(|s| s.vmsize > 0 && s.filesize > 0)
        .collect();
    if loadable.is_empty() {
        return counts;
    }
    let lo = loadable.iter().map(|s| s.vmaddr).min().unwrap();
    let self_exports = img.self_exports(data);
    let mut seen_missing = std::collections::BTreeSet::new();
    for (span, weak_stream, lazy_stream) in [
        (&info.bind, false, false),
        (&info.weak_bind, true, false),
        (&info.lazy_bind, false, true),
    ] {
        if span.size == 0 {
            continue;
        }
        for entry in
            bind::parse_bind_entries(img, data, *span, weak_stream, lazy_stream)
        {
            let Some(p) = bind_location(img, m, lo, entry.seg_idx, entry.seg_off)
            else {
                continue;
            };
            let value = match resolve_one(img, &self_exports, resolve, &entry.import) {
                Some(mut v) => {
                    // self-references are vmaddrs and move with the slide;
                    // resolved host symbols are absolute already
                    if entry.import.lib_ordinal == bind::BIND_SPECIAL_SELF {
                        v += m.slide;
                    }
                    counts.resolved += 1;
                    v.wrapping_add(entry.import.addend as u64)
                }
                None => {
                    if entry.import.weak {
                        counts.weak_unresolved += 1;
                    } else {
                        let lib = bind::ordinal_name(entry.import.lib_ordinal, img, &[]);
                        seen_missing.insert(format!("{}!{}", lib, entry.import.name));
                    }
                    0
                }
            };
            unsafe {
                *p = value;
            }
        }
    }
    counts.missing = seen_missing.into_iter().collect();
    counts
}

/// Apply dyld chained fixups (64-bit pointer formats) to a mapped image:
/// rebase entries get the slide added, bind entries go through the same
/// resolution as classic binds. This is the Swift-shim path; the classic
/// dyld_info applier covers the rest. Note: the cutefish shims that carry
/// chained fixups use a nonstandard import-name pool (suffix-shared), so
/// names may come out garbled there until that quirk is reverse-engineered
/// properly; the encoding below follows the dyld specification.
/// Apply dyld chained fixups (64-bit pointer formats) to a mapped image:
/// rebase entries get the load address added, bind entries index the
/// imports array and go through the same resolution as classic binds.
/// Encoding per dyld's fixup-chains.h: bind is bit 63, the 12-bit next
/// field sits at bits 51..62 with a 4-byte stride relative to the current
/// entry, binds carry a 24-bit index into the imports array plus an 8-bit
/// addend, and rebases a 36-bit target with an 8-bit high prefix.
/// Format 2 (PTR_64) targets are full vmaddrs; format 6 (PTR_64_OFFSET)
/// targets are offsets from the mach header. Chain locations are
/// header-relative VM offsets, and the header maps exactly at m.base.
pub fn apply_chained_fixups(
    img: &Image,
    data: &[u8],
    m: &MappedImage,
    resolve: Resolver<'_>,
) -> BindCounts {
    let mut counts = BindCounts::default();
    let Some(span) = &img.chained_fixups else {
        return counts;
    };
    let Some(cf) = bind::parse_chained_fixups(img, data, *span) else {
        return counts;
    };
    let loadable: Vec<_> = img
        .segments
        .iter()
        .filter(|s| s.vmsize > 0 && s.filesize > 0)
        .collect();
    if loadable.is_empty() {
        return counts;
    }
    let lo = loadable.iter().map(|s| s.vmaddr).min().unwrap();
    let hi = loadable
        .iter()
        .map(|s| s.vmaddr + s.vmsize)
        .max()
        .unwrap_or(0);
    let mapped_len = hi - lo;
    let self_exports = img.self_exports(data);
    let mut seen_missing = std::collections::BTreeSet::new();
    for seg in &cf.segments {
        // format 1 is ARM64E authenticated pointers; not applied here
        if seg.pointer_format != 2 && seg.pointer_format != 6 {
            continue;
        }
        for (page, &start) in seg.page_starts.iter().enumerate() {
            if start == 0xFFFF {
                continue; // DYLD_CHAINED_PTR_START_NONE: no fixups on the page
            }
            if start & 0x8000 != 0 {
                continue; // multi-start overflow: 32-bit formats only
            }
            let page_base =
                seg.segment_offset + page as u64 * seg.page_size as u64;
            let mut loc = page_base + start as u64;
            loop {
                if loc + 8 > mapped_len {
                    break;
                }
                let p = (m.base as u64 + loc) as *mut u64;
                let raw = unsafe { *p };
                let next = (raw >> 51) & 0xFFF;
                if (raw >> 63) & 1 == 1 {
                    // bind: the 24-bit field indexes the imports array,
                    // the next 8 bits are a chain-local addend
                    let idx = (raw & 0xFF_FFFF) as usize;
                    let Some(entry) = cf.imports.get(idx) else {
                        break;
                    };
                    let chain_addend = ((raw >> 24) & 0xFF) as u8 as i8 as i64;
                    let import = bind::Import {
                        lib_ordinal: entry.lib_ordinal,
                        name: entry.name.clone(),
                        weak: entry.weak,
                        lazy: false,
                        addend: entry.addend + chain_addend,
                    };
                    let value = match resolve_one(img, &self_exports, resolve, &import) {
                        Some(v) => {
                            counts.resolved += 1;
                            v.wrapping_add(import.addend as u64)
                        }
                        None => {
                            if import.weak {
                                counts.weak_unresolved += 1;
                            } else {
                                let lib = bind::ordinal_name(import.lib_ordinal, img, &[]);
                                seen_missing.insert(format!("{}!{}", lib, import.name));
                            }
                            0
                        }
                    };
                    unsafe {
                        *p = value;
                    }
                } else {
                    // rebase: 36-bit target plus an 8-bit high prefix
                    let target = raw & 0xF_FFFF_FFFF;
                    let high8 = (raw >> 36) & 0xFF;
                    let value = if seg.pointer_format == 6 {
                        // PTR_64_OFFSET: offset from the mach header
                        m.base as u64 + ((high8 << 56) | target)
                    } else {
                        // PTR_64: full vmaddr
                        m.base as u64 + ((high8 << 56) | target).wrapping_sub(lo)
                    };
                    unsafe {
                        *p = value;
                    }
                    counts.resolved += 1;
                }
                if next == 0 || next == 0xFFF {
                    break;
                }
                // next strides forward from the CURRENT entry (proved
                // against real chains: consecutive GOT slots carry
                // consecutive import indices with next=2, i.e. +8 bytes)
                loc += next * 4;
            }
        }
    }
    counts.missing = seen_missing.into_iter().collect();
    counts
}

/// Seal segment protections after fixup application: each mapped segment
/// gets the initprot its load command declares. Until this runs, every
/// page stays writable, which is what makes fixup application safe.
pub fn seal_protections(m: &MappedImage) {
    for seg in &m.segments {
        let len = page_align(seg.vmsize) as usize;
        let rc = unsafe { mprotect(seg.mapped_addr as *mut u8, len, seg.prot) };
        if rc != 0 {
            // a failed seal is reported through the mapped segment only;
            // callers that execute code must treat this as fatal
            continue;
        }
    }
}

/// Register the loader binary's own executable mapping, so frames inside
/// the Rust runtime (the ObjC bridge dispatch) show up in the crash
/// reporter's backtrace. vm offset 0: symbolize offline against the
/// binary instead.
fn register_self_text() {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return,
    };
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return;
    };
    let exe = exe.to_string_lossy().into_owned();
    for line in maps.lines() {
        let mut f = line.split_whitespace();
        let range = f.next().unwrap_or("");
        let perms = f.next().unwrap_or("");
        let path = f.next_back().unwrap_or("");
        if path != exe || !perms.contains('x') {
            continue;
        }
        let Some((s, e)) = range.split_once('-') else {
            continue;
        };
        let (Ok(s), Ok(e)) = (
            usize::from_str_radix(s, 16),
            usize::from_str_radix(e, 16),
        ) else {
            continue;
        };
        register_fault_map(s, e - s, 0, "<tacho>");
        return;
    }
}

/// Lowest loadable vmaddr of an image: what maps at the reservation base.
fn img_low_vmaddr(img: &Image) -> u64 {
    img.segments
        .iter()
        .filter(|s| s.vmsize > 0 && s.filesize > 0)
        .map(|s| s.vmaddr)
        .min()
        .unwrap_or(0)
}

/// Translate the entry point: LC_MAIN stores a file offset; the executable
/// vmaddr is wherever the segment holding that offset starts.
pub fn entry_vmaddr(img: &Image) -> Option<u64> {
    let off = img.entry_off?;
    for seg in &img.segments {
        if off >= seg.fileoff && off < seg.fileoff + seg.filesize {
            return Some(seg.vmaddr + (off - seg.fileoff));
        }
    }
    None
}

/// The loader proper, one step at a time: fork a child, claim the image's
/// preferred base (falling back to a slid reservation), apply rebases and
/// transfer control to the entry point. Whatever the guest passes to
/// exit(2) becomes the child's exit status, which the parent returns.
/// Guests that are real macOS binaries will fault immediately since their
/// runtime glue is not present yet; that failure is reported, not hidden.
pub fn run_in_child(img: &Image, data: &[u8]) -> Result<i32, MapError> {
    run_with_closure(img, data, &[])
}

/// The loader proper: fork a child, map the executable together with its
/// dependency closure, apply every fixup against the closure's combined
/// symbol universe, register all ObjC metadata into one runtime, then
/// transfer control to the entry point. Whatever the guest passes to
/// exit(2) becomes the child's exit status, which the parent returns.
/// Real macOS binaries will still fault once their IMPs call into
/// framework code a stub cannot answer; that failure is reported.
pub fn run_with_closure(
    img: &Image,
    data: &[u8],
    deps: &[(Image, Vec<u8>)],
) -> Result<i32, MapError> {
    let loadable = img.segments.iter().filter(|s| s.vmsize > 0 && s.filesize > 0);
    if loadable.count() == 0 {
        return Err(MapError::NoSegments);
    }
    if entry_vmaddr(img).is_none() {
        return Err(MapError::NoEntry);
    }
    let pid = unsafe { fork() };
    if pid < 0 {
        return Err(MapError::PipeFailed(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        ));
    }
    if pid == 0 {
        let lo = img
            .segments
            .iter()
            .filter(|s| s.vmsize > 0 && s.filesize > 0)
            .map(|s| s.vmaddr)
            .min();
        let mapped = match lo {
            Some(lo) => map_image_with(img, data, Some(lo)),
            None => Err(MapError::NoSegments),
        };
        let m = match mapped {
            Ok(m) => m,
            Err(_) => unsafe { _exit(126) },
        };
        register_fault_map(m.base, m.total, m.slide + img_low_vmaddr(img), &img.path);
        // map the dependency closure; slides recorded for the resolver
        let mut dep_maps: Vec<crate::macho::loader::MappedImage> = Vec::new();
        let mut slides: Vec<u64> = Vec::new();
        for (di, dd) in deps {
            if let Ok(dm) = map_image(di, dd) {
                register_fault_map(dm.base, dm.total, dm.slide + img_low_vmaddr(di), &di.path);
                slides.push(dm.slide);
                dep_maps.push(dm);
            }
        }
        // combined symbol universe: closure exports, then objc runtime
        // entry points, then interned zero-return stubs
        let mut stubs = symbols::StubTable::new();
        register_fault_map(stubs.page(), symbols::StubTable::region_len(), 0, "<stubs>");
        // the guest's start glue reads argc/argv through Swift getters;
        // give it the executable path as argv[0]
        {
            let path: &'static str = Box::leak(img.path.clone().into_boxed_str());
            let cpath: &'static std::ffi::CStr =
                Box::leak(std::ffi::CString::new(path).unwrap().into_boxed_c_str());
            let argv: &'static [*mut std::os::raw::c_char] =
                Box::leak(Box::new([cpath.as_ptr() as *mut _, std::ptr::null_mut()]));
            symbols::set_guest_args(1, argv.as_ptr() as usize);
        }
        let resolver = symbols::closure_resolver(deps, &slides, &mut stubs);
        let resolve: Resolver<'_> = &resolver;
        apply_rebases(img, data, &m);
        apply_binds(img, data, &m, resolve);
        apply_chained_fixups(img, data, &m, resolve);
        for (i, (di, dd)) in deps.iter().enumerate() {
            let _ = &dep_maps[i];
            apply_rebases(di, dd, &dep_maps[i]);
            apply_binds(di, dd, &dep_maps[i], resolve);
            apply_chained_fixups(di, dd, &dep_maps[i], resolve);
        }
        // one ObjC runtime for the whole closure
        let mut rt = bridge::build(img, data, &m);
        for (i, (di, dd)) in deps.iter().enumerate() {
            bridge::merge(&mut rt, bridge::build(di, dd, &dep_maps[i]));
        }
        bridge::register(rt);
        seal_protections(&m);
        for dm in &dep_maps {
            seal_protections(dm);
        }
        let Some(e) = entry_vmaddr(img) else {
            unsafe { _exit(127) };
        };
        eprintln!(
            "dbg: child entry vmaddr={:#x} slide={:#x} jump={:#x} maps={}",
            e,
            m.slide,
            e + m.slide,
            dep_maps.len()
        );
        register_self_text();
        install_fault_reporter(m.slide);
        let f: unsafe extern "C" fn() -> ! = unsafe { std::mem::transmute(e + m.slide) };
        unsafe { f() };
    }
    let mut status = 0i32;
    unsafe { waitpid(pid, &mut status, 0) };
    if status & 0x7f == 0 {
        Ok((status >> 8) & 0xff)
    } else {
        Err(MapError::ChildSignaled(status & 0x7f))
    }
}

/// Bridge dispatch inside a child: map at the preferred base, apply all
/// fixups, register the ObjC runtime, then send one message. The child's
/// exit status is the IMP's return value (truncated to 8 bits), which
/// makes dispatch observable from the CLI without trusting the child's
/// memory any further.
pub fn bridge_call_in_child(
    img: &Image,
    data: &[u8],
    cls: &str,
    sel: &str,
) -> Result<i32, MapError> {
    let pid = unsafe { fork() };
    if pid < 0 {
        return Err(MapError::PipeFailed(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        ));
    }
    if pid == 0 {
        let lo = img
            .segments
            .iter()
            .filter(|s| s.vmsize > 0 && s.filesize > 0)
            .map(|s| s.vmaddr)
            .min();
        let mapped = match lo {
            Some(lo) => map_image_with(img, data, Some(lo)),
            None => Err(MapError::NoSegments),
        };
        let Ok(m) = mapped else {
            unsafe { _exit(126) };
        };
        apply_rebases(img, data, &m);
        let mut stubs = symbols::StubTable::new();
        register_fault_map(stubs.page(), symbols::StubTable::region_len(), 0, "<stubs>");
        // the guest's start glue reads argc/argv through Swift getters;
        // give it the executable path as argv[0]
        {
            let path: &'static str = Box::leak(img.path.clone().into_boxed_str());
            let cpath: &'static std::ffi::CStr =
                Box::leak(std::ffi::CString::new(path).unwrap().into_boxed_c_str());
            let argv: &'static [*mut std::os::raw::c_char] =
                Box::leak(Box::new([cpath.as_ptr() as *mut _, std::ptr::null_mut()]));
            symbols::set_guest_args(1, argv.as_ptr() as usize);
        }
        let empty: Vec<(Image, Vec<u8>)> = Vec::new();
        let slides: Vec<u64> = Vec::new();
        let resolver = symbols::closure_resolver(&empty, &slides, &mut stubs);
        let resolve: Resolver<'_> = &resolver;
        apply_binds(img, data, &m, resolve);
        apply_chained_fixups(img, data, &m, resolve);
        let rt = crate::macho::bridge::build(img, data, &m);
        crate::macho::bridge::register(rt);
        seal_protections(&m);
        // class-as-object: the class_t address plays the object role, so
        // its isa slot must hold the class address for dispatch to find it
        let Some(cls_addr) = crate::macho::bridge::registered()
            .and_then(|rt| crate::macho::bridge::class_by_name(rt, cls))
        else {
            unsafe { _exit(128) };
        };
        let sel_ptr = crate::macho::bridge::tacho_sel_registerName(
            format!("{sel}\0").as_ptr(),
        );
        let code = unsafe {
            crate::macho::bridge::tacho_objc_msgSend(cls_addr, sel_ptr, 0, 0)
        };
        unsafe { _exit((code & 0xff) as i32) };
    }
    let mut status = 0i32;
    unsafe { waitpid(pid, &mut status, 0) };
    if status & 0x7f == 0 {
        Ok((status >> 8) & 0xff)
    } else {
        Err(MapError::ChildSignaled(status & 0x7f))
    }
}
