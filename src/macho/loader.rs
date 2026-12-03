//! Segment mapping dry run.
//!
//! Reads a Mach-O image, reserves an anonymous memory region covering its
//! virtual address span and copies each segment in with the protection the
//! header asks for. Nothing is executed; this exercises exactly the mapping
//! arithmetic a real loader needs, and surfaces bad vmaddr/fileoff values
//! before any of the harder machinery is attempted.

use crate::macho::{bind, Image};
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
    fn _exit(code: i32) -> !;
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
        let p = prot_of(seg.initprot);
        let len = page_align(seg.vmsize) as usize;
        let rc = unsafe { mprotect(dst as *mut u8, len, p) };
        if rc != 0 {
            return Err(MapError::MprotectFailed(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)));
        }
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
        apply_rebases(img, data, &m);
        let Some(e) = entry_vmaddr(img) else {
            unsafe { _exit(127) };
        };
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
