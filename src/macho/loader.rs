//! Segment mapping dry run.
//!
//! Reads a Mach-O image, reserves an anonymous memory region covering its
//! virtual address span and copies each segment in with the protection the
//! header asks for. Nothing is executed; this exercises exactly the mapping
//! arithmetic a real loader needs, and surfaces bad vmaddr/fileoff values
//! before any of the harder machinery is attempted.

use crate::macho::Image;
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
const MAP_FAILED: isize = -1;

#[derive(Debug)]
pub enum MapError {
    MmapFailed(i32),
    MprotectFailed(i32),
    NoSegments,
    ChildFailed(i32),
    PipeFailed(i32),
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
    let base = unsafe {
        mmap(std::ptr::null_mut(), total, PROT_READ | PROT_WRITE, flags, -1, 0)
    };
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
