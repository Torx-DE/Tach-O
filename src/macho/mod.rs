//! Mach-O parsing: headers, load commands, segments, dylibs.
//!
//! Formats follow the public Apple Mach-O ABI (see `mach-o/loader.h`,
//! distributed by Apple under APSL; the constants here were written from the
//! publicly documented structure layouts).

pub mod bind;
pub mod bridge;
pub mod exports;
pub mod loader;
pub mod objc;
pub mod symbols;

use std::fmt;

pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const FAT_MAGIC: u32 = 0xcafebabe; // big-endian on disk

pub const CPU_X86_64: u32 = 0x0100_0007;
pub const CPU_ARM64: u32 = 0x0100_000c;

pub const MH_DYLIB: u32 = 6;
pub const MH_EXECUTE: u32 = 2;
pub const MH_BUNDLE: u32 = 8;

pub const LC_SYMTAB: u32 = 0x2;
pub const LC_REQ_DYLD: u32 = 0x8000_0000;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_UUID: u32 = 0x1b;
pub const LC_RPATH: u32 = LC_REQ_DYLD | 0x1c;
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
pub const LC_SEGMENT_SPLIT_INFO: u32 = 0x1e;
pub const LC_REEXPORT_DYLIB: u32 = LC_REQ_DYLD | 0x1f;
pub const LC_DYLD_INFO: u32 = 0x20;
pub const LC_DYLD_INFO_ONLY: u32 = LC_REQ_DYLD | 0x20;
pub const LC_LOAD_UPWARD_DYLIB: u32 = LC_REQ_DYLD | 0x23;
pub const LC_VERSION_MIN_MACOSX: u32 = 0x25;
pub const LC_FUNCTION_STARTS: u32 = 0x26;
pub const LC_MAIN: u32 = LC_REQ_DYLD | 0x28;
pub const LC_DATA_IN_CODE: u32 = 0x29;
pub const LC_SOURCE_VERSION: u32 = 0x2a;
pub const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
pub const LC_BUILD_VERSION: u32 = 0x32;
pub const LC_DYLD_EXPORTS_TRIE: u32 = LC_REQ_DYLD | 0x33;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = LC_REQ_DYLD | 0x34;

/// A raw byte window inside a file.
#[derive(Clone, Copy, Debug, Default)]
pub struct Span {
    pub off: u64,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct Segment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub initprot: u32,
    pub nsects: u32,
    pub sections: Vec<Section>,
}

#[derive(Clone, Debug)]
pub struct Section {
    pub seg: String,
    pub name: String,
    pub addr: u64,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct DylibDep {
    pub name: String,
    pub weak: bool,
    pub reexport: bool,
    pub upward: bool,
}

#[derive(Clone, Debug, Default)]
pub struct DyldInfoSpans {
    pub rebase: Span,
    pub bind: Span,
    pub weak_bind: Span,
    pub lazy_bind: Span,
    pub export: Span,
}

#[derive(Clone, Debug, Default)]
pub struct Image {
    pub path: String,
    pub install_name: Option<String>,
    pub cputype: u32,
    pub filetype: u32,
    pub flags: u32,
    pub segments: Vec<Segment>,
    pub dylibs: Vec<DylibDep>,
    /// LC_LAZY_LOAD_DYLIB targets; kept apart because they do not consume
    /// bind ordinals.
    pub lazy_dylibs: Vec<String>,
    pub rpaths: Vec<String>,
    pub uuid: Option<[u8; 16]>,
    pub entry_off: Option<u64>,
    pub platform: Option<u32>,
    pub minos: Option<(u32, u32, u32)>,
    pub dyld_info: Option<DyldInfoSpans>,
    pub chained_fixups: Option<Span>,
    pub exports_trie: Option<Span>,
    /// (symoff, nsyms, stroff) from LC_SYMTAB, if present.
    pub symtab: Option<(u64, u64, u64)>,
    pub objc_sections: Vec<String>,
}

impl Image {
    pub fn is_dylib(&self) -> bool {
        self.filetype == MH_DYLIB
    }
    pub fn is_executable(&self) -> bool {
        self.filetype == MH_EXECUTE
    }
    pub fn segment_by_addr(&self, addr: u64) -> Option<&Segment> {
        self.segments
            .iter()
            .find(|s| addr >= s.vmaddr && addr < s.vmaddr + s.vmsize)
    }
}

#[derive(Debug)]
pub enum MachError {
    Io(std::io::Error),
    NotMachO,
    Not64Bit,
    FatNoSlice(u32),
    Truncated(&'static str),
    UnsupportedFileType(u32),
}

impl fmt::Display for MachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MachError::Io(e) => write!(f, "I/O error: {e}"),
            MachError::NotMachO => write!(f, "is not a Mach-O file"),
            MachError::Not64Bit => write!(f, "is not a 64-bit Mach-O file"),
            MachError::FatNoSlice(cpu) => {
                write!(f, "has no slice for cpu type 0x{cpu:x}")
            }
            MachError::Truncated(w) => write!(f, "truncated ({w})"),
            MachError::UnsupportedFileType(t) => write!(f, "unsupported Mach-O file type {t}"),
        }
    }
}

impl From<std::io::Error> for MachError {
    fn from(e: std::io::Error) -> Self {
        MachError::Io(e)
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    fn u32le(&mut self) -> Result<u32, MachError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64le(&mut self) -> Result<u64, MachError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], MachError> {
        if self.pos + n > self.buf.len() {
            return Err(MachError::Truncated("read past end of slice"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    /// Fixed-width NUL-padded name (does not consume the padding).
    fn fixed16(&mut self) -> String {
        let b = match self.take(16) {
            Ok(b) => b,
            Err(_) => return String::new(),
        };
        let end = b.iter().position(|&c| c == 0).unwrap_or(16);
        String::from_utf8_lossy(&b[..end]).into_owned()
    }
}

pub fn read_uleb(buf: &[u8], pos: &mut usize) -> u64 {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return result;
        }
        let byte = buf[*pos];
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 63 {
            break;
        }
    }
    result
}

pub fn read_sleb(buf: &[u8], pos: &mut usize) -> i64 {
    let mut result: i64 = 0;
    let mut shift = 0u32;
    let mut byte;
    loop {
        if *pos >= buf.len() {
            return result;
        }
        byte = buf[*pos];
        *pos += 1;
        result |= ((byte & 0x7f) as i64) << shift;
        shift += 7;
        if byte & 0x80 == 0 || shift > 63 {
            break;
        }
    }
    if shift < 64 && (byte & 0x80) == 0 && (byte & 0x40) != 0 {
        result |= -1i64 << shift; // sign extend
    }
    result
}

/// Parse a (possibly fat) Mach-O file and return the slice matching
/// `want_cpu` (e.g. `CPU_X86_64`), together with the list of fat slices.
pub struct FatFile<'a> {
    pub data: &'a [u8],
    pub slices: Vec<(u32, u64, u64)>, // (cputype, offset, size)
}

impl<'a> FatFile<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, MachError> {
        if data.len() < 4 {
            return Err(MachError::Truncated("file header"));
        }
        let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if magic != FAT_MAGIC {
            let le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            if le == 0xcefaedfe {
                // 32-bit Mach-O (byte-swapped MH_MAGIC)
                return Err(MachError::Not64Bit);
            }
            if le != MH_MAGIC_64 {
                return Err(MachError::NotMachO);
            }
            return Ok(FatFile {
                data,
                slices: vec![], // thin file: slice 0 is the file itself
            });
        }
        let mut r = Reader::new(data);
        let _magic = r.u32le(); // big-endian magic read as LE, ignore
        // nfat_arch is big-endian too
        let be_u32 = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let n = be_u32(r.take(4)?);
        let mut slices = Vec::new();
        for _ in 0..n {
            let arch = r.take(20)?;
            let cputype = be_u32(&arch[0..4]);
            let _cpusub = be_u32(&arch[4..8]);
            let off = be_u32(&arch[8..12]) as u64;
            let size = be_u32(&arch[12..16]) as u64;
            let _align = be_u32(&arch[16..20]);
            slices.push((cputype, off, size));
        }
        Ok(FatFile { data, slices })
    }

    pub fn slice_data(&self, want_cpu: u32) -> Result<&'a [u8], MachError> {
        if self.slices.is_empty() {
            // thin file
            return Ok(self.data);
        }
        let (_cputype, off, size) = self
            .slices
            .iter()
            .find(|(cpu, _, _)| *cpu == want_cpu)
            .ok_or(MachError::FatNoSlice(want_cpu))?;
        let off = *off as usize;
        let size = *size as usize;
        self.data
            .get(off..off + size)
            .ok_or(MachError::Truncated("fat slice"))
    }
}

fn ver(v: u32) -> (u32, u32, u32) {
    ((v >> 16) & 0xffff, (v >> 8) & 0xff, v & 0xff)
}

/// Parse load commands of one slice into an `Image`.
pub fn parse_slice(slice: &[u8], path: &str) -> Result<Image, MachError> {
    if slice.len() < 32 {
        return Err(MachError::Truncated("mach header"));
    }
    let mut r = Reader::new(slice);
    let magic = r.u32le()?;
    if magic != MH_MAGIC_64 {
        return Err(MachError::NotMachO);
    }
    let cputype = r.u32le()?;
    let _cpusub = r.u32le()?;
    let filetype = r.u32le()?;
    let ncmds = r.u32le()?;
    let sizeofcmds = r.u32le()?;
    let flags = r.u32le()?;
    let _reserved = r.u32le()?;

    let mut img = Image {
        path: path.to_string(),
        cputype,
        filetype,
        flags,
        ..Default::default()
    };

    if (sizeofcmds as usize) > slice.len() - 32 {
        return Err(MachError::Truncated("load commands run past the end of the file"));
    }

    let mut cmd_pos = 32usize;
    for _ in 0..ncmds {
        if cmd_pos + 8 > slice.len() {
            return Err(MachError::Truncated("load command"));
        }
        let cmd = u32::from_le_bytes(slice[cmd_pos..cmd_pos + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(slice[cmd_pos + 4..cmd_pos + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || cmd_pos + cmdsize > slice.len() {
            return Err(MachError::Truncated("bad load command size"));
        }
        let body = &slice[cmd_pos..cmd_pos + cmdsize];

        match cmd {
            LC_SEGMENT_64 => {
                if body.len() < 72 {
                    return Err(MachError::Truncated("segment command"));
                }
                let mut rr = Reader::new(&body[8..]);
                let segname = rr.fixed16();
                let vmaddr = rr.u64le()?;
                let vmsize = rr.u64le()?;
                let fileoff = rr.u64le()?;
                let filesize = rr.u64le()?;
                let _maxprot = rr.u32le()?;
                let initprot = rr.u32le()?;
                let nsects = rr.u32le()?;
                let _sflags = rr.u32le()?;
                let mut sections = Vec::new();
                let mut sp = 8 + 64;
                for _ in 0..nsects {
                    if sp + 80 > body.len() {
                        return Err(MachError::Truncated("section"));
                    }
                    let mut sr = Reader::new(&body[sp..sp + 80]);
                    let sectname = sr.fixed16();
                    let sseg = sr.fixed16();
                    let addr = sr.u64le()?;
                    let size = sr.u64le()?;
                    sections.push(Section {
                        seg: sseg,
                        name: sectname,
                        addr,
                        size,
                    });
                    sp += 80;
                }
                img.segments.push(Segment {
                    name: segname,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    initprot,
                    nsects,
                    sections,
                });
            }
            LC_UUID => {
                if body.len() >= 24 {
                    let mut u = [0u8; 16];
                    u.copy_from_slice(&body[8..24]);
                    img.uuid = Some(u);
                }
            }
            LC_SYMTAB => {
                if body.len() >= 24 {
                    let g = |i: usize| {
                        u32::from_le_bytes(body[i..i + 4].try_into().unwrap()) as u64
                    };
                    // cmd, cmdsize, symoff, nsyms, stroff, strsize
                    img.symtab = Some((g(8), g(12), g(16)));
                }
            }
            LC_MAIN => {
                if body.len() >= 24 {
                    let entryoff =
                        u64::from_le_bytes(body[8..16].try_into().unwrap());
                    img.entry_off = Some(entryoff);
                }
            }
            LC_RPATH => {
                let mut rr = Reader::new(&body[8..]);
                let off = rr.u32le()? as usize;
                if off < body.len() {
                    let s = String::from_utf8_lossy(
                        body[off..].split(|&c| c == 0).next().unwrap_or(&[]),
                    )
                    .into_owned();
                    img.rpaths.push(s);
                }
            }
            LC_BUILD_VERSION => {
                if body.len() >= 24 {
                    let platform =
                        u32::from_le_bytes(body[8..12].try_into().unwrap());
                    let minos =
                        u32::from_le_bytes(body[12..16].try_into().unwrap());
                    img.platform = Some(platform);
                    img.minos = Some(ver(minos));
                }
            }
            LC_VERSION_MIN_MACOSX => {
                if body.len() >= 16 {
                    let minos = u32::from_le_bytes(body[8..12].try_into().unwrap());
                    let sdk = u32::from_le_bytes(body[12..16].try_into().unwrap());
                    img.platform = Some(1); // PLATFORM_MACOS
                    img.minos = Some(ver(minos));
                    let _ = sdk;
                }
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                if body.len() >= 48 {
                    let g = |i: usize| {
                        u32::from_le_bytes(body[i..i + 4].try_into().unwrap()) as u64
                    };
                    img.dyld_info = Some(DyldInfoSpans {
                        rebase: Span { off: g(8), size: g(12) },
                        bind: Span { off: g(16), size: g(20) },
                        weak_bind: Span { off: g(24), size: g(28) },
                        lazy_bind: Span { off: g(32), size: g(36) },
                        export: Span { off: g(40), size: g(44) },
                    });
                }
            }
            LC_DYLD_EXPORTS_TRIE | LC_CODE_SIGNATURE | LC_FUNCTION_STARTS
            | LC_DATA_IN_CODE | LC_SEGMENT_SPLIT_INFO | LC_DYLD_CHAINED_FIXUPS => {
                if body.len() >= 16 {
                    let off = u32::from_le_bytes(body[8..12].try_into().unwrap()) as u64;
                    let size = u32::from_le_bytes(body[12..16].try_into().unwrap()) as u64;
                    match cmd {
                        LC_DYLD_EXPORTS_TRIE => img.exports_trie = Some(Span { off, size }),
                        LC_DYLD_CHAINED_FIXUPS => img.chained_fixups = Some(Span { off, size }),
                        _ => {}
                    }
                }
            }
            _ => {}
        }

        // dylib-type commands share the dylib_command layout
        const LC_LOAD_WEAK_DYLIB: u32 = LC_REQ_DYLD | 0x18;
        const LC_LAZY_LOAD_DYLIB: u32 = LC_REQ_DYLD | 0x22;
        const LC_LOAD_DYLIB: u32 = 0xc;
        const LC_ID_DYLIB: u32 = 0xd;
        let is_dylib_cmd = matches!(
            cmd,
            LC_LOAD_DYLIB | LC_ID_DYLIB | LC_LAZY_LOAD_DYLIB
                | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LOAD_UPWARD_DYLIB
        );
        let weak = cmd == LC_LOAD_WEAK_DYLIB;
        if is_dylib_cmd {
            if body.len() >= 24 {
                let name_off = u32::from_le_bytes(body[8..12].try_into().unwrap()) as usize;
                let name = if name_off < body.len() {
                    String::from_utf8_lossy(
                        body[name_off..].split(|&c| c == 0).next().unwrap_or(&[]),
                    )
                    .into_owned()
                } else {
                    String::new()
                };
                if cmd == LC_ID_DYLIB {
                    // the image's own install name, consumes no bind ordinal
                    img.install_name = Some(name);
                } else if cmd == LC_LAZY_LOAD_DYLIB {
                    // loaded on demand, also consumes no bind ordinal
                    img.lazy_dylibs.push(name);
                } else {
                    img.dylibs.push(DylibDep {
                        name,
                        weak,
                        reexport: cmd == LC_REEXPORT_DYLIB,
                        upward: cmd == LC_LOAD_UPWARD_DYLIB,
                    });
                }
            }
        }

        cmd_pos += cmdsize;
    }

    // record ObjC metadata sections
    for seg in &img.segments {
        for sec in &seg.sections {
            if sec.name.starts_with("__objc_") {
                img.objc_sections.push(format!("{}.{}", seg.name, sec.name));
            }
        }
    }

    Ok(img)
}
