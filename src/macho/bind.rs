//! Symbol binding: the rebase and bind opcode interpreters, chained fixups
//! and export tries. These are the pieces reef implements natively when it
//! loads Mach-O images.

use super::{read_sleb, read_uleb, Image, Span};
use std::collections::BTreeMap;

/// One imported symbol with the library ordinal that is expected to provide it.
#[derive(Clone, Debug)]
pub struct Import {
    pub lib_ordinal: i64,
    pub name: String,
    pub weak: bool,
    pub lazy: bool,
    pub addend: i64,
}

/// One fixed-up location from rebase info (internal pointer).
#[derive(Clone, Copy, Debug)]
pub struct Rebase {
    pub vmaddr: u64,
    pub kind: u8,
}

pub const REBASE_TYPE_POINTER: u8 = 1;
pub const REBASE_TYPE_TEXT_ABSOLUTE32: u8 = 2;
pub const REBASE_TYPE_TEXT_PCREL32: u8 = 3;

// bind special ordinals
pub const BIND_SPECIAL_SELF: i64 = 0;
pub const BIND_SPECIAL_MAIN_EXECUTABLE: i64 = -1;
pub const BIND_SPECIAL_FLAT_LOOKUP: i64 = -2;
pub const BIND_SPECIAL_WEAK_LOOKUP: i64 = -3;

pub fn ordinal_name(ordinal: i64, image: &Image, _all: &[Image]) -> String {
    match ordinal {
        BIND_SPECIAL_SELF => image.path.clone(),
        BIND_SPECIAL_MAIN_EXECUTABLE => "<main executable>".into(),
        BIND_SPECIAL_FLAT_LOOKUP => "<flat namespace>".into(),
        BIND_SPECIAL_WEAK_LOOKUP => "<weak lookup>".into(),
        o if o > 0 => {
            let idx = (o - 1) as usize;
            match image.dylibs.get(idx) {
                Some(d) => d.name.clone(),
                None => format!("<ordinal {o}>"),
            }
        }
        o => format!("<ordinal {o}>"),
    }
}

/// Walk the classic dyld_info rebase stream.
pub fn parse_rebases(image: &Image, data: &[u8], span: Span) -> Vec<Rebase> {
    let mut out = Vec::new();
    let off = span.off as usize;
    let end = (span.off + span.size).min(data.len() as u64) as usize;
    if off >= end || off >= data.len() {
        return out;
    }
    let buf = &data[off..end];
    let mut p = 0usize;
    let mut seg_idx: usize = 0;
    let mut seg_off: u64 = 0;
    let mut kind = REBASE_TYPE_POINTER;
    loop {
        if p >= buf.len() {
            break;
        }
        let op = buf[p];
        p += 1;
        let opcode = op >> 4;
        let imm = op & 0x0f;
        match opcode {
            0 => break, // REBASE_OPCODE_DONE
            1 => {
                // SET_TYPE_IMM carries the type in its immediate nibble
                kind = imm as u8;
            }
            2 => {
                seg_idx = imm as usize;
                seg_off = read_uleb(buf, &mut p);
            }
            3 => {
                seg_off += read_uleb(buf, &mut p);
            }
            4 => {
                // SET_ADDRESS_ULEB: absolute segment offset
                seg_off = read_uleb(buf, &mut p);
            }
            5 => {
                push_rebase(image, seg_idx, seg_off, kind, &mut out);
            }
            6 => {
                for _ in 0..imm {
                    push_rebase(image, seg_idx, seg_off, kind, &mut out);
                    seg_off += 8;
                }
            }
            7 => {
                let count = read_uleb(buf, &mut p);
                let step = read_uleb(buf, &mut p);
                for _ in 0..count {
                    push_rebase(image, seg_idx, seg_off, kind, &mut out);
                    seg_off += step;
                }
            }
            8 => {
                let count = read_uleb(buf, &mut p);
                let skip = read_uleb(buf, &mut p);
                let step = read_uleb(buf, &mut p);
                for _ in 0..count {
                    push_rebase(image, seg_idx, seg_off, kind, &mut out);
                    seg_off += skip + step;
                }
            }
            _ => break, // unknown opcode, reef errors out here
        }
    }
    out
}

fn push_rebase(image: &Image, seg_idx: usize, seg_off: u64, kind: u8, out: &mut Vec<Rebase>) {
    if let Some(seg) = image.segments.get(seg_idx) {
        out.push(Rebase {
            vmaddr: seg.vmaddr + seg_off,
            kind,
        });
    }
}

/// Walk the classic bind stream. `which` selects bind / weak_bind / lazy_bind.
/// One bind fixup with its target location: segment index and offset
/// within that segment's vmaddr. Locations are what a loader needs; the
/// name-only `Import` view is a projection of this.
#[derive(Clone, Debug)]
pub struct BindEntry {
    pub seg_idx: usize,
    pub seg_off: u64,
    pub import: Import,
}

/// Walk a classic bind stream (bind / weak_bind / lazy_bind) with dyld's
/// opcode semantics, recording where every fixup lands. Each DO_BIND
/// writes one pointer at the current segment offset, then advances it by
/// the variant's step.
pub fn parse_bind_entries(
    _image: &Image,
    data: &[u8],
    span: Span,
    weak: bool,
    lazy: bool,
) -> Vec<BindEntry> {
    let mut out = Vec::new();
    let off = span.off as usize;
    let end = (span.off + span.size).min(data.len() as u64) as usize;
    if off >= end || off >= data.len() {
        return out;
    }
    let buf = &data[off..end];
    let mut p = 0usize;
    let mut ordinal: i64 = 0;
    let mut sym = String::new();
    let mut sym_flags_weak = false;
    let mut addend: i64 = 0;
    let mut seg_idx: usize = 0;
    let mut seg_off: u64 = 0;
    macro_rules! do_bind {
        () => {{
            out.push(BindEntry {
                seg_idx,
                seg_off,
                import: Import {
                    lib_ordinal: ordinal,
                    name: sym.clone(),
                    weak: weak || sym_flags_weak,
                    lazy,
                    addend,
                },
            });
        }};
    }
    loop {
        if p >= buf.len() {
            break;
        }
        let op = buf[p];
        p += 1;
        let opcode = op >> 4;
        let imm = op & 0x0f;
        match opcode {
            0 => {
                if lazy {
                    // lazy bind streams are sequences of entries separated
                    // by DONE; keep walking
                    continue;
                }
                break; // BIND_OPCODE_DONE
            }
            1 => ordinal = imm as i64,                       // SET_DYLIB_ORDINAL_IMM
            2 => ordinal = read_uleb(buf, &mut p) as i64,    // SET_DYLIB_ORDINAL_ULEB
            3 => {
                // SET_DYLIB_SPECIAL_IMM: negative immediate
                ordinal = if imm != 0 { -(imm as i64) } else { 0 };
            }
            4 => {
                // SET_SYMBOL_TRAILING_FLAGS_IMM: NUL-terminated name follows
                sym_flags_weak = imm & 0x01 != 0;
                let mut s = Vec::new();
                while p < buf.len() && buf[p] != 0 {
                    s.push(buf[p]);
                    p += 1;
                }
                p += 1;
                sym = String::from_utf8_lossy(&s).into_owned();
            }
            5 => {}                                     // SET_TYPE_IMM: pointer
            6 => addend = read_sleb(buf, &mut p),       // SET_ADDEND_SLEB
            7 => {
                // SET_SEGMENT_AND_OFFSET_ULEB
                seg_idx = imm as usize;
                seg_off = read_uleb(buf, &mut p);
            }
            8 => {
                // DO_BIND: one entry, advance by pointer size
                do_bind!();
                seg_off += 8;
            }
            9 => {
                // DO_BIND_ADD_ADDRESS_ULEB
                do_bind!();
                seg_off += read_uleb(buf, &mut p);
            }
            10 => {
                // DO_BIND_ADD_ADDRESS_IMM_SCALED
                do_bind!();
                seg_off += imm as u64 * 8;
            }
            11 => {
                // DO_BIND_ULEB_TIMES_SKIPPING_ULEB
                let count = read_uleb(buf, &mut p);
                let skip = read_uleb(buf, &mut p);
                for _ in 0..count {
                    do_bind!();
                    seg_off += 8 + skip;
                }
            }
            _ => break, // THREADED_* and anything else: classic streams stop
        }
    }
    out
}

/// Name-only view of a bind stream, used by the import analysis commands.
pub fn parse_binds(
    image: &Image,
    data: &[u8],
    span: Span,
    weak: bool,
    lazy: bool,
) -> Vec<Import> {
    parse_bind_entries(image, data, span, weak, lazy)
        .into_iter()
        .map(|e| e.import)
        .collect()
}

/// dyld_chained_fixups: imports table + per-segment chain start tables.
#[derive(Clone, Debug)]
pub struct ChainedSegment {
    pub pointer_format: u32,
    /// vmaddr of the segment's first page (chain locations are relative
    /// to this).
    pub segment_offset: u64,
    pub page_size: u16,
    /// One entry per page: u16 offset of the first fixup in the page,
    /// 0xFFFF when the page has none.
    pub page_starts: Vec<u16>,
}

#[derive(Clone, Debug)]
pub struct ChainedFixups {
    pub imports: Vec<Import>,
    pub pointer_format: u32,
    /// Kept for compatibility with earlier analysis output: the page-start
    /// values of the first segment that has any.
    pub starts: Vec<u64>,
    pub segments: Vec<ChainedSegment>,
}

/// Parse LC_DYLD_CHAINED_FIXUPS: header, imports (three standard dyld
/// encodings) and the per-segment page-start tables.
pub fn parse_chained_fixups(_image: &Image, data: &[u8], span: Span) -> Option<ChainedFixups> {
    let base = span.off as usize;
    if base + 28 > data.len() {
        return None;
    }
    let g32 = |i: usize| u32::from_le_bytes(data[base + i..base + i + 4].try_into().unwrap());
    let fixups_version = g32(0);
    let starts_offset = g32(4);
    let imports_offset = g32(8);
    let symbols_offset = g32(12);
    let imports_count = g32(16);
    let imports_format = g32(20);
    let _symbols_format = g32(24);
    if fixups_version != 0 {
        return None; // reef: "unsupported chained fixups version"
    }

    let sym_base = base + symbols_offset as usize;
    let name_at = |off: u32| -> String {
        let o = sym_base + off as usize;
        if o >= data.len() {
            return String::new();
        }
        String::from_utf8_lossy(data[o..].split(|&c| c == 0).next().unwrap_or(&[]))
            .into_owned()
    };
    let mut imports = Vec::new();
    // imports_format is 1-based per fixup-chains.h: 1 = CHAINED_IMPORT
    // (4 bytes), 2 = CHAINED_IMPORT_ADDEND (8), 3 = CHAINED_IMPORT_ADDEND64
    // (16). Array geometry as a fallback for out-of-range values.
    let stride = match imports_format {
        1 => 4usize,
        2 => 8usize,
        3 => 16usize,
        _ => {
            if imports_count > 0 && symbols_offset > imports_offset {
                ((symbols_offset - imports_offset) / imports_count) as usize
            } else {
                return None;
            }
        }
    };
    let addend_stride = match stride {
        4 => 0usize,
        8 => 4usize,
        16 => 8usize,
        _ => return None,
    };
    for i in 0..imports_count as usize {
        // records: format 0 = dyld_chained_import (4 bytes), 1 =
        // dyld_chained_import_addend (8), 2 = dyld_chained_import_addend64 (16)
        let e = base + imports_offset as usize + i * stride;
        if e + stride > data.len() {
            break;
        }
        let w = u32::from_le_bytes(data[e..e + 4].try_into().unwrap());
        // dyld_chained_import{,_addend}: lib_ordinal:8, weak_import:1,
        // symbol_name_offset:23 (bits 9..31); addend64 keeps a u64:
        // ordinal:16, weak:1, reserved:15, name:32
        let (ordinal, weak, name_off) = if addend_stride == 8 {
            let v = u64::from_le_bytes(data[e..e + 8].try_into().unwrap());
            ((v & 0xFFFF) as u32, (v >> 16) & 1 == 1, (v >> 32) as u32)
        } else {
            (w & 0xFF, (w >> 8) & 1 == 1, w >> 9)
        };
        let ordinal = ordinal as i16 as i64; // special ordinals are negative
        let addend = if addend_stride == 0 {
            0
        } else if addend_stride == 4 {
            i32::from_le_bytes(data[e + 4..e + 8].try_into().unwrap()) as i64
        } else {
            i64::from_le_bytes(data[e + 8..e + 16].try_into().unwrap())
        };
        imports.push(Import {
            lib_ordinal: ordinal,
            name: name_at(name_off),
            weak,
            lazy: false,
            addend,
        });
    }

    // starts list: dyld_chained_starts_in_image { seg_count u32,
    // seg_info_offset[] u32 } then per segment dyld_chained_starts_in_segment
    // { size u32, page_size u16, segment_index u16, segment_offset u32,
    // pointer_format u32, reserved u32, page_starts_count u16,
    // page_starts[] u16 } — count at +20, starts at +22
    let mut segments = Vec::new();
    let mut first_starts: Vec<u64> = Vec::new();
    let mut pointer_format: u32 = 0;
    let sbase = base + starts_offset as usize;
    if sbase + 4 <= data.len() {
        let seg_count =
            u32::from_le_bytes(data[sbase..sbase + 4].try_into().unwrap());
        for i in 0..seg_count as usize {
            let po = sbase + 4 + i * 4;
            if po + 4 > data.len() {
                break;
            }
            let seg_off =
                u32::from_le_bytes(data[po..po + 4].try_into().unwrap()) as usize;
            if seg_off == 0 {
                continue; // segment has no fixup chains
            }
            let q = sbase + seg_off;
            if q + 24 > data.len() {
                continue;
            }
            let page_size =
                u16::from_le_bytes(data[q + 4..q + 6].try_into().unwrap());
            // segment_index sits at q+6; it only names the load-command
            // segment, the chain walk keys off segment_offset
            let segment_offset =
                u32::from_le_bytes(data[q + 8..q + 12].try_into().unwrap())
                    as u64;
            let pf =
                u32::from_le_bytes(data[q + 12..q + 16].try_into().unwrap());
            // reserved u32 at q+16; page_starts_count is a u16 at q+20 and
            // the starts follow at q+22 (size = 22 + 2*count — proven
            // against CotEditor and the reef shims, not assumed)
            let pages_count =
                u16::from_le_bytes(data[q + 20..q + 22].try_into().unwrap())
                    as u32;
            let mut page_starts = Vec::new();
            let mut qp = q + 22;
            for _ in 0..pages_count {
                if qp + 2 > data.len() {
                    break; // malformed/truncated page-start table
                }
                let ps =
                    u16::from_le_bytes(data[qp..qp + 2].try_into().unwrap());
                qp += 2;
                page_starts.push(ps);
            }
            if pointer_format == 0 {
                pointer_format = pf;
            }
            if first_starts.is_empty() {
                first_starts = page_starts
                    .iter()
                    .filter(|&&s| s != 0xFFFF)
                    .map(|&s| s as u64)
                    .collect();
            }
            segments.push(ChainedSegment {
                pointer_format: pf,
                segment_offset,
                page_size,
                page_starts,
            });
        }
    }

    Some(ChainedFixups {
        imports,
        pointer_format,
        starts: first_starts,
        segments,
    })
}

/// Full export walk that reconstructs names properly (BFS with accumulated prefix).
pub fn parse_exports_named(data: &[u8], span: Span) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    let off = span.off as usize;
    let end = (span.off + span.size).min(data.len() as u64) as usize;
    if off >= end || off >= data.len() {
        return out;
    }
    let buf = &data[off..end];
    let mut queue = std::collections::VecDeque::new();
    queue.push_back((0usize, String::new()));
    while let Some((node, prefix)) = queue.pop_front() {
        if node >= buf.len() {
            continue;
        }
        let mut p = node;
        let terminal_size = read_uleb(buf, &mut p) as usize;
        if terminal_size > 0 {
            let flags = read_uleb(buf, &mut p);
            let addr = read_uleb(buf, &mut p);
            let _res = read_uleb(buf, &mut p); // ordinal / resolver info
            out.push((prefix.clone(), flags, addr));
        }
        let mut q = p + terminal_size;
        while q < buf.len() {
            let l = buf[q] as usize;
            if l == 0 {
                break;
            }
            if q + 1 + l > buf.len() {
                break;
            }
            let edge = String::from_utf8_lossy(&buf[q + 1..q + 1 + l]).into_owned();
            let mut r = q + 1 + l;
            let child = read_uleb(buf, &mut r) as usize;
            queue.push_back((child, format!("{prefix}{edge}")));
            q = r;
        }
    }
    out
}

/// Collect all imports of an image, choosing classic dyld_info or chained fixups.
pub fn collect_imports(image: &Image, data: &[u8]) -> Vec<Import> {
    let mut out: Vec<Import> = Vec::new();
    if let Some(span) = image.chained_fixups {
        if let Some(cf) = parse_chained_fixups(image, data, span) {
            out.extend(cf.imports);
            return out;
        }
    }
    if let Some(info) = &image.dyld_info {
        out.extend(parse_binds(image, data, info.bind, false, false));
        out.extend(parse_binds(image, data, info.weak_bind, true, false));
        out.extend(parse_binds(image, data, info.lazy_bind, false, true));
    }
    out
}


/// Ordinal -> dylib install name map for an image (LC_ID_DYLIB excluded).
pub fn ordinal_map(image: &Image) -> BTreeMap<i64, String> {
    let mut m = BTreeMap::new();
    for (i, d) in image.dylibs.iter().enumerate() {
        m.insert((i + 1) as i64, d.name.clone());
    }
    m
}
