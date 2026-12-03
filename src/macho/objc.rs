//! ObjC section extraction.
//!
//! reef links against a real Objective-C runtime, so the shim frameworks
//! carry real ObjC metadata sections. This module reads the parts that can
//! be decoded statically: class names via `__objc_classlist`, selector
//! strings via `__objc_selrefs`, and the `__objc_methname` /
//! `__objc_methtype` string pools. Pointer decoding handles both plain
//! binaries and the dyld chained fixups encoding (low 36 bits are the
//! target, top bit set means a bind we cannot resolve in-file).

use crate::macho::Image;

#[derive(Debug, Default)]
pub struct ObjcInfo {
    pub classes: Vec<String>,
    pub selectors: Vec<String>,
    pub method_names: Vec<String>,
    pub methtype_count: usize,
    pub has_classlist: bool,
}

/// vmaddr to file offset, image-relative. Plain and chained-encoded
/// pointers both land here eventually.
pub fn vm_to_off(img: &Image, vmaddr: u64) -> Option<u64> {
    for seg in &img.segments {
        if vmaddr >= seg.vmaddr && vmaddr < seg.vmaddr + seg.vmsize {
            let off = seg.fileoff + (vmaddr - seg.vmaddr);
            if off < seg.fileoff + seg.filesize {
                return Some(off);
            }
        }
    }
    None
}

/// Decode a raw 64-bit pointer from a data section. Handles the chained
/// fixup encoding: target in the low 36 bits, next/bind bits above. The
/// bind case has no in-file target and yields None.
pub fn decode_ptr(raw: u64) -> Option<u64> {
    if raw == 0 {
        return None;
    }
    if (raw >> 63) & 1 == 1 {
        return None;
    }
    if raw >> 36 != 0 {
        Some(raw & 0xF_FFFF_FFFF)
    } else {
        Some(raw)
    }
}

fn read_cstr(data: &[u8], off: u64) -> Option<String> {
    let start = off as usize;
    if start >= data.len() {
        return None;
    }
    let end = data[start..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| start + p)?;
    String::from_utf8(data[start..end].to_vec()).ok()
}

fn read_u64(data: &[u8], off: u64) -> Option<u64> {
    let off = off as usize;
    if off + 8 > data.len() {
        return None;
    }
    Some(u64::from_le_bytes(data[off..off + 8].try_into().ok()?))
}

fn section_span<'a>(img: &Image, name: &str) -> Option<(u64, u64)> {
    for seg in &img.segments {
        for sec in &seg.sections {
            if sec.name == name {
                return Some((sec.addr, sec.size));
            }
        }
    }
    None
}

/// Resolve a pointer field: decode, then vmaddr to file offset.
fn field_off(img: &Image, data: &[u8], addr: u64) -> Option<u64> {
    let raw = read_u64(data, addr)?;
    let vm = decode_ptr(raw)?;
    vm_to_off(img, vm)
}

/// Read the null-terminated string a pointer field points at.
fn field_cstr(img: &Image, data: &[u8], addr: u64) -> Option<String> {
    let off = field_off(img, data, addr)?;
    read_cstr(data, off)
}

/// Extract everything decodable from an image's ObjC sections.
pub fn extract(img: &Image, data: &[u8]) -> ObjcInfo {
    let mut info = ObjcInfo::default();

    // __objc_classlist: array of pointers to class_t. class_t.layout is at
    // +32; class_ro_t carries the name pointer at +24.
    if let Some((addr, size)) = section_span(img, "__objc_classlist") {
        info.has_classlist = true;
        if let Some(off) = vm_to_off(img, addr) {
            for i in 0..(size / 8) {
                if let Some(cls_off) = field_off(img, data, off + i * 8) {
                    let data_ptr = cls_off + 32;
                    if let Some(ro_off) = field_off(img, data, data_ptr) {
                        if let Some(name) = field_cstr(img, data, ro_off + 24) {
                            info.classes.push(name);
                        }
                    }
                }
            }
        }
    }

    // __objc_selrefs: array of pointers to selector strings.
    if let Some((addr, size)) = section_span(img, "__objc_selrefs") {
        if let Some(off) = vm_to_off(img, addr) {
            for i in 0..(size / 8) {
                if let Some(sel) = field_cstr(img, data, off + i * 8) {
                    info.selectors.push(sel);
                }
            }
        }
    }

    // String pools: split on NUL.
    if let Some((addr, size)) = section_span(img, "__objc_methname") {
        info.method_names = pool_strings(img, data, addr, size);
    }
    if let Some((addr, size)) = section_span(img, "__objc_methtype") {
        info.methtype_count = pool_strings(img, data, addr, size).len();
    }

    info.classes.dedup();
    info.selectors.dedup();
    info
}

/// Split a NUL-separated string pool at (addr, size) into non-empty strings.
fn pool_strings(img: &Image, data: &[u8], addr: u64, size: u64) -> Vec<String> {
    match vm_to_off(img, addr) {
        Some(off) => {
            let end = (off + size) as usize;
            if end > data.len() {
                Vec::new()
            } else {
                data[off as usize..end]
                    .split(|&b| b == 0)
                    .filter(|p| !p.is_empty())
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect()
            }
        }
        None => Vec::new(),
    }
}

impl ObjcInfo {
    pub fn report(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!("classes: {}\n", self.classes.len()));
        for c in &self.classes {
            s.push_str(&format!("  {c}\n"));
        }
        s.push_str(&format!("selectors: {}\n", self.selectors.len()));
        for sel in &self.selectors {
            s.push_str(&format!("  {sel}\n"));
        }
        s.push_str(&format!(
            "method name pool: {}\nmethod type pool: {}\n",
            self.method_names.len(),
            self.methtype_count
        ));
        s
    }
}
