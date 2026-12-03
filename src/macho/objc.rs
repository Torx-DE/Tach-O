//! ObjC section extraction.
//!
//! reef links against a real Objective-C runtime, so the shim frameworks
//! carry real ObjC metadata sections. This module reads the parts that can
//! be decoded statically: class names via `__objc_classlist`, per-class
//! method lists (both the modern relative encoding and the classic
//! pointer-based one), selector strings via `__objc_selrefs`, and the
//! `__objc_methname` / `__objc_methtype` string pools. Pointer decoding
//! handles both plain binaries and the dyld chained fixups encoding (low
//! 36 bits are the target, top bit set means a bind we cannot resolve
//! in-file).

use crate::macho::Image;

#[derive(Clone, Debug)]
pub struct MethodEntry {
    pub sel: String,
    pub imp: u64,
}

#[derive(Clone, Debug)]
pub struct ClassInfo {
    pub name: String,
    /// vmaddr of the class_t structure
    pub vmaddr: u64,
    /// vmaddr of this class's metaclass (the isa field), 0 when the isa
    /// pointer is unresolved or external
    pub meta_vmaddr: u64,
    pub methods: Vec<MethodEntry>,
}

#[derive(Debug, Default)]
pub struct ObjcInfo {
    pub classes: Vec<ClassInfo>,
    pub selectors: Vec<String>,
    /// (selector string, its vmaddr) in selrefs order
    pub selector_addrs: Vec<(String, u64)>,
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

/// file offset to vmaddr, the inverse mapping. Class addresses and
/// selector addresses are handed to the bridge as vmaddrs so a mapped
/// image can translate them with its slide.
pub fn off_to_vm(img: &Image, off: u64) -> Option<u64> {
    for seg in &img.segments {
        if off >= seg.fileoff && off < seg.fileoff + seg.filesize {
            return Some(seg.vmaddr + (off - seg.fileoff));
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

fn read_u32(data: &[u8], off: u64) -> Option<u32> {
    let off = off as usize;
    if off + 4 > data.len() {
        return None;
    }
    Some(u32::from_le_bytes(data[off..off + 4].try_into().ok()?))
}

fn read_i32(data: &[u8], off: u64) -> Option<i32> {
    read_u32(data, off).map(|v| v as i32)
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

/// Parse a method_list_t at vmaddr `addr`. The header is two u32s: the
/// first carries entsize, with bit 31 set for relative methods, the second
/// is the count. Relative entries are three i32s (12 bytes), each an
/// offset from its own vmaddr; classic entries are three 64-bit pointers
/// (24 bytes).
fn parse_method_list(img: &Image, data: &[u8], addr: u64) -> Vec<MethodEntry> {
    let mut out = Vec::new();
    let Some(list_off) = vm_to_off(img, addr) else {
        return out;
    };
    let Some(h0) = read_u32(data, list_off) else {
        return out;
    };
    let Some(count) = read_u32(data, list_off + 4) else {
        return out;
    };
    let relative = h0 & 0x8000_0000 != 0;
    let stride = if relative { 12 } else { 24 };
    for i in 0..count {
        let entry_vm = addr + 8 + i as u64 * stride;
        let Some(entry_off) = vm_to_off(img, entry_vm) else {
            continue;
        };
        if relative {
            let name_rel = read_i32(data, entry_off).unwrap_or(0) as i64;
            let imp_rel = read_i32(data, entry_off + 8).unwrap_or(0) as i64;
            let name_vm = (entry_vm as i64 + name_rel) as u64;
            let imp_vm = (entry_vm as i64 + 8 + imp_rel) as u64;
            let sel = match vm_to_off(img, name_vm) {
                Some(o) => read_cstr(data, o).unwrap_or_default(),
                None => String::new(),
            };
            out.push(MethodEntry { sel, imp: imp_vm });
        } else {
            let sel = match read_u64(data, entry_off)
                .and_then(|raw| decode_ptr(raw))
                .and_then(|vm| vm_to_off(img, vm))
            {
                Some(o) => read_cstr(data, o).unwrap_or_default(),
                None => String::new(),
            };
            let imp = read_u64(data, entry_off + 16)
                .and_then(|raw| decode_ptr(raw))
                .unwrap_or(0);
            out.push(MethodEntry { sel, imp });
        }
    }
    out
}

/// Extract everything decodable from an image's ObjC sections.
pub fn extract(img: &Image, data: &[u8]) -> ObjcInfo {
    let mut info = ObjcInfo::default();

    // __objc_classlist: array of pointers to class_t. class_t.layout is at
    // +32; class_ro_t carries the name pointer at +24 and baseMethods at
    // +32.
    if let Some((addr, size)) = section_span(img, "__objc_classlist") {
        info.has_classlist = true;
        if let Some(off) = vm_to_off(img, addr) {
            for i in 0..(size / 8) {
                if let Some(cls_off) = field_off(img, data, off + i * 8) {
                    // class_t: isa at +0, super at +8, cache +16, vtable
                    // +24, data/ro at +32. The isa targets this class's
                    // metaclass, which lives in the same classlist.
                    let meta_vmaddr = read_u64(data, cls_off)
                        .and_then(|raw| decode_ptr(raw))
                        .filter(|vm| vm_to_off(img, *vm).is_some())
                        .unwrap_or(0);
                    let data_ptr = cls_off + 32;
                    if let Some(ro_off) = field_off(img, data, data_ptr) {
                        let name = field_cstr(img, data, ro_off + 24)
                            .unwrap_or_else(|| "<unnamed>".into());
                        let methods = match read_u64(data, ro_off + 32)
                            .and_then(|raw| decode_ptr(raw))
                        {
                            Some(ml) => parse_method_list(img, data, ml),
                            None => Vec::new(),
                        };
                        let vmaddr =
                            off_to_vm(img, cls_off).unwrap_or(0);
                        info.classes.push(ClassInfo { name, vmaddr, meta_vmaddr, methods });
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
                    info.selectors.push(sel.clone());
                    // the string's own vmaddr, for the bridge's selector table
                    if let Some(str_off) = field_off(img, data, off + i * 8) {
                        let vm = off_to_vm(img, str_off).unwrap_or(0);
                        info.selector_addrs.push((sel, vm));
                    }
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
    pub fn report(&self, verbose: bool) -> String {
        let mut s = String::new();
        s.push_str(&format!("classes: {}\n", self.classes.len()));
        for c in &self.classes {
            s.push_str(&format!("  {} ({} methods)\n", c.name, c.methods.len()));
            if verbose {
                for m in &c.methods {
                    s.push_str(&format!("    {} -> imp 0x{:x}\n", m.sel, m.imp));
                }
            }
        }
        s.push_str(&format!("selectors: {}\n", self.selectors.len()));
        if verbose {
            for sel in &self.selectors {
                s.push_str(&format!("  {sel}\n"));
            }
        }
        s.push_str(&format!(
            "method name pool: {}\nmethod type pool: {}\n",
            self.method_names.len(),
            self.methtype_count
        ));
        s
    }

    /// Bridge table: classes with their method lists, JSON. This is the
    /// input a runtime bridge would consume to register selectors and
    /// hook IMPs.
    pub fn to_json(&self) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        writeln!(s, "{{").ok();
        writeln!(s, " \"classes\": [").ok();
        for (i, c) in self.classes.iter().enumerate() {
            let comma = if i + 1 < self.classes.len() { "," } else { "" };
            writeln!(s, "  {{\"name\": {:?}, \"methods\": [", c.name).ok();
            for (j, m) in c.methods.iter().enumerate() {
                let mc = if j + 1 < c.methods.len() { "," } else { "" };
                writeln!(
                    s, "    {{\"sel\": {:?}, \"imp\": \"0x{:x}\"}}{}",
                    m.sel, m.imp, mc
                )
                .ok();
            }
            writeln!(s, "  ]}}{}", comma).ok();
        }
        writeln!(s, " ],").ok();
        write!(s, " \"selectors\": [").ok();
        for (i, sel) in self.selectors.iter().enumerate() {
            let comma = if i + 1 < self.selectors.len() { ", " } else { "" };
            write!(s, "{:?}{}", sel, comma).ok();
        }
        writeln!(s, "]\n}}").ok();
        s
    }
}
