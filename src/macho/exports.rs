//! Export-table decoding for Mach-O images.
//!
//! Two encodings exist in the wild:
//!
//! - the standard ld64 export trie, with length-prefixed edge strings and
//!   `[flags][addr][ordinal]` terminal records
//! - the variant used by the reef shim frameworks, where each node is
//!   `[tsize][tdata][ncount][edges]`, edges are NUL-terminated names followed
//!   by an absolute child offset, and `tdata` is `[flags u8][addr uleb]`
//!
//! Both are supported; `parse_exports` auto-detects the encoding.

use super::{read_uleb, Span};

/// One exported symbol: name, flag bits and virtual address.
#[derive(Clone, Debug)]
pub struct Export {
    pub name: String,
    pub flags: u64,
    pub addr: u64,
}

fn walk_variant(data: &[u8], span: Span) -> Vec<Export> {
    let mut out = Vec::new();
    let base = span.off as usize;
    let end = (span.off + span.size).min(data.len() as u64) as usize;
    if base >= end || base >= data.len() {
        return out;
    }
    let buf = &data[base..end];
    // (node offset, accumulated prefix); visited set guards against cycles
    let mut queue = std::collections::VecDeque::new();
    let mut visited = std::collections::BTreeSet::new();
    queue.push_back((0usize, String::new()));
    while let Some((node, prefix)) = queue.pop_front() {
        if node >= buf.len() || !visited.insert(node) {
            continue;
        }
        let mut q = node;
        let tsize = read_uleb(buf, &mut q) as usize;
        if tsize > 0 || q + tsize > buf.len() {
            if q + tsize > buf.len() {
                continue;
            }
            let tdata = &buf[q..q + tsize];
            q += tsize;
            if !tdata.is_empty() {
                let flags = tdata[0] as u64;
                let addr = read_uleb(tdata, &mut 1usize);
                out.push(Export {
                    name: prefix.clone(),
                    flags,
                    addr,
                });
            }
        }
        let ncount = read_uleb(buf, &mut q);
        for _ in 0..ncount.min(4096) {
            if q >= buf.len() || buf[q] == 0 && q + 1 >= buf.len() {
                break;
            }
            let e = match buf[q..].iter().position(|&c| c == 0) {
                Some(p) => q + p,
                None => break,
            };
            let name =
                String::from_utf8_lossy(&buf[q..e]).into_owned();
            q = e + 1;
            let off = read_uleb(buf, &mut q) as usize;
            queue.push_back((off, format!("{prefix}{name}")));
        }
    }
    out
}

fn walk_standard(data: &[u8], span: Span) -> Vec<Export> {
    let mut out = Vec::new();
    let base = span.off as usize;
    let end = (span.off + span.size).min(data.len() as u64) as usize;
    if base >= end || base >= data.len() {
        return out;
    }
    let buf = &data[base..end];
    let mut queue = std::collections::VecDeque::new();
    let mut visited = std::collections::BTreeSet::new();
    queue.push_back((0usize, String::new()));
    while let Some((node, prefix)) = queue.pop_front() {
        if node >= buf.len() || !visited.insert(node) {
            continue;
        }
        let mut q = node;
        let terminal_size = read_uleb(buf, &mut q) as usize;
        if terminal_size > 0 {
            if q + terminal_size > buf.len() {
                continue;
            }
            let flags = read_uleb(buf, &mut q);
            let addr = read_uleb(buf, &mut q);
            out.push(Export {
                name: prefix.clone(),
                flags,
                addr,
            });
        }
        let mut e = q + terminal_size;
        while e < buf.len() {
            let l = buf[e] as usize;
            if l == 0 || e + 1 + l > buf.len() {
                break;
            }
            let edge =
                String::from_utf8_lossy(&buf[e + 1..e + 1 + l]).into_owned();
            let mut r = e + 1 + l;
            let child = read_uleb(buf, &mut r) as usize;
            queue.push_back((child, format!("{prefix}{edge}")));
            e = r;
        }
    }
    out
}

/// Decode an export table, trying both encodings and keeping the one that
/// yields more identifier-like names.
pub fn parse_exports(data: &[u8], span: Span) -> Vec<Export> {
    let a = walk_standard(data, span);
    let b = walk_variant(data, span);
    let score = |v: &[Export]| -> usize {
        v.iter()
            .filter(|e| {
                !e.name.is_empty()
                    && e.name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
            })
            .count()
    };
    if score(&b) > score(&a) {
        b
    } else {
        a
    }
}

/// Decode specifically with the reef-variant encoding.
pub fn parse_exports_variant(data: &[u8], span: Span) -> Vec<Export> {
    walk_variant(data, span)
}

/// Decode specifically with the standard ld64 encoding.
pub fn parse_exports_standard(data: &[u8], span: Span) -> Vec<Export> {
    walk_standard(data, span)
}

/// Extract exports from the `LC_SYMTAB` nlist table (works for any unstripped
/// image, including the reef shims, which all carry full symbol tables).
///
/// `symtab` is the (symoff, nsyms, stroff) triple from the image header.
pub fn parse_symtab_exports(
    data: &[u8],
    symtab: (u64, u64, u64),
) -> Vec<Export> {
    let (symoff, nsyms, stroff) = symtab;
    let mut out = Vec::new();
    let n = nsyms.min(10_000_000) as usize;
    for i in 0..n {
        let e = symoff as usize + i * 16;
        if e + 16 > data.len() {
            break;
        }
        let n_strx =
            u32::from_le_bytes(data[e..e + 4].try_into().unwrap()) as usize;
        let n_type = data[e + 4];
        let n_value =
            u64::from_le_bytes(data[e + 8..e + 16].try_into().unwrap());
        if n_type & 0x01 == 0 {
            continue; // not N_EXT
        }
        let s = stroff as usize + n_strx;
        if s >= data.len() {
            continue;
        }
        let name = String::from_utf8_lossy(
            data[s..].split(|&c| c == 0).next().unwrap_or(&[]),
        )
        .into_owned();
        out.push(Export {
            name,
            flags: 0,
            addr: n_value,
        });
    }
    out
}
