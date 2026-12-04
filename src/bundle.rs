//! .app bundle resolution and path mapping, mirroring reef's behavior:
//! - Info.plist: CFBundleIdentifier, CFBundleExecutable, LSEnvironment
//!   (reef logs "reef: LSEnvironment %s %s" and exports it into the process)
//! - executable at Contents/MacOS/<CFBundleExecutable>
//! - /System/... library references are searched under the shim root
//!   `/usr/lib/cutefish-reef` (the "@root/" concept in reef's rodata).

use crate::macho::Image;
use crate::plist;
use std::path::{Path, PathBuf};

pub const DEFAULT_SHIM_ROOT: &str = "/usr/lib/cutefish-reef";

pub struct Bundle {
    pub path: PathBuf,
    pub info: plist::InfoPlist,
    pub bundle_id: Option<String>,
    pub executable_name: Option<String>,
    pub executable_path: Option<PathBuf>,
    pub ls_environment: Vec<(String, String)>,
}

pub fn is_bundle_dir(p: &Path) -> bool {
    p.is_dir() && p.extension().map(|e| e == "app").unwrap_or(false)
}

pub fn load_bundle(p: &Path) -> Result<Bundle, String> {
    let plist_path = p.join("Contents/Info.plist");
    let info = plist::load(&plist_path)?;
    let bundle_id = info.get("CFBundleIdentifier").map(|s| s.to_string());
    let exec_name = info.get("CFBundleExecutable").map(|s| s.to_string());
    let exec_path = match &exec_name {
        Some(name) => {
            let cand = p.join("Contents/MacOS").join(name);
            if cand.exists() {
                Some(cand)
            } else {
                // reef: "no main executable in the bundle"
                return Err(format!(
                    "{}: no main executable in the bundle (expected {})",
                    p.display(),
                    cand.display()
                ));
            }
        }
        None => None,
    };
    let ls_environment = info
        .dict("LSEnvironment")
        .into_iter()
        .collect::<Vec<(String, String)>>();
    Ok(Bundle {
        path: p.to_path_buf(),
        info,
        bundle_id,
        executable_name: exec_name,
        executable_path: exec_path,
        ls_environment,
    })
}

/// Expand @rpath/@loader_path/@executable_path in an install name.
pub fn expand_install_name(
    name: &str,
    rpaths: &[String],
    loader_dir: &Path,
    exec_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(rest) = name.strip_prefix("@rpath/") {
        for rp in rpaths {
            let expanded = expand_rpath_component(rp, loader_dir, exec_dir);
            out.push(PathBuf::from(expanded).join(rest));
        }
    } else if let Some(rest) = name.strip_prefix("@loader_path/") {
        out.push(loader_dir.join(rest));
    } else if let Some(rest) = name.strip_prefix("@executable_path/") {
        if let Some(ed) = exec_dir {
            out.push(ed.join(rest));
        }
    } else {
        out.push(PathBuf::from(name));
    }
    if out.is_empty() {
        out.push(PathBuf::from(name));
    }
    out
}

fn expand_rpath_component(rp: &str, loader_dir: &Path, exec_dir: Option<&Path>) -> String {
    let s = rp.replace("@loader_path", &loader_dir.to_string_lossy());
    if let Some(ed) = exec_dir {
        s.replace("@executable_path", &ed.to_string_lossy())
    } else {
        s
    }
}

/// Where reef looks for re-implemented System frameworks: the shim root.
/// A dependency named /System/Library/Frameworks/X.framework/... maps to
/// <shim_root>/System/Library/Frameworks/X.framework/...
pub fn shim_candidates(name: &str, shim_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for prefix in ["/System/", "/usr/lib/", "/usr/bin/", "/usr/sbin/"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            let mapped = shim_root.join(prefix.trim_start_matches('/')).join(rest);
            out.push(mapped);
            // also the root itself as-is (reef binds host /usr via "@root/")
            out.push(shim_root.join(name.trim_start_matches('/')));
        }
    }
    out
}

/// Which shim dylibs must be loaded to complete a launch closure: walk
/// the main image and every parsed dep's dependency names; an absolute
/// name that no loaded dep satisfies and that maps into the shim root
/// becomes an extra dep. Loaded shims can pull in further shims, so the
/// caller loops until this returns empty (it always terminates: names
/// are deduplicated and only files that exist are returned).
pub fn shim_closure(
    img: &Image,
    deps: &[(Image, Vec<u8>)],
    shim_root: &Path,
) -> Vec<PathBuf> {
    let mut names: Vec<String> = img.dylibs.iter().map(|d| d.name.clone()).collect();
    for (di, _) in deps {
        for d in &di.dylibs {
            names.push(d.name.clone());
        }
    }
    names.sort();
    names.dedup();
    let mut out = Vec::new();
    for name in names {
        if name.starts_with('@') {
            // @rpath/@loader_path names resolve inside the bundle closure
            continue;
        }
        if deps.iter().any(|d| crate::macho::symbols::dep_matches(d, &name)) {
            continue;
        }
        for c in shim_candidates(&name, shim_root) {
            if c.is_file() {
                out.push(c);
                break;
            }
        }
    }
    out
}

/// All Mach-O payloads in the bundle's Frameworks directory: loose dylibs
/// plus every framework's binary. Framework top-level entries are usually
/// symlinks into Versions/ (Current -> A), so the walk follows links and
/// deduplicates by canonical path — a framework counts once, not once per
/// alias. This is what feeds the dependency closure at launch; only
/// picking loose `*.dylib` files leaves the closure empty (maps=0) and
/// every bind resolves to a stub.
pub fn bundle_libraries(bundle: &Path) -> Vec<PathBuf> {
    let root = bundle.join("Contents/Frameworks");
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    collect_libraries(&root, &mut out, &mut seen);
    out.sort();
    out
}

fn collect_libraries(dir: &Path, out: &mut Vec<PathBuf>, seen: &mut std::collections::HashSet<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.filter_map(|e| e.ok()) {
        let p = e.path();
        // metadata follows symlinks: framework top-level links become
        // either the versioned payload (a file) or its container (a dir)
        let Ok(md) = std::fs::metadata(&p) else { continue };
        if md.is_dir() {
            collect_libraries(&p, out, seen);
        } else if looks_like_macho(&p) {
            let canon = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if seen.insert(canon) {
                out.push(p);
            }
        }
    }
}

/// Cheap Mach-O detection by magic: 64/32-bit LE, their byte-swapped
/// forms, and fat images. Avoids parsing every candidate fully.
fn looks_like_macho(p: &Path) -> bool {
    use std::io::Read;
    let mut hdr = [0u8; 4];
    let Ok(mut f) = std::fs::File::open(p) else { return false };
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    let le = u32::from_le_bytes(hdr);
    let be = u32::from_be_bytes(hdr);
    const MH_MAGIC: u32 = 0xfeed_face;
    const MH_CIGAM_64: u32 = 0xcffa_edfe;
    const MH_CIGAM: u32 = 0xcefa_edfe;
    const FAT_CIGAM: u32 = 0xbeba_feca;
    le == crate::macho::MH_MAGIC_64
        || le == MH_MAGIC
        || le == MH_CIGAM_64
        || le == MH_CIGAM
        || be == crate::macho::FAT_MAGIC
        || le == FAT_CIGAM
}
