//! .app bundle resolution and path mapping, mirroring reef's behavior:
//! - Info.plist: CFBundleIdentifier, CFBundleExecutable, LSEnvironment
//!   (reef logs "reef: LSEnvironment %s %s" and exports it into the process)
//! - executable at Contents/MacOS/<CFBundleExecutable>
//! - /System/... library references are searched under the shim root
//!   `/usr/lib/cutefish-reef` (the "@root/" concept in reef's rodata).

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
