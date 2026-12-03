//! Dependency-closure analysis, the moral equivalent of `reef --list-missing`.

use crate::bundle::{expand_install_name, shim_candidates};
use crate::macho::{bind, FatFile, Image, MachError, CPU_X86_64};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub struct MissingEntry {
    pub install_name: String,
    pub referenced_from: String,
    pub weak: bool,
    pub searched: Vec<String>,
    pub shim_found: Option<String>,
}

pub struct Report {
    pub root: String,
    pub images: Vec<String>,
    pub missing: Vec<MissingEntry>,
    pub imports: BTreeMap<String, Vec<String>>, // image path -> imported symbol names
    pub errors: Vec<String>,
}

fn read_file(p: &Path) -> Result<Vec<u8>, MachError> {
    Ok(std::fs::read(p)?)
}

pub fn load_image(path: &Path) -> Result<(Vec<u8>, Image), MachError> {
    let data = read_file(path)?;
    let fat = FatFile::parse(&data)?;
    let slice = fat.slice_data(CPU_X86_64)?;
    let img = crate::macho::parse_slice(slice, &path.to_string_lossy())?;
    // Return the slice bytes themselves: bind/fixup offsets are slice-relative.
    Ok((slice.to_vec(), img))
}

/// Walk the dependency graph breadth-first, mapping /System/... to the shim
/// root, expanding @rpath, and reporting anything absent.
pub fn list_missing(root: &Path, shim_root: &Path) -> Report {
    let mut report = Report {
        root: root.to_string_lossy().into_owned(),
        images: Vec::new(),
        missing: Vec::new(),
        imports: BTreeMap::new(),
        errors: Vec::new(),
    };

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: std::collections::VecDeque<(PathBuf, String, bool)> =
        std::collections::VecDeque::new(); // (path, requested-as, weak)

    queue.push_back((root.to_path_buf(), root.to_string_lossy().into_owned(), false));

    while let Some((path, as_name, weak)) = queue.pop_front() {
        let key = path.to_string_lossy().into_owned();
        if !visited.insert(key) {
            continue;
        }
        if !path.exists() {
            report.missing.push(MissingEntry {
                install_name: as_name.clone(),
                referenced_from: String::new(),
                weak,
                searched: vec![],
                shim_found: None,
            });
            continue;
        }
        let (data, img) = match load_image(&path) {
            Ok(v) => v,
            Err(e) => {
                report
                    .errors
                    .push(format!("{}: {}", path.display(), e));
                continue;
            }
        };
        report.images.push(img.path.clone());

        let imports = bind::collect_imports(&img, &data);
        report
            .imports
            .insert(img.path.clone(), imports.iter().map(|i| i.name.clone()).collect());

        let loader_dir = path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let exec_dir = report
            .images
            .first()
            .and_then(|p0| Path::new(p0).parent().map(|p| p.to_path_buf()));

        for dep in &img.dylibs {
            let candidates = expand_install_name(&dep.name, &img.rpaths, &loader_dir, exec_dir.as_deref());
            let mut found: Option<PathBuf> = None;
            let mut searched = Vec::new();
            for cand in &candidates {
                searched.push(cand.display().to_string());
                if cand.exists() {
                    found = Some(cand.clone());
                    break;
                }
            }
            if found.is_none() {
                // try the shim root for /System/... (what reef actually loads)
                for cand in shim_candidates(&dep.name, shim_root) {
                    searched.push(cand.display().to_string());
                    if cand.exists() {
                        found = Some(cand.clone());
                        report.missing.push(MissingEntry {
                            install_name: dep.name.clone(),
                            referenced_from: img.path.clone(),
                            weak: dep.weak,
                            searched: searched.clone(),
                            shim_found: Some(cand.display().to_string()),
                        });
                        break;
                    }
                }
            }
            match found {
                Some(p) => queue.push_back((p, dep.name.clone(), dep.weak)),
                None => {
                    report.missing.push(MissingEntry {
                        install_name: dep.name.clone(),
                        referenced_from: img.path.clone(),
                        weak: dep.weak,
                        searched,
                        shim_found: None,
                    });
                }
            }
        }
    }
    report
}

/// Stub planning: group an image's imports by library and mark which ones
/// would have to come from a zero-return stub because the library is absent
/// on this system.
pub struct StubGroup {
    pub lib: String,
    pub resolved: bool,
    pub via_shim: bool,
    pub symbols: Vec<String>,
}

pub fn stub_plan(path: &Path, shim_root: &Path) -> Result<Vec<StubGroup>, MachError> {
    let (data, img) = load_image(path)?;
    let imports = bind::collect_imports(&img, &data);
    let mut by_lib: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for imp in &imports {
        let lib = bind::ordinal_name(imp.lib_ordinal, &img, &[]);
        by_lib.entry(lib).or_default().push(imp.name.clone());
    }

    // resolution status per dependency install name
    let loader_dir = path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut status: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for dep in &img.dylibs {
        let mut resolved = false;
        for c in expand_install_name(&dep.name, &img.rpaths, &loader_dir, None) {
            if c.exists() {
                resolved = true;
                break;
            }
        }
        let mut via_shim = false;
        if !resolved {
            for c in shim_candidates(&dep.name, shim_root) {
                if c.exists() {
                    resolved = true;
                    via_shim = true;
                    break;
                }
            }
        }
        status.insert(dep.name.clone(), (resolved, via_shim));
    }

    let mut out = Vec::new();
    for (lib, mut syms) in by_lib {
        // special ordinals (self, flat/weak lookup) fall back to the host;
        // unknown libraries are treated as present so we do not invent stubs
        let (resolved, via_shim) = status.get(&lib).copied().unwrap_or((true, false));
        syms.sort();
        syms.dedup();
        out.push(StubGroup {
            lib,
            resolved,
            via_shim,
            symbols: syms,
        });
    }
    Ok(out)
}

impl Report {
    pub fn to_json(&self) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        let missing_failed = self.missing.iter().filter(|m| m.shim_found.is_none()).count();
        writeln!(
            s,
            "{{\"summary\": {{\"images\": {}, \"failedImages\": {}, \"absentLibraries\": {}}},",
            self.images.len(),
            missing_failed,
            self.missing.len()
        )
        .ok();
        writeln!(s, " \"images\": [").ok();
        for (i, img) in self.images.iter().enumerate() {
            let comma = if i + 1 < self.images.len() { "," } else { "" };
            writeln!(s, "  {{\"path\": {:?}, \"kind\": \"{}\"}}{}", img, "image", comma).ok();
        }
        writeln!(s, " ],").ok();
        writeln!(s, " \"absentLibraries\": [").ok();
        for (i, m) in self.missing.iter().enumerate() {
            let comma = if i + 1 < self.missing.len() { "," } else { "" };
            let reason = if m.shim_found.is_some() {
                "shim (re-implemented on Linux)"
            } else if m.weak {
                "weak: absent"
            } else {
                "absent"
            };
            writeln!(
                s,
                "  {{\"installName\": {:?}, \"reason\": {:?}, \"weak\": {}, \"from\": {:?}}}{}",
                m.install_name,
                reason,
                m.weak,
                m.referenced_from,
                comma
            )
            .ok();
        }
        writeln!(s, " ],").ok();
        writeln!(s, " \"symbols\": [").ok();
        let mut first = true;
        for (img_path, syms) in &self.imports {
            for sym in syms {
                if !first {
                    writeln!(s, ",").ok();
                }
                first = false;
                write!(s, "  {{\"name\": {:?}, \"from\": {:?}}}", sym, img_path).ok();
            }
        }
        writeln!(s, "\n ]\n}}").ok();
        s
    }
}
