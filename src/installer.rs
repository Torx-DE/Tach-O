//! App installation: turn a .dmg (or an already-extracted .app bundle)
//! into an installed app under ~/Tach-O/Applications plus a .desktop
//! launcher that starts it through the loader. Every step is logged so
//! the GUI can show a copyable log on failure, mirroring how Cutefish
//! surfaces errors.

use crate::bundle;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug)]
pub struct InstallOutcome {
    /// display name (CFBundleName or bundle stem)
    pub name: String,
    /// installed bundle, e.g. ~/Tach-O/Applications/Demo.app
    pub app_dir: PathBuf,
    /// launcher desktop file
    pub desktop_path: PathBuf,
    /// the Mach-O the launcher starts
    pub exec_path: PathBuf,
}

#[derive(Debug)]
pub struct InstallFailure {
    /// the full operation log up to and including the failure
    pub log: Vec<String>,
}

/// $HOME-relative defaults: apps land in ~/Tach-O/Applications, desktop
/// files in ~/.local/share/applications.
pub fn default_paths() -> (PathBuf, PathBuf) {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    (
        Path::new(&home).join("Tach-O/Applications"),
        Path::new(&home).join(".local/share/applications"),
    )
}

fn find_7z() -> Option<&'static str> {
    for c in ["7z", "7za", "7zr"] {
        if Command::new(c)
            .arg("--help")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return Some(c);
        }
    }
    None
}

/// Extract a .dmg with 7z into `dest` and return the path of the .app
/// bundle found inside. DMG layout varies: the bundle may sit at the top
/// level or inside an "Applications" symlink scene.
fn extract_dmg(
    dmg: &Path,
    dest: &Path,
    log: &mut Vec<String>,
) -> Result<PathBuf, String> {
    let tool = find_7z().ok_or_else(|| {
        "7z not found: install p7zip (e.g. 'sudo apt install p7zip-full') \
         to open .dmg images"
            .to_string()
    })?;
    log.push(format!("extracting {} with {tool}", dmg.display()));
    let out = Command::new(tool)
        .arg("x")
        .arg("-y")
        .arg(format!("-o{}", dest.display()))
        .arg(dmg)
        .output()
        .map_err(|e| format!("{tool}: {e}"))?;
    log.push(format!(
        "{tool} exit {}",
        out.status.code().unwrap_or(-1)
    ));
    if !out.status.success() {
        let tail = String::from_utf8_lossy(&out.stderr);
        let tail = tail.lines().rev().take(6).collect::<Vec<_>>();
        log.push("7z reported an error:".into());
        for l in tail.iter().rev() {
            log.push(format!("  {l}"));
        }
        return Err("extraction failed".into());
    }
    // find the first .app directory (breadth-first: prefer top level)
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(dest.to_path_buf());
    while let Some(dir) = queue.pop_front() {
        let mut entries: Vec<PathBuf> = match std::fs::read_dir(&dir) {
            Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.path()).collect(),
            Err(_) => continue,
        };
        entries.sort();
        for p in &entries {
            if bundle::is_bundle_dir(p) {
                return Ok(p.clone());
            }
        }
        for p in &entries {
            if p.is_dir() {
                queue.push_back(p.clone());
            }
        }
    }
    Err("no .app bundle found inside the image".into())
}

/// Install from a .dmg file or an .app directory. `tacho_bin` is the
/// command the launcher uses to start the app (e.g. "tacho").
pub fn install(
    src: &Path,
    apps_root: &Path,
    desktop_dir: &Path,
    tacho_bin: &str,
) -> Result<InstallOutcome, InstallFailure> {
    let mut log: Vec<String> = Vec::new();
    install_logged(src, apps_root, desktop_dir, tacho_bin, &mut log)
        .map_err(|e| {
            log.push(format!("error: {e}"));
            InstallFailure { log }
        })
}

fn install_logged(
    src: &Path,
    apps_root: &Path,
    desktop_dir: &Path,
    tacho_bin: &str,
    log: &mut Vec<String>,
) -> Result<InstallOutcome, String> {
    log.push(format!("installing {}", src.display()));

    let bundle_dir: PathBuf = if bundle::is_bundle_dir(src) {
        log.push("source is an .app bundle".into());
        src.to_path_buf()
    } else if src.extension().map(|e| e == "dmg").unwrap_or(false) {
        let tmp = std::env::temp_dir().join(format!(
            "tach-o-install-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(|e| format!("temp dir: {e}"))?;
        let found = extract_dmg(src, &tmp, log)?;
        log.push(format!("found bundle {}", found.display()));
        found
    } else {
        return Err(
            "not a .dmg image or an .app bundle: nothing to install".into(),
        );
    };

    let b = bundle::load_bundle(&bundle_dir)
        .map_err(|e| format!("cannot read bundle: {e}"))?;
    let exec = b
        .executable_path
        .clone()
        .ok_or("bundle has no main executable (CFBundleExecutable)")?;
    log.push(format!("main executable {}", exec.display()));

    let name = b
        .info
        .get("CFBundleName")
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            bundle_dir
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "App".into())
        });

    std::fs::create_dir_all(apps_root).map_err(|e| format!("{}: {e}", apps_root.display()))?;
    let dest = apps_root.join(format!("{name}.app"));
    if dest.exists() {
        log.push(format!("replacing existing {}", dest.display()));
        std::fs::remove_dir_all(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    }
    copy_tree(&bundle_dir, &dest)
        .map_err(|e| format!("copy to {}: {e}", dest.display()))?;
    log.push(format!("installed to {}", dest.display()));

    let dest_exec = dest
        .join("Contents/MacOS")
        .join(exec.file_name().unwrap_or_default());
    let desktop = write_app_desktop(desktop_dir, &name, &dest_exec, tacho_bin)
        .map_err(|e| format!("desktop entry: {e}"))?;
    log.push(format!("launcher written to {}", desktop.display()));

    Ok(InstallOutcome {
        name,
        app_dir: dest,
        desktop_path: desktop,
        exec_path: dest_exec,
    })
}

/// True for directories ending in .app (public so the CLI can branch on
/// bundle vs raw executable).
pub fn is_app_dir(p: &Path) -> bool {
    bundle::is_bundle_dir(p)
}

/// Recursive directory copy (std::fs::copy_dir_all is not stable yet).
/// Symlinks are recreated as symlinks rather than copied through:
/// macOS bundles version frameworks with links (Foo.framework/Foo ->
/// Versions/Current/Foo, Versions/Current -> A), and `fs::copy`
/// rejects them while copying through directory links could recurse.
pub fn copy_tree(src: &Path, dest: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dest)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let from = e.path();
        let to = dest.join(e.file_name());
        let ft = e.file_type()?;
        if ft.is_symlink() {
            #[cfg(unix)]
            {
                let target = std::fs::read_link(&from)?;
                let _ = std::fs::remove_file(&to);
                std::os::unix::fs::symlink(&target, &to)?;
            }
            #[cfg(not(unix))]
            {
                std::fs::copy(&from, &to)?;
            }
        } else if ft.is_dir() {
            copy_tree(&from, &to)?;
        } else {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Shell-quote a path for use inside a desktop file Exec line.
pub fn exec_quote(p: &Path) -> String {
    let s = p.to_string_lossy();
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' | '`' | '$' => out.push('\\'),
            _ => {}
        }
        out.push(c);
    }
    out.push('"');
    out
}

pub fn desktop_entry_text(
    name: &str,
    exec: &str,
    mime: Option<&str>,
    comment: Option<&str>,
) -> String {
    let mut t = String::new();
    t.push_str("[Desktop Entry]\n");
    t.push_str("Type=Application\n");
    t.push_str(&format!("Name={name}\n"));
    if let Some(c) = comment {
        t.push_str(&format!("Comment={c}\n"));
    }
    t.push_str(&format!("Exec={exec}\n"));
    t.push_str("Terminal=false\n");
    t.push_str("NoDisplay=false\n");
    if let Some(m) = mime {
        t.push_str(&format!("MimeType={m}\n"));
    }
    t.push_str("Categories=Utility;\n");
    t
}

/// Write the per-app launcher: starts the installed Mach-O through the
/// loader, exactly like any other desktop application entry.
pub fn write_app_desktop(
    desktop_dir: &Path,
    name: &str,
    exec_path: &Path,
    tacho_bin: &str,
) -> Result<PathBuf, String> {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c
            } else if c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    std::fs::create_dir_all(desktop_dir)
        .map_err(|e| format!("{}: {e}", desktop_dir.display()))?;
    let exec = format!("{tacho_bin} launch {}", exec_quote(exec_path));
    let text = desktop_entry_text(name, &exec, None, Some("Mac app via Tach-O"));
    let path = desktop_dir.join(format!("tach-o-{slug}.desktop"));
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

/// Register the GUI as the handler for .dmg files so double-clicking an
/// image in Dolphin (or any freedesktop file manager) opens Tach-O.
pub fn integrate_gui(desktop_dir: &Path, gui_exec: &str) -> Result<PathBuf, String> {
    std::fs::create_dir_all(desktop_dir)
        .map_err(|e| format!("{}: {e}", desktop_dir.display()))?;
    let text = desktop_entry_text(
        "Tach-O",
        gui_exec,
        Some("application/x-apple-diskimage"),
        Some("Install and run Mac apps"),
    );
    let path = desktop_dir.join("tach-o-gui.desktop");
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    // best effort: make the association effective immediately
    let _ = Command::new("xdg-mime")
        .args(["default", "tach-o-gui.desktop", "application/x-apple-diskimage"])
        .status();
    let _ = Command::new("update-desktop-database")
        .arg(desktop_dir)
        .status();
    Ok(path)
}
