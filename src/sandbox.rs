//! Landlock sandbox builder, using raw syscalls so the crate stays
//! dependency-free.
//!
//! Creates a Landlock ruleset that handles filesystem access, grants
//! read/execute on the given path subtrees, applies `no_new_privs` and
//! restricts the current process. Executing a command afterwards inherits
//! the restriction, which makes this usable as `tacho sandbox <path> -- cmd`.

use std::fmt;
use std::os::unix::io::RawFd;

extern "C" {
    fn syscall(num: i64, ...) -> i64;
    fn open64(path: *const u8, flags: i32) -> i32;
    fn close(fd: i32) -> i32;
}

const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
const SYS_LANDLOCK_ADD_RULE: i64 = 445;
const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;
const SYS_PRCTL: i64 = 157;

const LANDLOCK_CREATE_RULESET_VERSION: i64 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: i64 = 1;

const PR_SET_NO_NEW_PRIVS: i64 = 38;

// Landlock filesystem access rights (ABI v1..v3)
const LL_EXEC: u64 = 1 << 0;
const LL_WRITE_FILE: u64 = 1 << 1;
const LL_READ_FILE: u64 = 1 << 2;
const LL_READ_DIR: u64 = 1 << 3;
const LL_REMOVE_DIR: u64 = 1 << 4;
const LL_REMOVE_FILE: u64 = 1 << 5;
const LL_MAKE_CHAR: u64 = 1 << 6;
const LL_MAKE_DIR: u64 = 1 << 7;
const LL_MAKE_REG: u64 = 1 << 8;
const LL_MAKE_SOCK: u64 = 1 << 9;
const LL_MAKE_FIFO: u64 = 1 << 10;
const LL_MAKE_TRANS: u64 = 1 << 11;
const LL_MAKE_DEV: u64 = 1 << 12;
const LL_REFER: u64 = 1 << 13;
const LL_TRUNCATE: u64 = 1 << 14;

const O_PATH: i32 = 0o2000000;
const O_CLOEXEC: i32 = 0o2000000;

#[derive(Debug)]
pub enum SandboxError {
    /// Landlock is not available (kernel older than 5.13).
    Unsupported(i64),
    Syscall(&'static str, i32),
    OpenPath(String, i32),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SandboxError::Unsupported(v) => write!(
                f,
                "landlock not supported by this kernel (abi {v}); needs 5.13+"
            ),
            SandboxError::Syscall(name, e) => write!(f, "{name} failed (errno {e})"),
            SandboxError::OpenPath(p, e) => {
                write!(f, "cannot open {p} (errno {e})")
            }
        }
    }
}

/// Ask the kernel which Landlock ABI version it implements. Returns 0 when
/// Landlock is missing entirely.
pub fn abi_version() -> i64 {
    unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<u8>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    }
}

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: RawFd,
}

/// A single allow rule: filesystem access inside one subtree.
pub struct PathRule {
    pub path: String,
    pub read_dir: bool,
    pub exec: bool,
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Apply the sandbox to the current process.
///
/// `handled` is the set of rights the ruleset takes away everywhere;
/// each `PathRule` then re-grants its subset inside one subtree. Calls to
/// `prctl(PR_SET_NO_NEW_PRIVS)` and `landlock_restrict_self` are permanent
/// for this process and all its future children.
pub fn apply(handled: u64, rules: &[PathRule]) -> Result<(), SandboxError> {
    let ver = abi_version();
    if ver <= 0 {
        return Err(SandboxError::Unsupported(ver));
    }
    // stay inside what the running kernel actually knows
    let max_bits: u64 = if ver >= 3 {
        LL_TRUNCATE
    } else if ver >= 2 {
        LL_REFER
    } else {
        LL_MAKE_DEV
    };
    let handled = handled & ((max_bits << 1) - 1);

    let attr = RulesetAttr {
        handled_access_fs: handled,
    };
    let fd = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const RulesetAttr,
            std::mem::size_of::<RulesetAttr>(),
            0i64,
        )
    };
    if fd < 0 {
        return Err(SandboxError::Syscall("landlock_create_ruleset", errno()));
    }
    let fd = fd as RawFd;

    for rule in rules {
        let cpath = match std::ffi::CString::new(rule.path.clone()) {
            Ok(c) => c,
            Err(_) => {
                unsafe { close(fd) };
                return Err(SandboxError::OpenPath(rule.path.clone(), 0));
            }
        };
        let pfd = unsafe { open64(cpath.as_ptr() as *const u8, O_PATH | O_CLOEXEC) };
        if pfd < 0 {
            let e = errno();
            unsafe { close(fd) };
            return Err(SandboxError::OpenPath(rule.path.clone(), e));
        }
        let mut access = 0u64;
        if rule.exec {
            access |= LL_EXEC;
        }
        if rule.read_dir {
            access |= LL_READ_DIR;
        }
        access |= LL_READ_FILE;
        let pa = PathBeneathAttr {
            allowed_access: access,
            parent_fd: pfd,
        };
        let rc = unsafe {
            syscall(
                SYS_LANDLOCK_ADD_RULE,
                fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &pa as *const PathBeneathAttr,
                0i64,
            )
        };
        unsafe { close(pfd) };
        if rc != 0 {
            let e = errno();
            unsafe { close(fd) };
            return Err(SandboxError::Syscall("landlock_add_rule", e));
        }
    }

    if unsafe { syscall(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        let e = errno();
        unsafe { close(fd) };
        return Err(SandboxError::Syscall("prctl(PR_SET_NO_NEW_PRIVS)", e));
    }
    if unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, fd, 0i64) } != 0 {
        let e = errno();
        unsafe { close(fd) };
        return Err(SandboxError::Syscall("landlock_restrict_self", e));
    }
    unsafe { close(fd) };
    Ok(())
}

/// All filesystem rights, the default handled set.
pub fn all_fs_rights() -> u64 {
    LL_EXEC
        | LL_WRITE_FILE
        | LL_READ_FILE
        | LL_READ_DIR
        | LL_REMOVE_DIR
        | LL_REMOVE_FILE
        | LL_MAKE_CHAR
        | LL_MAKE_DIR
        | LL_MAKE_REG
        | LL_MAKE_SOCK
        | LL_MAKE_FIFO
        | LL_MAKE_TRANS
        | LL_MAKE_DEV
        | LL_REFER
        | LL_TRUNCATE
}

/// Grant read access everywhere Landlock ABI v1 needs to keep a program
/// usable, then restrict to `roots` plus the basics. Returns after
/// restriction, so the caller can exec something.
pub fn restrict_readonly(roots: &[String]) -> Result<(), SandboxError> {
    let mut rules: Vec<PathRule> = roots
        .iter()
        .map(|p| PathRule {
            path: p.clone(),
            read_dir: true,
            exec: true,
        })
        .collect();
    // a program without /dev/null and /proc is almost always broken
    for p in ["/dev", "/proc", "/sys"] {
        rules.push(PathRule {
            path: p.to_string(),
            read_dir: true,
            exec: false,
        });
    }
    apply(all_fs_rights(), &rules)
}
