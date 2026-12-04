//! ObjC runtime bridge.
//!
//! The shim frameworks carry real Objective-C code that imports
//! objc_msgSend, objc_getClass and sel_registerName; reef satisfies those
//! imports from its host side with a real runtime. This module is the
//! Tach-O equivalent: it registers the classes, selectors and IMPs parsed
//! out of the image's static metadata, and exposes the same three entry
//! points with the System V x86_64 ABI macOS binaries already use, so
//! shim code can call them unchanged.
//!
//! Dispatch is built entirely from the extracted metadata: an object's
//! first word (its isa) selects the class, the selector string selects
//! the method, and the method's IMP is called. Class-method dispatch
//! treats the class itself as the object, which covers class methods; a
//! metaclass round-trip comes later.

use crate::macho::{loader::MappedImage, objc, Image};
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Default)]
pub struct ClassRuntime {
    pub name: String,
    /// selector name -> IMP (runtime address)
    pub methods: HashMap<String, u64>,
}

#[derive(Default)]
pub struct ObjcRuntime {
    /// runtime class address -> class. Metaclasses are registered here
    /// too: their method lists ARE the class methods, and dispatch
    /// reaches them naturally through a class object's isa.
    pub classes: HashMap<usize, ClassRuntime>,
    /// selector string pointer -> name, the sel_registerName table
    pub sels: HashMap<usize, String>,
    /// addresses that are the isa target of some other entry: these are
    /// metaclasses and must not be returned by objc_getClass
    pub is_meta: std::collections::HashSet<usize>,
}

static RUNTIME: OnceLock<ObjcRuntime> = OnceLock::new();

/// Build the runtime from an image's static ObjC metadata, with every
/// vmaddr translated into the mapped image by the slide.
pub fn build(img: &Image, data: &[u8], m: &MappedImage) -> ObjcRuntime {
    let info = objc::extract(img, data);
    let mut rt = ObjcRuntime::default();
    let mut present: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for cls in &info.classes {
        if cls.vmaddr != 0 {
            present.insert(cls.vmaddr);
        }
    }
    for cls in &info.classes {
        if cls.vmaddr == 0 {
            continue;
        }
        let mut entry = ClassRuntime {
            name: cls.name.clone(),
            methods: HashMap::new(),
        };
        for mth in &cls.methods {
            entry.methods.insert(mth.sel.clone(), mth.imp + m.slide);
        }
        rt.classes.insert((cls.vmaddr + m.slide) as usize, entry);
        // an isa target inside this image is that class's metaclass
        if cls.meta_vmaddr != 0 && present.contains(&cls.meta_vmaddr) {
            rt.is_meta.insert((cls.meta_vmaddr + m.slide) as usize);
        }
    }
    for (sel, vm) in &info.selector_addrs {
        if *vm != 0 {
            rt.sels.insert((vm + m.slide) as usize, sel.clone());
        }
    }
    rt
}

/// Install as the process-wide runtime. Later calls keep the first
/// registration (real runtimes behave the same: classes register once).
pub fn register(rt: ObjcRuntime) -> bool {
    RUNTIME.set(rt).is_ok()
}

pub fn registered() -> Option<&'static ObjcRuntime> {
    RUNTIME.get()
}

// ---- the ABI surface shim code imports ----

/// objc_getClass: class name -> runtime class address (0 when unknown).
#[unsafe(no_mangle)]
pub extern "C" fn tacho_objc_getClass(name: *const u8) -> usize {
    let Some(name) = cstr(name) else {
        return 0;
    };
    let Some(rt) = registered() else {
        log_miss("class", name.as_str(), "no runtime");
        return 0;
    };
    let hit = rt
        .classes
        .iter()
        .find(|(addr, c)| c.name == name && !rt.is_meta.contains(addr))
        .map(|(addr, _)| *addr);
    if hit.is_none() {
        log_miss("class", name.as_str(), "not registered");
    }
    hit.unwrap_or(0)
}

/// Rate-limited diagnostics for runtime misses (TACHO_BRIDGE_LOG=1):
/// a shim stuck in a retry loop shows up as one repeated line instead of
/// an unbounded stream or a silently spinning process.
pub fn log_miss(kind: &str, name: &str, why: &str) {
    if std::env::var("TACHO_BRIDGE_LOG").as_deref() != Ok("1") {
        return;
    }
    use std::collections::HashSet;
    use std::sync::Mutex;
    static SEEN: Mutex<Option<HashSet<String>>> = Mutex::new(None);
    let key = format!("{kind}:{name}:{why}");
    let mut g = SEEN.lock().unwrap();
    let set = g.get_or_insert_with(HashSet::new);
    if set.insert(key) {
        eprintln!("bridge: {kind} miss: {name:?} ({why})");
    }
}

/// sel_registerName: intern a selector, returning its string pointer.
#[unsafe(no_mangle)]
pub extern "C" fn tacho_sel_registerName(name: *const u8) -> usize {
    let Some(name) = cstr(name) else {
        return 0;
    };
    // intern NUL-terminated, like a real runtime's selector table: callers
    // treat the pointer as a C string, and our dispatch scans for the NUL.
    // Dedupe by name — a retry loop calling this every iteration must not
    // leak a fresh copy each time.
    use std::collections::HashMap;
    use std::sync::Mutex;
    static SELS: Mutex<Option<HashMap<String, usize>>> = Mutex::new(None);
    let mut g = SELS.lock().unwrap();
    let map = g.get_or_insert_with(HashMap::new);
    if let Some(&p) = map.get(&name) {
        return p;
    }
    let mut s = name.clone();
    s.push('\0');
    let leaked: &'static str = Box::leak(s.into_boxed_str());
    map.insert(name, leaked.as_ptr() as usize);
    leaked.as_ptr() as usize
}

/// objc_msgSend for the common integer/pointer-return case: obj's isa
/// picks the class, the selector picks the IMP, the IMP is called with
/// (self, _cmd, a1, a2). Struct returns and floats go through the ABI
/// variants real runtimes provide; those come when a shim needs them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tacho_objc_msgSend(
    obj: usize,
    sel: usize,
    a1: usize,
    a2: usize,
) -> usize {
    dispatch_with(registered(), obj, sel, a1, a2)
}

/// objc_getClass against an explicit runtime (the class, never a
/// metaclass).
pub fn class_by_name(rt: &ObjcRuntime, name: &str) -> Option<usize> {
    rt.classes
        .iter()
        .find(|(addr, c)| c.name == name && !rt.is_meta.contains(addr))
        .map(|(addr, _)| *addr)
}

/// Merge another image's registrations into `dst` (keyed by runtime
/// address, so distinct mappings never collide).
pub fn merge(dst: &mut ObjcRuntime, other: ObjcRuntime) {
    dst.classes.extend(other.classes);
    dst.sels.extend(other.sels);
    dst.is_meta.extend(other.is_meta);
}

/// Dispatch against an explicit runtime; the process-wide registry is a
/// projection of this.
pub unsafe fn dispatch_with(
    rt: Option<&ObjcRuntime>,
    obj: usize,
    sel: usize,
    a1: usize,
    a2: usize,
) -> usize {
    if obj == 0 {
        return 0;
    }
    let Some(rt) = rt else {
        return 0;
    };
    let isa = unsafe { *(obj as *const usize) };
    // instance dispatch goes through the isa; a class object dispatches
    // against its own method list (class methods) until metaclasses are
    // decoded from the shims
    let cls = match rt.classes.get(&isa) {
        Some(c) => c,
        None => match rt.classes.get(&obj) {
            Some(c) => c,
            None => return 0,
        },
    };
    let sel_name = rt
        .sels
        .get(&sel)
        .cloned()
        .unwrap_or_else(|| sel_str(sel).unwrap_or_default());
    let Some(imp) = cls.methods.get(&sel_name).copied() else {
        log_miss("selector", &sel_name, &format!("class {}", cls.name));
        return 0;
    };
    let f: extern "C" fn(usize, usize, usize, usize) -> usize =
        unsafe { std::mem::transmute(imp) };
    f(obj, sel, a1, a2)
}

fn sel_str(p: usize) -> Option<String> {
    if p == 0 {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while *(p as *const u8).add(len) != 0 && len < 4096 {
            len += 1;
        }
        Some(String::from_utf8_lossy(
            std::slice::from_raw_parts(p as *const u8, len),
        )
        .into_owned())
    }
}

fn cstr(p: *const u8) -> Option<String> {
    if p.is_null() {
        return None;
    }
    sel_str(p as usize)
}

/// Symbols this bridge contributes to a resolver universe. Shim binaries
/// import exactly these names when they use ObjC.
pub fn runtime_symbols() -> Vec<(&'static str, usize)> {
    type MsgSend = unsafe extern "C" fn(usize, usize, usize, usize) -> usize;
    type ClassFn = extern "C" fn(*const u8) -> usize;
    vec![
        ("objc_msgSend", tacho_objc_msgSend as MsgSend as usize),
        ("objc_msgSendSuper", tacho_objc_msgSend as MsgSend as usize),
        ("objc_getClass", tacho_objc_getClass as ClassFn as usize),
        ("sel_registerName", tacho_sel_registerName as ClassFn as usize),
    ]
}

/// Convenience: register + report. Returns (classes, methods, selectors).
pub fn install(img: &Image, data: &[u8], m: &MappedImage) -> (usize, usize, usize) {
    let rt = build(img, data, m);
    let c = rt.classes.len();
    let mth = rt.classes.values().map(|x| x.methods.len()).sum();
    let sels = rt.sels.len();
    register(rt);
    (c, mth, sels)
}
