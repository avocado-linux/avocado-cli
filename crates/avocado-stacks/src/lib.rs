//! Content-addressed layer cache for Avocado build state (the composefs model).
//!
//! On disk (see README.md):
//!   objects/ab/cdef…     file contents by sha256: the only copy of any file
//!   layers/<key>.dump    canonical composefs dump: the full tree (paths, modes, owners, xattrs → objects)
//!   layers/<key>.erofs   that dump compiled by `mkcomposefs --from-file`
//!   layers/<key>.json    the record; its presence is the commit point
//!   views/<name>/{upper,work,merged} + views/<name>.json   a mounted view = a lease on its layer
//!   locks/<key>.lock     per-key build lock (flock)
//!   pins/<name>          layer keys a project pins against GC
//!   gc.lock              writers hold it shared, GC exclusive
//!
//! Everything here runs as root inside the privileged helper container.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Files up to this size are inlined into the EROFS image instead of becoming objects.
pub const INLINE_MAX: u64 = 64;
/// The layer every view starts from: an empty root directory.
pub const EMPTY_KEY: &str = "empty";

const S_IFMT: u32 = libc::S_IFMT;
const S_IFREG: u32 = libc::S_IFREG;
const S_IFDIR: u32 = libc::S_IFDIR;
const S_IFLNK: u32 = libc::S_IFLNK;

/// One line of a composefs dump.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub path: Vec<u8>,
    pub size: u64,
    pub mode: u32,
    pub hardlink: bool,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub mtime: (i64, u32),
    pub payload: Option<Vec<u8>>,
    pub content: Option<Vec<u8>>,
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Entry {
    pub fn is_reg(&self) -> bool {
        self.mode & S_IFMT == S_IFREG && !self.hardlink
    }
    /// The object this entry's data lives in, if any.
    pub fn object(&self) -> Option<&str> {
        if !self.is_reg() {
            return None;
        }
        self.payload
            .as_deref()
            .and_then(|p| std::str::from_utf8(p).ok())
    }
}

fn esc(out: &mut Vec<u8>, b: &[u8], xattr_key: bool) {
    if b == b"-" {
        out.extend_from_slice(b"\\x2d");
        return;
    }
    for &c in b {
        if c == b'\\' {
            out.extend_from_slice(b"\\\\");
        } else if c <= 0x20 || c >= 0x7f || (xattr_key && c == b'=') {
            out.extend_from_slice(format!("\\x{c:02x}").as_bytes());
        } else {
            out.push(c);
        }
    }
}

fn esc_opt(out: &mut Vec<u8>, v: &Option<Vec<u8>>) {
    match v {
        None => out.push(b'-'),
        Some(b) => esc(out, b, false),
    }
}

fn unesc(s: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' {
            match s.get(i + 1) {
                Some(b'\\') => {
                    out.push(b'\\');
                    i += 2
                }
                Some(b'n') => {
                    out.push(b'\n');
                    i += 2
                }
                Some(b'r') => {
                    out.push(b'\r');
                    i += 2
                }
                Some(b't') => {
                    out.push(b'\t');
                    i += 2
                }
                Some(b'x') => {
                    let h = std::str::from_utf8(
                        s.get(i + 2..i + 4).ok_or_else(|| anyhow!("bad escape"))?,
                    )?;
                    out.push(u8::from_str_radix(h, 16)?);
                    i += 4
                }
                _ => bail!("bad escape in dump"),
            }
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn unesc_opt(s: &[u8]) -> Result<Option<Vec<u8>>> {
    if s == b"-" {
        Ok(None)
    } else {
        Ok(Some(unesc(s)?))
    }
}

pub fn write_dump(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len() * 120);
    for e in entries {
        esc(&mut out, &e.path, false);
        let mode = if e.hardlink {
            format!("@{:o}", e.mode)
        } else {
            format!("{:o}", e.mode)
        };
        // nlink is not part of the model: mkcomposefs derives it.
        out.extend_from_slice(
            format!(
                " {} {} 1 {} {} {} {}.{} ",
                e.size, mode, e.uid, e.gid, e.rdev, e.mtime.0, e.mtime.1
            )
            .as_bytes(),
        );
        esc_opt(&mut out, &e.payload);
        out.push(b' ');
        esc_opt(&mut out, &e.content);
        out.extend_from_slice(b" -");
        for (k, v) in &e.xattrs {
            out.push(b' ');
            esc(&mut out, k, true);
            out.push(b'=');
            esc(&mut out, v, false);
        }
        out.push(b'\n');
    }
    out
}

/// A dump path must be rooted and canonical: `/`, or `/a/b` with no empty, `.` or `..`
/// component. Anything else could resolve outside the tree it describes.
pub fn valid_dump_path(p: &[u8]) -> bool {
    if p == b"/" {
        return true;
    }
    let Some(rest) = p.strip_prefix(b"/") else {
        return false;
    };
    rest.split(|&c| c == b'/')
        .all(|c| !c.is_empty() && c != b"." && c != b"..")
}

/// An object reference: `ab/` + 62 lowercase hex digits, the only form `resolve` writes.
pub fn valid_object_ref(p: &[u8]) -> bool {
    p.len() == 65
        && p[2] == b'/'
        && p.iter()
            .enumerate()
            .all(|(i, &c)| i == 2 || c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn parse_dump(data: &[u8]) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    for line in data.split(|&c| c == b'\n') {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&[u8]> = line.split(|&c| c == b' ').collect();
        if f.len() < 11 {
            bail!("short dump line: {}", String::from_utf8_lossy(line));
        }
        let num = |b: &[u8]| -> Result<u64> { Ok(std::str::from_utf8(b)?.parse()?) };
        let (hardlink, mode_s) = match f[2].strip_prefix(b"@") {
            Some(m) => (true, m),
            None => (false, f[2]),
        };
        let mt = std::str::from_utf8(f[7])?;
        let (s, ns) = mt.split_once('.').unwrap_or((mt, "0"));
        let mut xattrs = Vec::new();
        for x in &f[11..] {
            let pos = x
                .iter()
                .position(|&c| c == b'=')
                .ok_or_else(|| anyhow!("bad xattr"))?;
            xattrs.push((unesc(&x[..pos])?, unesc(&x[pos + 1..])?));
        }
        let path = unesc(f[0])?;
        if !valid_dump_path(&path) {
            bail!("invalid path in dump: {}", String::from_utf8_lossy(&path));
        }
        entries.push(Entry {
            path,
            size: num(f[1])?,
            mode: u32::from_str_radix(std::str::from_utf8(mode_s)?, 8)?,
            hardlink,
            uid: num(f[4])? as u32,
            gid: num(f[5])? as u32,
            rdev: num(f[6])?,
            mtime: (s.parse()?, ns.parse()?),
            payload: unesc_opt(f[8])?,
            content: unesc_opt(f[9])?,
            xattrs,
        });
        let e = entries.last().unwrap();
        if e.xattrs.iter().any(|(k, _)| !keep_xattr(k)) {
            bail!(
                "dump entry {} carries an overlay or SELinux xattr",
                String::from_utf8_lossy(&e.path)
            );
        }
        match e.payload.as_deref() {
            Some(p) if e.hardlink && !valid_dump_path(p) => {
                bail!(
                    "invalid hardlink target in dump: {}",
                    String::from_utf8_lossy(p)
                )
            }
            Some(p) if e.is_reg() && !valid_object_ref(p) => {
                bail!(
                    "invalid object reference in dump: {}",
                    String::from_utf8_lossy(p)
                )
            }
            _ => {}
        }
    }
    Ok(entries)
}

/// A name unique across concurrent helpers: every helper is PID 1 in its own container, so a
/// pid says nothing; a random per-process tag plus a counter.
pub fn uniq() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    static TAG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let t = TAG.get_or_init(|| {
        let mut b = [0u8; 6];
        let _ = File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b));
        b.iter().map(|x| format!("{x:02x}")).collect()
    });
    format!("{t}-{}", SEQ.fetch_add(1, Ordering::Relaxed))
}

pub fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}

fn cstr(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).expect("path with NUL")
}

/// xattrs worth keeping: everything but SELinux labels (host policy, not content) and overlay's own.
fn keep_xattr(k: &[u8]) -> bool {
    !(k == b"security.selinux" || k.starts_with(b"trusted.overlay."))
}

fn list_xattrs(p: &Path) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let c = cstr(p);
    let mut buf = vec![0u8; 4096];
    let n =
        unsafe { libc::llistxattr(c.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if n < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOTSUP) {
            return Ok(Vec::new());
        }
        return Err(err).with_context(|| format!("llistxattr {}", p.display()));
    }
    let mut out = Vec::new();
    for name in buf[..n as usize]
        .split(|&c| c == 0)
        .filter(|n| !n.is_empty())
    {
        if !keep_xattr(name) {
            continue;
        }
        out.push((name.to_vec(), get_xattr(p, name)?.unwrap_or_default()));
    }
    out.sort();
    Ok(out)
}

pub fn get_xattr(p: &Path, name: &[u8]) -> Result<Option<Vec<u8>>> {
    let c = cstr(p);
    let cn = CString::new(name)?;
    let mut buf = vec![0u8; 65536];
    let n = unsafe {
        libc::lgetxattr(
            c.as_ptr(),
            cn.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if n < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENODATA) | Some(libc::ENOTSUP)
        ) {
            return Ok(None);
        }
        return Err(err).with_context(|| format!("lgetxattr {}", p.display()));
    }
    buf.truncate(n as usize);
    Ok(Some(buf))
}

/// Where a regular file's data comes from during an import or commit.
enum Src {
    /// Read and hash this file; it may be moved into objects/ (it is about to be discarded).
    Movable(PathBuf),
    /// Read and hash this file; copy it into objects/.
    Copy(PathBuf),
}

/// Reuse decision for an unchanged file: the parent's (payload, content).
type Reuse = (Option<Vec<u8>>, Option<Vec<u8>>);

/// What a walk asks of each regular file: reuse the parent's object, or the source to hash.
type Decide<'a> = dyn Fn(&[u8], &fs::Metadata, &Path) -> std::result::Result<Reuse, Src> + 'a;

/// Paths that never enter a layer, relative to the tree root (`includes`, `.stamps/ext`).
/// An entry ending in `/*` names every directory directly under its prefix
/// (`.stamps/rootfs/*`: the per-runtime image stamps, not the install stamp beside them).
#[derive(Clone, Debug, Default)]
pub struct Private {
    exact: HashSet<Vec<u8>>,
    dirs_under: Vec<Vec<u8>>,
}

impl Private {
    pub fn new(entries: &[String]) -> Private {
        let mut p = Private::default();
        for e in entries {
            let e = e.trim_matches('/');
            match e.strip_suffix("/*") {
                Some(prefix) => p.dirs_under.push(prefix.as_bytes().to_vec()),
                None => {
                    p.exact.insert(e.as_bytes().to_vec());
                }
            }
        }
        p
    }

    /// `rel` is the path without its leading `/`.
    pub fn matches(&self, rel: &[u8], is_dir: bool) -> bool {
        if self.exact.contains(rel) {
            return true;
        }
        is_dir
            && self.dirs_under.iter().any(|pre| {
                rel.len() > pre.len() + 1
                    && rel.starts_with(pre)
                    && rel[pre.len()] == b'/'
                    && !rel[pre.len() + 1..].contains(&b'/')
            })
    }

    /// Every private path present under `root`, relative to it.
    pub fn present_under(&self, root: &Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = self
            .exact
            .iter()
            .map(|e| PathBuf::from(std::ffi::OsStr::from_bytes(e)))
            .filter(|r| {
                r.parent().is_none_or(|p| real_dirs(root, p))
                    && fs::symlink_metadata(root.join(r)).is_ok()
            })
            .collect();
        for pre in &self.dirs_under {
            let base = PathBuf::from(std::ffi::OsStr::from_bytes(pre));
            if !real_dirs(root, &base) {
                continue;
            }
            if let Ok(rd) = fs::read_dir(root.join(&base)) {
                for d in rd.flatten() {
                    if d.file_type().is_ok_and(|t| t.is_dir()) {
                        out.push(base.join(d.file_name()));
                    }
                }
            }
        }
        out.sort();
        out
    }
}

/// Whether every component of `rel` under `root` is a real directory, not a symlink. The
/// helper moves private paths as root: a build step that turns `.stamps/rootfs` into a link to
/// the stacks root must not get store directories moved along with its own.
fn real_dirs(root: &Path, rel: &Path) -> bool {
    let mut p = root.to_path_buf();
    rel.components().all(|c| {
        p.push(c);
        fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir())
    })
}

struct Walk {
    entries: Vec<Entry>,
    todo: Vec<(usize, Src)>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Walk `root` depth-first with siblings sorted by name (the canonical order), skipping the
/// `private` paths. `decide` returns Ok(reuse) for regular files whose data is unchanged from
/// the parent layer, or the source to hash.
fn walk(root: &Path, private: &Private, decide: &Decide) -> Result<Walk> {
    let mut w = Walk {
        entries: Vec::new(),
        todo: Vec::new(),
    };
    let mut stack: Vec<(PathBuf, Vec<u8>)> = vec![(root.to_path_buf(), b"/".to_vec())];
    while let Some((full, path)) = stack.pop() {
        let md =
            fs::symlink_metadata(&full).with_context(|| format!("lstat {}", full.display()))?;
        let mode = md.mode();
        let ft = mode & S_IFMT;
        let mut e = Entry {
            path: path.clone(),
            size: 0,
            mode,
            hardlink: false,
            uid: md.uid(),
            gid: md.gid(),
            rdev: md.rdev(),
            mtime: (md.mtime(), md.mtime_nsec() as u32),
            payload: None,
            content: None,
            xattrs: list_xattrs(&full)?,
        };
        // Hardlinks are not modelled: overlay shows lower hardlinks as separate inodes anyway,
        // and objects already dedup the data. Each link is a regular file with the same object.
        match ft {
            S_IFREG => {
                e.size = md.size();
                if e.size > 0 {
                    match decide(&path, &md, &full) {
                        Ok((p, c)) => {
                            e.payload = p;
                            e.content = c;
                        }
                        Err(src) => w.todo.push((w.entries.len(), src)),
                    }
                }
                w.entries.push(e);
            }
            S_IFLNK => {
                let t = fs::read_link(&full)?;
                e.size = t.as_os_str().len() as u64;
                e.payload = Some(t.as_os_str().as_bytes().to_vec());
                w.entries.push(e);
            }
            S_IFDIR => {
                w.entries.push(e);
                let mut kids: Vec<_> = fs::read_dir(&full)
                    .with_context(|| format!("readdir {}", full.display()))?
                    .map(|d| d.map(|d| d.file_name()))
                    .collect::<std::io::Result<_>>()?;
                kids.sort();
                // Reverse so the stack pops them in sorted order.
                for k in kids.into_iter().rev() {
                    let mut kp = path.clone();
                    if kp != b"/" {
                        kp.push(b'/');
                    }
                    kp.extend_from_slice(k.as_bytes());
                    let kfull = full.join(&k);
                    let is_dir = fs::symlink_metadata(&kfull).is_ok_and(|m| m.is_dir());
                    if private.matches(&kp[1..], is_dir) {
                        continue;
                    }
                    stack.push((kfull, kp));
                }
            }
            _ => w.entries.push(e),
        }
    }
    Ok(w)
}

#[derive(Default)]
pub struct HashStats {
    pub hashed_files: AtomicU64,
    pub hashed_bytes: AtomicU64,
    pub new_objects: AtomicU64,
    pub new_bytes: AtomicU64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LayerRecord {
    pub key: String,
    pub parent: Option<String>,
    pub tree_digest: String,
    pub created: u64,
    pub producer: String,
    pub inputs: serde_json::Value,
    pub files: u64,
    pub objects: u64,
    pub logical_bytes: u64,
    pub new_objects: u64,
    pub new_bytes: u64,
    pub image_bytes: u64,
    pub secs: f64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ViewRecord {
    pub name: String,
    pub layer: String,
    /// Top-level names that stay in the view's upper and never enter a layer.
    pub private: Vec<String>,
    pub updated: u64,
    /// Where the view is mounted, when not `views/<name>/merged` (e.g. inside a docker
    /// volume's `_data/<target>`, so every existing `-v avo-…:/opt/_avocado` sees it).
    #[serde(default)]
    pub at: Option<PathBuf>,
    /// Who the view belongs to, as the CLI recorded it (project dir, target, volume): what
    /// `report` shows and what the CLI's orphan check reads.
    #[serde(default)]
    pub meta: serde_json::Value,
    /// The upper holds work no layer has: a step ran here without committing (`taint`). The
    /// view is not "on" its layer until it next switches layers, which empties the upper.
    #[serde(default)]
    pub dirty: bool,
    /// The steps that ran in this view without committing (`commit: false`), in order: each
    /// stage is one step's key and the other keys that name the same tree (what the next run
    /// computes once the lock has pins). The upper holds their trees, so a re-run of the same
    /// step has nothing to do. Meaningful only while `dirty`; a switch to a layer leaves them
    /// stale, and the next `taint` starts over.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<Vec<String>>,
}

/// What a `taint` records about a dirty view's upper (see `ViewRecord::stages`).
#[derive(Clone, Debug, Default)]
pub struct Taint {
    /// The upper's content was deleted (a clean): it holds no step's tree any more.
    pub forget: bool,
    /// A step is about to build on the stage holding this key: every later stage is about to
    /// be overwritten, so it no longer names what the upper holds. Not a stage: all of them.
    pub rebuild_on: Option<String>,
    /// Steps that just ran here without committing: each a new stage.
    pub built: Vec<String>,
    /// `(other, key)`: `other` names the same tree as `key`'s stage.
    pub aliases: Vec<(String, String)>,
}

pub struct Stacks {
    pub root: PathBuf,
    /// How this process last mounted an EROFS image (what `preflight` reports).
    last_mode: Mutex<Option<ErofsMode>>,
}

/// A held flock; released on drop.
pub struct Flock(#[allow(dead_code)] File);

impl Flock {
    pub fn take(path: &Path, exclusive: bool) -> Result<Flock> {
        let f = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("open lock {}", path.display()))?;
        let op = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        if unsafe { libc::flock(f.as_raw_fd(), op) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Flock(f))
    }
}

pub fn run(cmd: &mut Command) -> Result<()> {
    let out = cmd.output().with_context(|| format!("spawn {cmd:?}"))?;
    if !out.status.success() {
        bail!(
            "{cmd:?} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// How a layer's EROFS image gets mounted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ErofsMode {
    /// mount(2) on the image file itself (EROFS_FS_BACKED_BY_FILE, kernel 6.12+).
    File,
    /// Through a read-only loop device (kernels 6.5-6.11). Only metadata goes through it: file
    /// data comes from objects/ via the overlay's data-only lower.
    Loop,
}

/// `AVOCADO_STACKS_FORCE_LOOP=1` takes the loop path even where file-backed mounts work, so the
/// fallback is testable on any kernel.
fn force_loop() -> bool {
    std::env::var("AVOCADO_STACKS_FORCE_LOOP").is_ok_and(|v| v == "1")
}

/// Mount `image` read-only at `at`: file-backed where the kernel can, else through a loop device.
pub fn mount_erofs(image: &Path, at: &Path) -> Result<ErofsMode> {
    let mut file_err = None;
    if !force_loop() {
        // mount(2) directly, not mount(8): the syscall autoloads erofs and mounts the image file
        // itself; util-linux would reach for a loop device when the module is not loaded yet.
        let (src, dst) = (cstr(image), cstr(at));
        let fstype = CString::new("erofs").unwrap();
        let r = unsafe {
            libc::mount(
                src.as_ptr(),
                dst.as_ptr(),
                fstype.as_ptr(),
                libc::MS_RDONLY,
                std::ptr::null(),
            )
        };
        if r == 0 {
            return Ok(ErofsMode::File);
        }
        // A kernel without file-backed EROFS rejects a regular file as the source (ENOTBLK
        // on the kernels we have seen); try the loop device, and report both if it fails too.
        file_err = Some(std::io::Error::last_os_error());
    }
    // mount(8) with `loop` attaches a read-only loop device with autoclear in the same call, so
    // the device goes away with the last unmount (the overlay's, since the staging mount is
    // detached right after). The helper binds the host's /dev: loop nodes the kernel creates
    // after the container started are not in a container's own /dev.
    run(Command::new("mount")
        .args(["-t", "erofs", "-o", "ro,loop"])
        .arg(image)
        .arg(at))
    .with_context(|| match &file_err {
        Some(e) => format!(
            "mount erofs {}: file-backed: {e}; through a loop device",
            image.display()
        ),
        None => format!("mount erofs {} through a loop device", image.display()),
    })?;
    Ok(ErofsMode::Loop)
}

// mountinfo field five is an absolute path with octal escapes, including for backslash.
fn mount_points(mountinfo: &[u8]) -> impl Iterator<Item = PathBuf> + '_ {
    use std::os::unix::ffi::OsStringExt;
    mountinfo.split(|&c| c == b'\n').filter_map(|line| {
        let mut field = line.split(|&c| c == b' ').nth(4)?;
        let mut path = Vec::with_capacity(field.len());
        while let Some((&byte, rest)) = field.split_first() {
            if byte == b'\\' {
                let octal = std::str::from_utf8(rest.get(..3)?).ok()?;
                path.push(u8::from_str_radix(octal, 8).ok()?);
                field = &rest[3..];
            } else {
                path.push(byte);
                field = rest;
            }
        }
        Some(PathBuf::from(std::ffi::OsString::from_vec(path)))
    })
}

pub fn is_mounted(p: &Path) -> bool {
    let Ok(target) = fs::canonicalize(p) else {
        return false;
    };
    fs::read("/proc/self/mountinfo").is_ok_and(|mi| mount_points(&mi).any(|m| m == target))
}

fn check_mount_path(path: &Path) -> Result<()> {
    // Path components normalize away a trailing dot, which could name the volume root.
    if !path.is_absolute()
        || path.parent().is_none()
        || path
            .to_string_lossy()
            .split('/')
            .any(|seg| seg == "." || seg == "..")
    {
        bail!(
            "mount point {} must be an absolute path without . or .. components",
            path.display()
        );
    }
    let mut prefix = PathBuf::new();
    for part in path.components() {
        prefix.push(part);
        match fs::symlink_metadata(&prefix) {
            Ok(m) if m.is_symlink() => bail!("mount point {} contains a symlink", path.display()),
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// A view name (or name prefix) as the helper takes it: it is joined under views/ and goes
/// into overlay `-o` options, so only `[A-Za-z0-9._-]` and never `..`.
/// A name that becomes one path component under the stacks root (a view, a layer key or
/// alias, a pin, a build lock): a leading letter or digit, then letters, digits, '.', '_' or
/// '-', never '..'. So never empty, `.`, `..`, or anything with a '/'.
pub fn check_view_name(name: &str) -> std::result::Result<String, String> {
    if !name.starts_with(|c: char| c.is_ascii_alphanumeric())
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "name '{name}' must start with a letter or digit, then be letters, digits, '.', '_' \
             or '-', without '..'"
        ));
    }
    Ok(name.to_string())
}

/// Write `path` so a crash leaves the old content or the new, never an empty file: the data
/// is synced before the rename, and the directory after it.
fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", crate::uniq()));
    let mut f = File::create(&tmp)?;
    std::io::Write::write_all(&mut f, data)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    sync_dir(path)
}

/// fsync the directory holding `path`, so a rename into it survives a crash.
fn sync_dir(path: &Path) -> Result<()> {
    if let Some(d) = path.parent() {
        File::open(d)?.sync_all()?;
    }
    Ok(())
}

/// Mount points strictly under `dir`, from `/proc/self/mountinfo` content.
fn mounts_under(mountinfo: &[u8], dir: &Path) -> Vec<PathBuf> {
    mount_points(mountinfo)
        .filter(|m| m != dir && m.starts_with(dir))
        .collect()
}

fn rm_rf(p: &Path) -> Result<()> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => {
            fs::remove_dir_all(p).with_context(|| format!("rm -r {}", p.display()))
        }
        Ok(_) => Ok(fs::remove_file(p)?),
        Err(_) => Ok(()),
    }
}

/// Whether anything at or under `p` (in an overlay upper) is an overlay stub: a metacopy
/// file or a redirected entry, whose content comes from a lower path.
fn holds_overlay_stub(p: &Path) -> Result<bool> {
    if get_xattr(p, b"trusted.overlay.metacopy")?.is_some()
        || get_xattr(p, b"trusted.overlay.redirect")?.is_some()
    {
        return Ok(true);
    }
    if fs::symlink_metadata(p)?.is_dir() {
        for e in fs::read_dir(p)? {
            if holds_overlay_stub(&e?.path())? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Remove a tree of empty directories; fail, deleting nothing more, at the first entry that
/// is not one.
fn remove_empty_tree(p: &Path) -> Result<()> {
    for e in fs::read_dir(p)? {
        let e = e?;
        if e.file_type()?.is_dir() {
            remove_empty_tree(&e.path())?;
        } else {
            bail!(
                "{} is left in an interrupted upper swap; not deleting it",
                e.path().display()
            );
        }
    }
    fs::remove_dir(p).with_context(|| format!("rmdir {}", p.display()))
}

fn threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(32)
}

impl Stacks {
    pub fn open(root: &Path) -> Result<Stacks> {
        for d in ["objects", "layers", "views", "locks", "pins", "tmp"] {
            let p = root.join(d);
            fs::create_dir_all(&p)?;
            // Uppers hold project-private files and objects hold every project's files: only
            // root (the helper, and the kernel through the overlay) reads them directly.
            fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        }
        let s = Stacks {
            root: root.to_path_buf(),
            last_mode: Mutex::new(None),
        };
        if !s.has_layer(EMPTY_KEY) {
            let root_entry = Entry {
                path: b"/".to_vec(),
                size: 0,
                mode: S_IFDIR | 0o755,
                hardlink: false,
                uid: 0,
                gid: 0,
                rdev: 0,
                mtime: (0, 0),
                payload: None,
                content: None,
                xattrs: vec![],
            };
            s.write_layer(
                EMPTY_KEY,
                None,
                &[root_entry],
                serde_json::json!({}),
                (0, 0),
                0.0,
            )?;
        }
        Ok(s)
    }

    /// Flush the stacks filesystem (one syncfs instead of an fsync per object).
    pub fn sync(&self) -> Result<()> {
        let f = File::open(&self.root)?;
        if unsafe { libc::syncfs(f.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error()).context("syncfs");
        }
        Ok(())
    }

    /// Empty tmp/. A helper killed between the staging EROFS mount and its unmount leaves
    /// that read-only mount under tmp/ (the root is bind-mounted rshared, so it outlives the
    /// container); detach such mounts first, or removing tmp/ fails on them forever.
    pub fn clear_tmp(&self) -> Result<()> {
        let tmp = self.root.join("tmp");
        let mi = fs::read("/proc/self/mountinfo").unwrap_or_default();
        // Deepest first, so a mount inside another goes before it.
        let mut stale = mounts_under(&mi, &tmp);
        stale.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
        for m in stale {
            run(Command::new("umount").arg("-l").arg(&m))
                .with_context(|| format!("detach stale mount {}", m.display()))?;
        }
        rm_rf(&tmp)?;
        fs::create_dir_all(&tmp)?;
        Ok(())
    }

    pub fn gc_lock(&self, exclusive: bool) -> Result<Flock> {
        Flock::take(&self.root.join("gc.lock"), exclusive)
    }

    pub fn key_lock(&self, key: &str) -> Result<Flock> {
        check_view_name(key).map_err(anyhow::Error::msg)?;
        Flock::take(&self.root.join("locks").join(format!("{key}.lock")), true)
    }

    /// Serializes helpers that change one view (mount, use, commit, drop).
    pub fn view_lock(&self, name: &str) -> Result<Flock> {
        Flock::take(
            &self.root.join("locks").join(format!("view.{name}.lock")),
            true,
        )
    }

    pub fn obj_path(&self, hex: &str) -> PathBuf {
        self.root.join("objects").join(&hex[..2]).join(&hex[2..])
    }

    fn layer_file(&self, key: &str, ext: &str) -> PathBuf {
        self.root.join("layers").join(format!("{key}.{ext}"))
    }

    pub fn has_layer(&self, key: &str) -> bool {
        check_view_name(key).is_ok() && self.layer_file(key, "json").exists()
    }

    pub fn record(&self, key: &str) -> Result<LayerRecord> {
        check_view_name(key).map_err(anyhow::Error::msg)?;
        let p = self.layer_file(key, "json");
        Ok(serde_json::from_slice(
            &fs::read(&p).with_context(|| format!("no layer {key}"))?,
        )?)
    }

    pub fn dump_bytes(&self, key: &str) -> Result<Vec<u8>> {
        check_view_name(key).map_err(anyhow::Error::msg)?;
        fs::read(self.layer_file(key, "dump")).with_context(|| format!("no dump for layer {key}"))
    }

    pub fn dump(&self, key: &str) -> Result<Vec<Entry>> {
        parse_dump(&self.dump_bytes(key)?)
    }

    pub fn erofs_path(&self, key: &str) -> PathBuf {
        self.layer_file(key, "erofs")
    }

    pub fn layers(&self) -> Result<Vec<String>> {
        let mut v: Vec<String> = fs::read_dir(self.root.join("layers"))?
            .filter_map(|d| d.ok())
            .filter_map(|d| {
                d.file_name()
                    .to_str()
                    .and_then(|n| n.strip_suffix(".json"))
                    .map(String::from)
            })
            // An alias whose target was evicted dangles: it is not a layer (GC removes it).
            .filter(|k| self.has_layer(k))
            .collect();
        v.sort();
        Ok(v)
    }

    /// Mark a layer used now (LRU input for eviction).
    pub fn touch(&self, key: &str) {
        let p = cstr(&self.layer_file(key, "json"));
        unsafe { libc::utimensat(libc::AT_FDCWD, p.as_ptr(), std::ptr::null(), 0) };
    }

    /// Put `src` into objects/ under `hex`. `movable` sources are renamed in (same filesystem),
    /// others are reflinked when the filesystem allows it, else copied.
    fn put_object(&self, src: &Path, hex: &str, movable: bool) -> Result<bool> {
        let dst = self.obj_path(hex);
        // Reuse only an object whose content is its name: a crash after its rename but before
        // the next syncfs can leave it truncated or with unwritten blocks under a valid hash.
        // Only an object this import would reuse is hashed (the size check skips the read for
        // most bad ones), never the rest of the store.
        if let Ok(m) = fs::metadata(&dst) {
            if m.len() == fs::metadata(src)?.len() && sha256_file(&dst)? == hex {
                return Ok(false);
            }
        }
        fs::create_dir_all(dst.parent().unwrap())?;
        // A file with another link (a step's `ln` or `cp -l` into a private path, which no
        // walk visits) is copied: moved, that other path would become the shared object, and
        // the chmod and chown below would change it too.
        let movable = movable && fs::symlink_metadata(src)?.nlink() == 1;
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let tmp = self.root.join("tmp").join(format!(
            "obj.{hex}.{}.{}",
            crate::uniq(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        if !(movable && fs::rename(src, &tmp).is_ok()) {
            let mut i = File::open(src).with_context(|| format!("open {}", src.display()))?;
            let o = File::create(&tmp)?;
            // FICLONE: btrfs/xfs share extents; elsewhere it fails and we copy.
            const FICLONE: libc::Ioctl = 0x40049409;
            if unsafe { libc::ioctl(o.as_raw_fd(), FICLONE, i.as_raw_fd()) } != 0 {
                let mut o = o;
                std::io::copy(&mut i, &mut o)?;
            }
        }
        fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
        let c = cstr(&tmp);
        unsafe { libc::lchown(c.as_ptr(), 0, 0) };
        // Two writers of the same object race harmlessly: same bytes, last rename wins.
        fs::rename(&tmp, &dst).with_context(|| format!("store object {hex}"))?;
        Ok(true)
    }

    /// Hash (and store) every pending file of a walk, in parallel.
    fn resolve(&self, w: &mut Walk, stats: &HashStats) -> Result<()> {
        let todo = std::mem::take(&mut w.todo);
        let results: Mutex<Vec<(usize, Reuse)>> = Mutex::new(Vec::with_capacity(todo.len()));
        let next = AtomicUsize::new(0);
        let err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..threads() {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some((idx, src)) = todo.get(i) else { break };
                    let r = (|| -> Result<Reuse> {
                        let (path, movable) = match src {
                            Src::Movable(p) => (p, true),
                            Src::Copy(p) => (p, false),
                        };
                        let size = w.entries[*idx].size;
                        if size <= INLINE_MAX {
                            return Ok((None, Some(fs::read(path)?)));
                        }
                        let hex = sha256_file(path)?;
                        stats.hashed_files.fetch_add(1, Ordering::Relaxed);
                        stats.hashed_bytes.fetch_add(size, Ordering::Relaxed);
                        if self.put_object(path, &hex, movable)? {
                            stats.new_objects.fetch_add(1, Ordering::Relaxed);
                            stats.new_bytes.fetch_add(size, Ordering::Relaxed);
                        }
                        Ok((
                            Some(format!("{}/{}", &hex[..2], &hex[2..]).into_bytes()),
                            None,
                        ))
                    })();
                    match r {
                        Ok(v) => results.lock().unwrap().push((*idx, v)),
                        Err(e) => {
                            *err.lock().unwrap() = Some(e);
                            break;
                        }
                    }
                });
            }
        });
        if let Some(e) = err.into_inner().unwrap() {
            return Err(e);
        }
        for (idx, (p, c)) in results.into_inner().unwrap() {
            w.entries[idx].payload = p;
            w.entries[idx].content = c;
        }
        Ok(())
    }

    /// Write a layer atomically: dump + erofs first, the json record last (the commit point).
    /// If another writer committed the same key first, theirs wins and ours is dropped.
    fn write_layer(
        &self,
        key: &str,
        parent: Option<&str>,
        entries: &[Entry],
        inputs: serde_json::Value,
        new: (u64, u64),
        secs: f64,
    ) -> Result<LayerRecord> {
        check_view_name(key).map_err(anyhow::Error::msg)?;
        if self.has_layer(key) {
            return self.record(key);
        }
        let dump = write_dump(entries);
        let pid = crate::uniq();
        let tmp_dump = self.root.join("tmp").join(format!("{key}.{pid}.dump"));
        let tmp_img = self.root.join("tmp").join(format!("{key}.{pid}.erofs"));
        fs::write(&tmp_dump, &dump)?;
        run(Command::new("mkcomposefs")
            .arg("--from-file")
            .arg(&tmp_dump)
            .arg(&tmp_img))?;
        let mut objects = HashSet::new();
        let mut logical = 0;
        for e in entries {
            if e.is_reg() {
                logical += e.size;
                if let Some(o) = e.object() {
                    objects.insert(o);
                }
            }
        }
        let rec = LayerRecord {
            key: key.to_string(),
            parent: parent.map(String::from),
            tree_digest: sha256_hex(&dump),
            created: now_secs(),
            producer: format!("avocado-stacks {}", env!("CARGO_PKG_VERSION")),
            inputs,
            files: entries.len() as u64,
            objects: objects.len() as u64,
            logical_bytes: logical,
            new_objects: new.0,
            new_bytes: new.1,
            image_bytes: fs::metadata(&tmp_img)?.len(),
            secs,
        };
        fs::rename(&tmp_dump, self.layer_file(key, "dump"))?;
        fs::rename(&tmp_img, self.layer_file(key, "erofs"))?;
        sync_dir(&self.layer_file(key, "erofs"))?;
        // The record is the commit point: everything it names (objects, dump, image) must be on
        // disk first, or a power loss leaves a record pointing at truncated files.
        self.sync()?;
        atomic_write(
            &self.layer_file(key, "json"),
            &serde_json::to_vec_pretty(&rec)?,
        )?;
        Ok(rec)
    }

    /// Import a directory tree as a complete layer.
    pub fn import_dir(
        &self,
        src: &Path,
        key: &str,
        inputs: serde_json::Value,
        exclude: &[String],
    ) -> Result<LayerRecord> {
        check_view_name(key).map_err(anyhow::Error::msg)?;
        let _gc = self.gc_lock(false)?;
        if self.has_layer(key) {
            return self.record(key);
        }
        let t = Instant::now();
        let ex = Private::new(exclude);
        let mut w = walk(src, &ex, &|_, _, full| Err(Src::Copy(full.to_path_buf())))?;
        let stats = HashStats::default();
        self.resolve(&mut w, &stats)?;
        let new = (
            stats.new_objects.load(Ordering::Relaxed),
            stats.new_bytes.load(Ordering::Relaxed),
        );
        self.write_layer(
            key,
            None,
            &w.entries,
            inputs,
            new,
            t.elapsed().as_secs_f64(),
        )
    }

    pub fn view_dir(&self, name: &str) -> PathBuf {
        self.root.join("views").join(name)
    }

    pub fn view(&self, name: &str) -> Result<Option<ViewRecord>> {
        let p = self.root.join("views").join(format!("{name}.json"));
        if !p.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(&fs::read(p)?)?))
    }

    pub fn views(&self) -> Result<Vec<ViewRecord>> {
        let mut out = Vec::new();
        for d in fs::read_dir(self.root.join("views"))? {
            let n = d?.file_name();
            if let Some(name) = n.to_str().and_then(|n| n.strip_suffix(".json")) {
                if let Some(v) = self.view(name)? {
                    out.push(v);
                }
            }
        }
        Ok(out)
    }

    fn save_view(&self, v: &ViewRecord) -> Result<()> {
        atomic_write(
            &self.root.join("views").join(format!("{}.json", v.name)),
            &serde_json::to_vec_pretty(v)?,
        )
    }

    /// Mount view `name` on its recorded layer (or `layer`, for a new view). Idempotent.
    /// Before mounting at `merged`: what lies there on the volume would be hidden by the mount.
    /// Without `adopt` that refuses (`NEEDS_ADOPT`), so nothing is ever hidden or deleted
    /// unasked; the CLI first makes sure no container uses the volume. With `adopt`, the view's
    /// private paths (project outputs) merge into its upper file by file, the files on the
    /// volume winning, since they were written while the view was not mounted; the rest is an
    /// SDK install the layers reproduce, and is deleted.
    fn adopt(&self, v: &ViewRecord, merged: &Path, adopt: bool) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        if v.at.is_none() {
            return Ok(());
        }
        check_mount_path(merged)?;
        // Keep cleanup anchored to this directory even if a volume writer replaces its name.
        // Use our PID so the copy subprocess can also resolve the handle.
        let handle = fs::File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(merged)?;
        let pinned = PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            handle.as_raw_fd()
        ));
        if fs::read_dir(&pinned)?.next().is_none() {
            return Ok(());
        }
        if handle.metadata()?.dev() != fs::metadata(merged.parent().unwrap())?.dev()
            || is_mounted(&pinned)
        {
            bail!(
                "{} is a mount point; not adopting through it",
                merged.display()
            );
        }
        if !adopt {
            bail!(
                "NEEDS_ADOPT: {} holds files a plain (non-stacks) install left; mounting the view \
                 would hide them",
                merged.display()
            );
        }
        let merged = &pinned;
        let upper = self.view_dir(&v.name).join("upper");
        for rel in Private::new(&v.private).present_under(merged) {
            let (from, to) = (merged.join(&rel), upper.join(&rel));
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            // Nothing there yet: one rename (when on the same filesystem). Otherwise merge, so
            // outputs only the upper has (another runtime's images) survive.
            if fs::symlink_metadata(&to).is_err() && fs::rename(&from, &to).is_ok() {
                continue;
            }
            // Types as they are, links not followed: a symlink is copied as a link, never through.
            let is_dir = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
            let cp = || {
                let mut c = Command::new("cp");
                c.args(["-a", "--reflink=auto", "--remove-destination"]);
                c
            };
            if is_dir(&from) && is_dir(&to) {
                run(cp().arg(from.join(".")).arg(&to))?;
            } else {
                // Different types: stage the copy first, so a failed copy deletes nothing.
                let staged = to.with_extension("adopt-tmp");
                rm_rf(&staged)?;
                run(cp().arg(&from).arg(&staged))?;
                rm_rf(&to)?;
                fs::rename(&staged, &to)?;
            }
            rm_rf(&from)?;
        }
        for e in fs::read_dir(merged)? {
            rm_rf(&e?.path())?;
        }
        Ok(())
    }

    /// Mark a view's upper as holding uncommitted work (see `ViewRecord::dirty`).
    /// No view yet (a clean before the first install) has nothing to mark.
    pub fn taint(&self, name: &str) -> Result<()> {
        self.taint_with(name, &Taint::default())
    }

    /// `taint`, and record what the upper now holds: `built` are keys whose steps just ran
    /// here (`ViewRecord::built`). `forget`: the upper's content was deleted (a clean), so it
    /// holds no step's tree any more.
    pub fn taint_with(&self, name: &str, t: &Taint) -> Result<()> {
        let Some(mut v) = self.view(name)? else {
            return Ok(());
        };
        if !v.dirty || t.forget {
            v.stages.clear();
        }
        v.dirty = true;
        if let Some(on) = &t.rebuild_on {
            let keep = v
                .stages
                .iter()
                .position(|s| s.contains(on))
                .map_or(0, |i| i + 1);
            v.stages.truncate(keep);
        }
        for k in &t.built {
            v.stages.retain(|s| !s.contains(k));
            v.stages.push(vec![k.clone()]);
        }
        for (other, key) in &t.aliases {
            if let Some(s) = v.stages.iter_mut().find(|s| s.contains(key)) {
                if !s.contains(other) {
                    s.push(other.clone());
                }
            }
        }
        self.save_view(&v)
    }

    /// The keys a dirty view's upper holds (none for a clean view: see `ViewRecord::stages`).
    pub fn built_in(&self, v: &ViewRecord) -> Vec<String> {
        if v.dirty {
            v.stages.concat()
        } else {
            Vec::new()
        }
    }

    /// How this process last mounted an EROFS image, if it mounted one.
    pub fn last_mode(&self) -> Option<ErofsMode> {
        *self.last_mode.lock().unwrap()
    }

    pub fn merged(&self, v: &ViewRecord) -> PathBuf {
        v.at.clone()
            .unwrap_or_else(|| self.view_dir(&v.name).join("merged"))
    }

    pub fn mount_view(
        &self,
        name: &str,
        layer: Option<&str>,
        private: &[String],
    ) -> Result<ViewRecord> {
        self.mount_view_at(name, layer, private, None, None, false)
    }

    pub fn mount_view_at(
        &self,
        name: &str,
        layer: Option<&str>,
        private: &[String],
        at: Option<&Path>,
        meta: Option<serde_json::Value>,
        adopt: bool,
    ) -> Result<ViewRecord> {
        check_view_name(name).map_err(anyhow::Error::msg)?;
        // Shared GC lock: GC clears tmp/ (where the staging mount lives) and must see the lease.
        let _gc = self.gc_lock(false)?;
        let existing = self.view(name)?;
        if let (Some(v), Some(l)) = (&existing, layer) {
            if l != v.layer {
                bail!("view {name} uses {}, not {l}; use `use` to switch", v.layer);
            }
        }
        let mut v = existing.unwrap_or(ViewRecord {
            name: name.to_string(),
            layer: EMPTY_KEY.to_string(),
            private: private.to_vec(),
            updated: now_secs(),
            at: None,
            meta: serde_json::Value::Null,
            dirty: false,
            stages: Vec::new(),
        });
        if !private.is_empty() {
            v.private = private.to_vec();
        }
        if let Some(a) = at {
            v.at = Some(a.to_path_buf());
        }
        if let Some(a) = &v.at {
            check_mount_path(a)?;
        }
        if let Some(m) = meta {
            if v.meta != m {
                v.meta = m;
                self.save_view(&v)?;
            }
        }
        let dir = self.view_dir(name);
        let merged = self.merged(&v);
        if is_mounted(&merged) {
            // `use` and `commit` keep what the record lists: a private path the caller added
            // since the view was mounted must be recorded now, not at the next mount.
            if self.view(name)?.is_some_and(|r| r.private != v.private) {
                self.save_view(&v)?;
            }
            return Ok(v);
        }
        if let Some(l) = layer {
            v.layer = l.to_string();
        }
        if !self.has_layer(&v.layer) {
            bail!("layer {} is not stored here", v.layer);
        }
        // A swap of the upper a crash interrupted: finish or undo it before mounting, or the
        // view would come up on an empty upper and the next switch would delete what it held.
        self.recover_upper(&v)?;
        // Copies a switch that never finished made; the upper still has what they copied.
        rm_rf(&dir.join("private.stage"))?;
        for d in ["upper", "work"] {
            fs::create_dir_all(dir.join(d))?;
        }
        fs::create_dir_all(&merged)?;
        // A fresh upper's root is what the merged root reports: give it the layer root's metadata.
        let up = dir.join("upper");
        if fs::read_dir(&up)?.next().is_none() {
            let d = self.dump_bytes(&v.layer)?;
            let first = d.split(|&c| c == b'\n').next().unwrap_or_default();
            if let Some(r) = parse_dump(first)?.first() {
                let c = cstr(&up);
                unsafe {
                    libc::chown(c.as_ptr(), r.uid, r.gid);
                    libc::chmod(c.as_ptr(), r.mode & 0o7777);
                    let ts = [libc::timespec {
                        tv_sec: r.mtime.0,
                        tv_nsec: r.mtime.1 as _,
                    }; 2];
                    libc::utimensat(libc::AT_FDCWD, c.as_ptr(), ts.as_ptr(), 0);
                }
            }
        }
        // The lease is recorded before the mount, so GC never sees the mount without it.
        v.updated = now_secs();
        self.save_view(&v)?;
        self.touch(&v.layer);
        let tmp = self
            .root
            .join("tmp")
            .join(format!("erofs.{name}.{}", crate::uniq()));
        fs::create_dir_all(&tmp)?;
        self.adopt(&v, &merged, adopt)?;
        let mode = mount_erofs(&self.erofs_path(&v.layer), &tmp)?;
        *self.last_mode.lock().unwrap() = Some(mode);
        let opts = format!(
            "lowerdir={}::{},upperdir={},workdir={},metacopy=on,redirect_dir=on",
            tmp.display(),
            self.root.join("objects").display(),
            dir.join("upper").display(),
            dir.join("work").display()
        );
        let r = run(Command::new("mount")
            .args(["-t", "overlay", "overlay", "-o", &opts])
            .arg(&merged));
        // The overlay holds the erofs superblock; the staging mount can go either way.
        let _ = run(Command::new("umount").arg("-l").arg(&tmp));
        let _ = fs::remove_dir(&tmp);
        r?;
        Ok(v)
    }

    pub fn umount_view(&self, name: &str) -> Result<()> {
        let Some(v) = self.view(name)? else {
            return Ok(());
        };
        if let Some(a) = &v.at {
            check_mount_path(a)?;
        }
        let merged = self.merged(&v);
        if is_mounted(&merged) {
            run(Command::new("umount").arg(&merged))?;
        }
        Ok(())
    }

    /// Drop a view entirely (its upper too) and release its lease.
    pub fn drop_view(&self, name: &str) -> Result<()> {
        check_view_name(name).map_err(anyhow::Error::msg)?;
        self.umount_view(name)?;
        rm_rf(&self.view_dir(name))?;
        rm_rf(&self.root.join("views").join(format!("{name}.json")))
    }

    /// Replace the view's upper with a fresh one, carrying its private paths over. Crash-safe:
    /// the private paths move into `upper.next`, which takes the upper's place by renames
    /// only (`upper` -> `upper.old`, `upper.next` -> `upper`), and only then is the old upper
    /// deleted. A swap a crash interrupted is finished or undone by `recover_upper`; nothing
    /// that may hold a private path is deleted.
    fn reset_upper(&self, v: &ViewRecord) -> Result<()> {
        self.recover_upper(v)?;
        let dir = self.view_dir(&v.name);
        let (upper, next, old) = (
            dir.join("upper"),
            dir.join("upper.next"),
            dir.join("upper.old"),
        );
        fs::create_dir_all(&next)?;
        let stage = dir.join("private.stage");
        for rel in Private::new(&v.private).present_under(&upper) {
            let to = next.join(&rel);
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            // A private path `stage_private` copied whole (it held overlay stubs) goes over as
            // that copy; the stubs stay behind with the old upper.
            let staged = stage.join(&rel);
            let from = if fs::symlink_metadata(&staged).is_ok() {
                staged
            } else {
                upper.join(&rel)
            };
            fs::rename(from, to)?;
        }
        if fs::symlink_metadata(&upper).is_ok() {
            File::open(&upper)?.sync_all()?;
            File::open(&next)?.sync_all()?;
            fs::rename(&upper, &old)?;
        }
        fs::rename(&next, &upper)?;
        File::open(&dir)?.sync_all()?;
        rm_rf(&old)?;
        rm_rf(&stage)?;
        rm_rf(&dir.join("work"))?;
        fs::create_dir_all(dir.join("work"))?;
        Ok(())
    }

    /// Private paths whose upper holds overlay stubs (a metacopy file whose data is in the
    /// layer, a directory redirected to a layer path: what a step's `mv` or `ln` of a layer
    /// file into `runtimes/` leaves) only read right over the layer they were made on. Before
    /// the view leaves that layer, copy each such private path whole through the mounted view
    /// into `private.stage`; `reset_upper` carries the copy over instead of the stubs.
    fn stage_private(&self, v: &ViewRecord) -> Result<()> {
        let dir = self.view_dir(&v.name);
        let stage = dir.join("private.stage");
        rm_rf(&stage)?;
        let (upper, merged) = (dir.join("upper"), self.merged(v));
        for rel in Private::new(&v.private).present_under(&upper) {
            if !holds_overlay_stub(&upper.join(&rel))? {
                continue;
            }
            let to = stage.join(&rel);
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            run(Command::new("cp")
                .args(["-a", "--reflink=auto"])
                .arg(merged.join(&rel))
                .arg(&to))
            .with_context(|| format!("copy {} out of view {}", rel.display(), v.name))?;
        }
        Ok(())
    }

    /// Finish or undo a `reset_upper` a crash interrupted, from what is on disk:
    /// - `upper.next` beside `upper`: the private paths were moving into it; move them back.
    /// - `upper.next` without `upper`: the swap was half done; finish it.
    /// - `upper.old` left over: the swap was done; delete it.
    ///
    /// `upper.next` is only deleted once empty: anything else left in it (a private path the
    /// record no longer lists) stops the view rather than going.
    fn recover_upper(&self, v: &ViewRecord) -> Result<()> {
        let dir = self.view_dir(&v.name);
        let (upper, next, old) = (
            dir.join("upper"),
            dir.join("upper.next"),
            dir.join("upper.old"),
        );
        let exists = |p: &Path| fs::symlink_metadata(p).is_ok();
        if exists(&next) {
            if exists(&upper) {
                for rel in Private::new(&v.private).present_under(&next) {
                    let to = upper.join(&rel);
                    if let Some(parent) = to.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    // What `upper.next` holds is the copy the swap was keeping.
                    rm_rf(&to)?;
                    fs::rename(next.join(&rel), &to)?;
                }
                remove_empty_tree(&next)?;
            } else {
                fs::rename(&next, &upper)?;
            }
            File::open(&dir)?.sync_all()?;
        }
        if exists(&old) {
            if exists(&upper) {
                rm_rf(&old)?;
            } else {
                fs::rename(&old, &upper)?;
            }
        }
        Ok(())
    }

    /// Switch a view to another layer, discarding its shared-path changes (private paths stay).
    pub fn use_layer(&self, name: &str, key: &str, private: &[String]) -> Result<ViewRecord> {
        check_view_name(key).map_err(anyhow::Error::msg)?;
        let _gc = self.gc_lock(false)?;
        if !self.has_layer(key) {
            bail!("layer {key} is not stored here");
        }
        let mut v = self.mount_view(name, None, private)?;
        self.stage_private(&v)?;
        self.umount_view(name)?;
        self.reset_upper(&v)?;
        v.layer = key.to_string();
        v.dirty = false;
        self.save_view(&v)?;
        self.mount_view(name, Some(key), &[])
    }

    /// Harvest a mounted view into layer `key` (parent = the view's current layer), then remount
    /// the view on it with a fresh upper that keeps only the private paths.
    pub fn commit_view(
        &self,
        name: &str,
        key: &str,
        inputs: serde_json::Value,
    ) -> Result<LayerRecord> {
        check_view_name(key).map_err(anyhow::Error::msg)?;
        let _gc = self.gc_lock(false)?;
        let v = self.view(name)?.ok_or_else(|| anyhow!("no view {name}"))?;
        let dir = self.view_dir(name);
        if let Some(a) = &v.at {
            check_mount_path(a)?;
        }
        let merged = self.merged(&v);
        if !is_mounted(&merged) {
            bail!("view {name} is not mounted");
        }
        if self.has_layer(key) {
            // Someone else produced it meanwhile: just switch to theirs.
            drop(_gc);
            self.use_layer(name, key, &[])?;
            return self.record(key);
        }
        let t = Instant::now();
        let parent = v.layer.clone();
        let pmap: HashMap<Vec<u8>, Entry> = self
            .dump(&parent)?
            .into_iter()
            .map(|e| (e.path.clone(), e))
            .collect();

        // What the upper holds: files with real data, metacopy files that were renamed (their
        // data comes from another lower path, so the parent's object for this path is wrong),
        // and redirected (renamed) dirs.
        let upper = dir.join("upper");
        let mut upper_data: HashSet<Vec<u8>> = HashSet::new();
        let mut renamed: HashSet<Vec<u8>> = HashSet::new();
        let mut redirected: Vec<Vec<u8>> = Vec::new();
        let uw = walk(&upper, &Private::default(), &|_, _, _| Ok((None, None)))?;
        for e in &uw.entries {
            let full = upper.join(std::ffi::OsStr::from_bytes(&e.path[1..]));
            let redirect = get_xattr(&full, b"trusted.overlay.redirect")?.is_some();
            match e.mode & S_IFMT {
                S_IFREG if get_xattr(&full, b"trusted.overlay.metacopy")?.is_none() => {
                    upper_data.insert(e.path.clone());
                }
                S_IFREG if redirect => {
                    renamed.insert(e.path.clone());
                }
                S_IFDIR if redirect => {
                    let mut p = e.path.clone();
                    p.push(b'/');
                    redirected.push(p);
                }
                _ => {}
            }
        }
        let ex = Private::new(&v.private);
        let decide =
            |path: &[u8], md: &fs::Metadata, full: &Path| -> std::result::Result<Reuse, Src> {
                if upper_data.contains(path) {
                    return Err(Src::Movable(
                        upper.join(std::ffi::OsStr::from_bytes(&path[1..])),
                    ));
                }
                if renamed.contains(path) {
                    return Err(Src::Copy(full.to_path_buf()));
                }
                if redirected.iter().any(|r| path.starts_with(r)) {
                    return Err(Src::Copy(full.to_path_buf()));
                }
                match pmap.get(path) {
                    Some(p) if p.is_reg() && p.size == md.size() => {
                        Ok((p.payload.clone(), p.content.clone()))
                    }
                    _ => Err(Src::Copy(full.to_path_buf())),
                }
            };
        let mut w = walk(&merged, &ex, &decide)?;
        // Files read through the view first; then unmount and move upper files into objects/.
        let (movable, through): (Vec<_>, Vec<_>) = std::mem::take(&mut w.todo)
            .into_iter()
            .partition(|(_, s)| matches!(s, Src::Movable(_)));
        let stats = HashStats::default();
        w.todo = through;
        self.resolve(&mut w, &stats)?;
        self.stage_private(&v)?;
        self.umount_view(name)?;
        w.todo = movable;
        let r = self.resolve(&mut w, &stats);
        if let Err(e) = r {
            // The upper may be half-moved: the view goes back to its parent, the step reruns.
            self.reset_upper(&v)?;
            self.mount_view(name, None, &[])?;
            return Err(e);
        }
        let new = (
            stats.new_objects.load(Ordering::Relaxed),
            stats.new_bytes.load(Ordering::Relaxed),
        );
        let rec = match self.write_layer(
            key,
            Some(&parent),
            &w.entries,
            inputs,
            new,
            t.elapsed().as_secs_f64(),
        ) {
            Ok(rec) => rec,
            Err(e) => {
                // Upper files were already moved into objects/: the view cannot be put back as
                // it was. Return it to its parent (private paths kept); the step reruns.
                self.reset_upper(&v)?;
                self.mount_view(name, None, &[])?;
                return Err(e);
            }
        };
        self.reset_upper(&v)?;
        let mut v = v;
        v.layer = key.to_string();
        v.dirty = false;
        self.save_view(&v)?;
        self.mount_view(name, Some(key), &[])?;
        Ok(rec)
    }

    /// Mount the layer read-only, re-hash every file through it and compare the tree digest.
    pub fn verify(&self, key: &str) -> Result<(bool, String, f64)> {
        let t = Instant::now();
        let rec = self.record(key)?;
        let name = format!("verify-{key}-{}", crate::uniq());
        let r = (|| -> Result<String> {
            self.mount_view(&name, Some(key), &[])?;
            let merged = self.view_dir(&name).join("merged");
            let mut w = walk(&merged, &Private::default(), &|_, _, full| {
                Err(Src::Copy(full.to_path_buf()))
            })?;
            // Hash without storing: every object must already exist.
            let todo = std::mem::take(&mut w.todo);
            let next = AtomicUsize::new(0);
            let res: Mutex<Vec<(usize, Reuse)>> = Mutex::new(Vec::new());
            std::thread::scope(|s| {
                for _ in 0..threads() {
                    s.spawn(|| loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some((idx, Src::Copy(p))) = todo.get(i) else {
                            break;
                        };
                        let v = if w.entries[*idx].size <= INLINE_MAX {
                            (None, fs::read(p).ok())
                        } else {
                            let h = sha256_file(p).unwrap_or_default();
                            (
                                Some(
                                    format!(
                                        "{}/{}",
                                        &h[..2.min(h.len())],
                                        h.get(2..).unwrap_or("")
                                    )
                                    .into_bytes(),
                                ),
                                None,
                            )
                        };
                        res.lock().unwrap().push((*idx, v));
                    });
                }
            });
            for (idx, (p, c)) in res.into_inner().unwrap() {
                w.entries[idx].payload = p;
                w.entries[idx].content = c;
            }
            let d = write_dump(&w.entries);
            // Kept for diffing against layers/<key>.dump when the digests disagree.
            fs::write(self.root.join("tmp").join(format!("verify-{key}.dump")), &d)?;
            Ok(sha256_hex(&d))
        })();
        self.drop_view(&name)?;
        let got = r?;
        Ok((got == rec.tree_digest, got, t.elapsed().as_secs_f64()))
    }

    /// Mount every recorded view whose name starts with `prefix` that is not mounted (after a
    /// reboot, or on a project's first command of the day).
    /// Mount every recorded, unmounted view whose name starts with `prefix`. A view whose
    /// mount point holds a plain install is left unmounted and listed in the second vector: only
    /// an install (`mount --adopt`, with the volume idle) may take that over.
    pub fn remount(&self, prefix: &str) -> Result<(Vec<String>, Vec<String>)> {
        let (mut out, mut blocked) = (Vec::new(), Vec::new());
        for v in self.views()? {
            if !v.name.starts_with(prefix) {
                continue;
            }
            // Under the view's lock, re-read: a commit unmounts its view while it moves the
            // upper, and mounting it in that window would put a stale overlay on a record
            // that then names the new layer.
            let _l = self.view_lock(&v.name)?;
            let Some(v) = self.view(&v.name)? else {
                continue;
            };
            if !is_mounted(&self.merged(&v)) {
                match self.mount_view(&v.name, None, &[]) {
                    Ok(_) => out.push(v.name),
                    Err(e) if format!("{e:#}").contains("NEEDS_ADOPT") => blocked.push(v.name),
                    Err(e) => return Err(e),
                }
            }
        }
        Ok((out, blocked))
    }

    /// Make `alias` another name for layer `key` (symlinked files; evicting `key` breaks it,
    /// which reads as a plain miss).
    pub fn alias(&self, alias: &str, key: &str) -> Result<()> {
        check_view_name(alias).map_err(anyhow::Error::msg)?;
        check_view_name(key).map_err(anyhow::Error::msg)?;
        if !self.has_layer(key) || self.has_layer(alias) {
            return Ok(());
        }
        // Always point at the real layer, never at another alias: one hop to resolve, and
        // evicting the layer takes every name for it.
        let key = self.canonical(key);
        let key = key.as_str();
        for ext in ["dump", "erofs", "json"] {
            let l = self.layer_file(alias, ext);
            let _ = fs::remove_file(&l);
            std::os::unix::fs::symlink(format!("{key}.{ext}"), &l)?;
        }
        Ok(())
    }

    pub fn pins(&self) -> Result<HashMap<String, Vec<String>>> {
        let mut out = HashMap::new();
        for d in fs::read_dir(self.root.join("pins"))? {
            let d = d?;
            let keys = fs::read_to_string(d.path())?
                .lines()
                .map(String::from)
                .collect();
            out.insert(d.file_name().to_string_lossy().to_string(), keys);
        }
        Ok(out)
    }

    pub fn pin(&self, name: &str, keys: &[String]) -> Result<()> {
        check_view_name(name).map_err(anyhow::Error::msg)?;
        for k in keys {
            check_view_name(k).map_err(anyhow::Error::msg)?;
        }
        atomic_write(
            &self.root.join("pins").join(name),
            keys.join("\n").as_bytes(),
        )
    }

    pub fn unpin(&self, name: &str) -> Result<()> {
        check_view_name(name).map_err(anyhow::Error::msg)?;
        rm_rf(&self.root.join("pins").join(name))
    }

    /// The layer `key` names: its alias target (followed through any chain), or itself.
    pub fn canonical(&self, key: &str) -> String {
        let mut k = key.to_string();
        for _ in 0..16 {
            match fs::read_link(self.layer_file(&k, "json"))
                .ok()
                .and_then(|t| {
                    t.to_str()
                        .and_then(|t| t.strip_suffix(".json"))
                        .map(String::from)
                }) {
                Some(next) if next != k => k = next,
                _ => break,
            }
        }
        k
    }

    fn is_alias(&self, key: &str) -> bool {
        fs::symlink_metadata(self.layer_file(key, "json")).is_ok_and(|m| m.file_type().is_symlink())
    }

    /// The canonical parents of `key`, nearest first.
    pub fn ancestors(&self, key: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut k = self.canonical(key);
        while let Ok(r) = self.record(&k) {
            let Some(p) = r.parent else { break };
            let c = self.canonical(&p);
            if c == k || out.contains(&c) {
                break;
            }
            out.push(c.clone());
            k = c;
        }
        out
    }

    /// Object → bytes on disk for every object.
    fn object_sizes(&self) -> Result<HashMap<String, u64>> {
        let mut out = HashMap::new();
        for d in fs::read_dir(self.root.join("objects"))? {
            let d = d?;
            let pre = d.file_name().to_string_lossy().to_string();
            for f in fs::read_dir(d.path())? {
                let f = f?;
                out.insert(
                    format!("{pre}/{}", f.file_name().to_string_lossy()),
                    disk_bytes(&f.metadata()?),
                );
            }
        }
        Ok(out)
    }

    /// Everything GC and `report` need, computed once, aliases folded into their targets.
    fn model(&self) -> Result<Model> {
        let mut m = Model {
            sizes: self.object_sizes()?,
            ..Model::default()
        };
        for k in self.layers()? {
            if self.is_alias(&k) {
                m.aliases.entry(self.canonical(&k)).or_default().push(k);
                continue;
            }
            let mut objs: Vec<String> = self
                .dump(&k)?
                .iter()
                .filter_map(|e| e.object().map(String::from))
                .collect();
            objs.sort();
            objs.dedup();
            for o in &objs {
                *m.refs.entry(o.clone()).or_default() += 1;
            }
            let meta: u64 = ["json", "dump", "erofs"]
                .iter()
                .map(|e| {
                    fs::symlink_metadata(self.layer_file(&k, e))
                        .map(|md| disk_bytes(&md))
                        .unwrap_or(0)
                })
                .sum();
            let rec = self.record(&k)?;
            m.parent
                .insert(k.clone(), rec.parent.as_deref().map(|p| self.canonical(p)));
            m.last_used.insert(
                k.clone(),
                fs::metadata(self.layer_file(&k, "json"))?.modified()?,
            );
            m.meta.insert(k.clone(), meta);
            m.objs.insert(k.clone(), objs);
            m.records.insert(k.clone(), rec);
            m.layers.push(k);
        }
        let mut protect = |k: &str, why: String| {
            let c = self.canonical(k);
            m.protected_by.entry(c).or_default().push(why);
        };
        protect(EMPTY_KEY, "base".to_string());
        for (name, keys) in self.pins()? {
            for k in keys {
                protect(&k, format!("pin {name}"));
            }
        }
        for v in self.views()? {
            protect(&v.layer, format!("view {}", v.name));
        }
        // A view also holds the layers its layer was built on: the next install recognizes them
        // as already in the view only while their records exist (and they share most of their
        // objects with the layer above, so keeping them costs little).
        let mut chain: Vec<(String, String)> = Vec::new();
        for v in self.views()? {
            let mut seen: HashSet<String> = HashSet::new();
            let mut k = self.canonical(&v.layer);
            while let Some(Some(p)) = m.parent.get(&k) {
                if !seen.insert(p.clone()) {
                    break;
                }
                chain.push((p.clone(), v.name.clone()));
                k = p.clone();
            }
        }
        for (k, view) in chain {
            m.protected_by
                .entry(k)
                .or_default()
                .push(format!("base of view {view}"));
        }
        Ok(m)
    }

    /// Where the space stacks use goes, for people: per layer what evicting it alone would free
    /// (`unique_bytes`), what holds it, and per view the private bytes it alone owns.
    pub fn report(&self) -> Result<serde_json::Value> {
        let m = self.model()?;
        let object_bytes: u64 = m.sizes.values().sum();
        let meta_bytes: u64 = m.meta.values().sum();
        let mut layers = Vec::new();
        for k in &m.layers {
            let r = &m.records[k];
            let unique: u64 = m.meta[k]
                + m.objs[k]
                    .iter()
                    .filter(|o| m.refs.get(*o) == Some(&1))
                    .map(|o| m.sizes.get(o).copied().unwrap_or(0))
                    .sum::<u64>();
            let children = m
                .parent
                .values()
                .filter(|p| p.as_deref() == Some(k.as_str()))
                .count();
            let last_used = m.last_used[k]
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            layers.push(serde_json::json!({
                "key": k, "label": r.inputs["label"], "parent": m.parent[k],
                "aliases": m.aliases.get(k).cloned().unwrap_or_default(),
                "created": r.created, "last_used": last_used, "files": r.files,
                "logical_bytes": r.logical_bytes, "unique_bytes": unique, "meta_bytes": m.meta[k],
                "children": children,
                "protected_by": m.protected_by.get(k).cloned().unwrap_or_default(),
            }));
        }
        let mut views = Vec::new();
        let mut upper_bytes = 0;
        for v in self.views()? {
            let upper = self.view_dir(&v.name).join("upper");
            let total = du(&upper);
            let private: u64 = Private::new(&v.private)
                .present_under(&upper)
                .iter()
                .map(|r| du(&upper.join(r)))
                .sum();
            upper_bytes += total;
            let layer = self.canonical(&v.layer);
            views.push(serde_json::json!({
                "name": v.name, "layer": layer, "mounted": is_mounted(&self.merged(&v)),
                "at": v.at, "meta": v.meta, "upper_bytes": total, "private_bytes": private,
                "layer_logical_bytes": m.records.get(&layer).map(|r| r.logical_bytes),
            }));
        }
        let reclaimable = self.plan_gc(&m, 0, 0).freed;
        Ok(serde_json::json!({
            "root": self.root, "free_bytes": free_bytes(&self.root),
            "total_bytes": object_bytes + meta_bytes + upper_bytes,
            "object_bytes": object_bytes, "objects": m.sizes.len(),
            "layer_meta_bytes": meta_bytes, "upper_bytes": upper_bytes,
            "reclaimable_bytes": reclaimable,
            "layers": layers, "views": views, "pins": self.pins()?,
        }))
    }

    /// What `gc(high, low)` would evict, without touching anything. Unreferenced objects go
    /// first; then, while over `low`, unprotected layers: leaves before the layers they were
    /// built on (a shared base frees little while its children exist, and every project needs
    /// it again), least recently used first among equals.
    fn plan_gc(&self, m: &Model, high: u64, low: u64) -> GcPlan {
        let mut refs = m.refs.clone();
        let mut doomed: Vec<String> = m
            .sizes
            .keys()
            .filter(|o| !refs.contains_key(*o))
            .cloned()
            .collect();
        let mut freed: u64 = doomed.iter().map(|o| m.sizes[o]).sum();
        let used: u64 = m.sizes.values().sum::<u64>() + m.meta.values().sum::<u64>();
        let mut evicted: Vec<(String, u64)> = Vec::new();
        if used > high {
            let mut remaining: HashSet<&String> = m.layers.iter().collect();
            loop {
                if used - freed <= low {
                    break;
                }
                let has_child =
                    |k: &String| remaining.iter().any(|c| m.parent[*c].as_ref() == Some(k));
                let candidates: Vec<&String> = remaining
                    .iter()
                    .copied()
                    .filter(|k| !m.protected_by.contains_key(*k))
                    .collect();
                let leaves: Vec<&String> = candidates
                    .iter()
                    .copied()
                    .filter(|k| !has_child(k))
                    .collect();
                let pool = if leaves.is_empty() {
                    &candidates
                } else {
                    &leaves
                };
                let Some(k) = pool
                    .iter()
                    .min_by_key(|k| (m.last_used[**k], (**k).clone()))
                    .map(|k| (*k).clone())
                else {
                    break;
                };
                let mut f = m.meta[&k];
                for o in &m.objs[&k] {
                    let c = refs.get_mut(o).unwrap();
                    *c -= 1;
                    if *c == 0 {
                        f += m.sizes.get(o).copied().unwrap_or(0);
                        doomed.push(o.clone());
                    }
                }
                freed += f;
                remaining.remove(&k);
                evicted.push((k, f));
            }
        }
        GcPlan {
            used,
            freed,
            evicted,
            doomed,
        }
    }

    /// Evict layers (see `plan_gc`) until stacks are at or under `low` bytes, if they are over
    /// `high`, and drop objects no remaining layer references. Crash-safe: records go first (a
    /// layer without its json is garbage), objects last, all under the exclusive GC lock, so no
    /// writer can be mid-way referencing an object we drop.
    pub fn gc(&self, high: u64, low: u64, dry_run: bool) -> Result<serde_json::Value> {
        let t = Instant::now();
        let _gc = self.gc_lock(true)?;
        // Orphans from crashed writers: tmp files, dangling aliases, layer files without a record.
        if !dry_run {
            self.clear_tmp()?;
        }
        for d in fs::read_dir(self.root.join("layers"))? {
            let p = d?.path();
            if dry_run {
                continue;
            }
            if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink())
                && fs::metadata(&p).is_err()
            {
                rm_rf(&p)?;
                continue;
            }
            if let (Some(stem), Some(ext)) = (p.file_stem(), p.extension()) {
                if ext != "json" && !self.has_layer(&stem.to_string_lossy()) {
                    rm_rf(&p)?;
                }
            }
        }
        let m = self.model()?;
        let plan = self.plan_gc(&m, high, low);
        if !dry_run {
            for (k, _) in &plan.evicted {
                for a in m.aliases.get(k).into_iter().flatten() {
                    for ext in ["json", "erofs", "dump"] {
                        rm_rf(&self.layer_file(a, ext))?;
                    }
                }
                for ext in ["json", "erofs", "dump"] {
                    rm_rf(&self.layer_file(k, ext))?;
                }
            }
            for o in &plan.doomed {
                rm_rf(&self.root.join("objects").join(o))?;
            }
        }
        Ok(serde_json::json!({
            "before_bytes": plan.used, "after_bytes": plan.used - plan.freed,
            "freed_bytes": plan.freed, "high": high, "low": low,
            "evicted_layers": plan.evicted.iter().map(|(k, f)| serde_json::json!({
                "key": k, "label": m.records[k].inputs["label"], "freed_bytes": f,
            })).collect::<Vec<_>>(),
            "removed_objects": plan.doomed.len(),
            "protected_layers": m.protected_by.len(), "dry_run": dry_run,
            "secs": t.elapsed().as_secs_f64(),
        }))
    }

    /// Drop every view whose name starts with `prefix` (a project's views, before its
    /// volume goes). Returns the names dropped.
    pub fn drop_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for v in self.views()? {
            if v.name.starts_with(prefix) {
                let _l = self.view_lock(&v.name)?;
                self.drop_view(&v.name)?;
                out.push(v.name);
            }
        }
        Ok(out)
    }
}

#[derive(Default)]
struct Model {
    /// object → bytes on disk
    sizes: HashMap<String, u64>,
    /// object → how many real layers reference it
    refs: HashMap<String, u32>,
    /// real layers (aliases folded in)
    layers: Vec<String>,
    /// layer → its alias names
    aliases: HashMap<String, Vec<String>>,
    objs: HashMap<String, Vec<String>>,
    /// layer → bytes of its json + dump + erofs
    meta: HashMap<String, u64>,
    parent: HashMap<String, Option<String>>,
    last_used: HashMap<String, SystemTime>,
    records: HashMap<String, LayerRecord>,
    /// layer → what keeps it from GC (`view <name>`, `pin <name>`, `base`)
    protected_by: HashMap<String, Vec<String>>,
}

struct GcPlan {
    used: u64,
    freed: u64,
    /// (layer, bytes evicting it freed), in eviction order
    evicted: Vec<(String, u64)>,
    doomed: Vec<String>,
}

/// Bytes a file takes on disk (what deleting it frees), not its length.
fn disk_bytes(md: &fs::Metadata) -> u64 {
    md.blocks() * 512
}

/// Bytes free to unprivileged users on the filesystem holding `p`.
pub fn free_bytes(p: &Path) -> u64 {
    let c = cstr(p);
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return 0;
    }
    s.f_bavail as u64 * s.f_frsize as u64
}

pub fn du(p: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![p.to_path_buf()];
    let mut seen = HashSet::new();
    while let Some(d) = stack.pop() {
        let Ok(md) = fs::symlink_metadata(&d) else {
            continue;
        };
        if md.nlink() > 1 && !md.is_dir() && !seen.insert((md.dev(), md.ino())) {
            continue;
        }
        total += md.blocks() * 512;
        if md.is_dir() {
            if let Ok(rd) = fs::read_dir(&d) {
                stack.extend(rd.filter_map(|e| e.ok()).map(|e| e.path()));
            }
        }
    }
    total
}

/// Read the whole of stdin and return when it closes (the build-lock holder's lifetime).
pub fn wait_stdin_eof() {
    let mut sink = Vec::new();
    let _ = std::io::stdin().lock().read_to_end(&mut sink);
}

pub fn read_lines(p: &Path) -> Result<Vec<String>> {
    Ok(BufReader::new(File::open(p)?)
        .lines()
        .collect::<std::io::Result<_>>()?)
}

pub fn write_out(v: &serde_json::Value) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A clean marks its view dirty, so the next install does not trust the view's layer; a
    /// clean before any install has no view to mark.
    #[test]
    fn taint_marks_a_view_and_ignores_a_missing_one() {
        let st = bare_store();
        fs::create_dir_all(st.root.join("views")).unwrap();
        st.taint("avo-1-qemux86-64").unwrap();
        let v: ViewRecord = serde_json::from_value(serde_json::json!({
            "name": "avo-1-qemux86-64", "layer": EMPTY_KEY, "private": [], "updated": 0,
        }))
        .unwrap();
        st.save_view(&v).unwrap();
        st.taint(&v.name).unwrap();
        assert!(st.view(&v.name).unwrap().unwrap().dirty);
        let _ = fs::remove_dir_all(&st.root);
    }

    /// `commit: false` builds stay in the view: the view records which keys its upper holds,
    /// so the next install can tell its steps are done. A clean forgets them, and a view that
    /// switched layers (no longer dirty) starts the list over.
    #[test]
    fn a_dirty_view_records_the_keys_built_in_it() {
        let st = bare_store();
        fs::create_dir_all(st.root.join("views")).unwrap();
        let v: ViewRecord = serde_json::from_value(serde_json::json!({
            "name": "avo-1-qemux86-64", "layer": EMPTY_KEY, "private": [], "updated": 0,
        }))
        .unwrap();
        st.save_view(&v).unwrap();
        let built = |st: &Stacks| st.built_in(&st.view(&v.name).unwrap().unwrap());
        let taint = |t: Taint| st.taint_with(&v.name, &t).unwrap();
        let built_one = |k: &str| Taint {
            built: vec![k.into()],
            ..Default::default()
        };
        st.taint(&v.name).unwrap();
        taint(built_one("k0"));
        st.taint(&v.name).unwrap();
        taint(built_one("k1"));
        taint(Taint {
            aliases: vec![("n0".into(), "k0".into()), ("n1".into(), "k1".into())],
            ..Default::default()
        });
        assert_eq!(built(&st), ["k0", "n0", "k1", "n1"]);
        // A clean deleted what they built.
        taint(Taint {
            forget: true,
            ..Default::default()
        });
        assert!(built(&st).is_empty());
        // Switched to a layer since: the old stages say nothing.
        taint(built_one("k2"));
        let mut r = st.view(&v.name).unwrap().unwrap();
        r.dirty = false;
        st.save_view(&r).unwrap();
        assert!(built(&st).is_empty());
        taint(built_one("k3"));
        assert_eq!(built(&st), ["k3"]);
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn invalid_layer_keys_are_rejected_before_store_access() {
        let st = bare_store();
        let bad = "a/b";
        let expected = check_view_name(bad).unwrap_err();
        for result in [
            st.commit_view("v", bad, serde_json::Value::Null)
                .map(|_| ()),
            st.import_dir(&st.root.join("missing"), bad, serde_json::Value::Null, &[])
                .map(|_| ()),
            st.use_layer("v", bad, &[]).map(|_| ()),
            st.write_layer(bad, None, &[], serde_json::Value::Null, (0, 0), 0.0)
                .map(|_| ()),
        ] {
            assert_eq!(result.unwrap_err().to_string(), expected);
        }
        let _ = fs::remove_dir_all(&st.root);
    }

    /// Pin, alias, layer and lock names become paths under the stacks root, and the helper runs
    /// as root: `unpin ..` would otherwise delete the whole root, and `pin ../views/x` write
    /// outside pins/.
    #[test]
    fn names_that_escape_their_directory_are_refused() {
        let st = bare_store();
        for d in ["pins", "layers", "locks", "views"] {
            fs::create_dir_all(st.root.join(d)).unwrap();
        }
        fs::write(st.root.join("views/keep.json"), "{}").unwrap();
        for bad in ["..", ".", "", "../views", "a/b", ".hidden", "-x"] {
            assert!(st.unpin(bad).is_err(), "unpin {bad:?}");
            assert!(st.pin(bad, &["k".into()]).is_err(), "pin {bad:?}");
            assert!(st.pin("ok", &[bad.into()]).is_err(), "pin key {bad:?}");
            assert!(st.alias(bad, EMPTY_KEY).is_err(), "alias {bad:?}");
            assert!(st.alias("ok", bad).is_err(), "alias key {bad:?}");
            assert!(st.key_lock(bad).is_err(), "lock {bad:?}");
            assert!(st.record(bad).is_err(), "record {bad:?}");
            assert!(!st.has_layer(bad), "has {bad:?}");
        }
        assert!(st.root.join("objects").exists() && st.root.join("views/keep.json").exists());
        st.pin("ok", &["k1".into()]).unwrap();
        st.unpin("ok").unwrap();
        st.key_lock("install.avo-1-qemux86-64").unwrap();
        let _ = fs::remove_dir_all(&st.root);
    }

    /// A view's mount point names its target directory inside a volume. `<volume>/.` is the
    /// volume itself (`Path` hides the `.`), where an adopt would delete every other target.
    #[test]
    fn a_mount_point_with_dot_segments_is_refused() {
        let st = bare_store();
        fs::create_dir_all(st.root.join("views")).unwrap();
        for at in [
            "/vol/_data/.",
            "/vol/_data/../x",
            "/vol/./_data/t",
            "vol/_data/t",
        ] {
            let e = st
                .mount_view_at("avo-1-t", None, &[], Some(Path::new(at)), None, true)
                .unwrap_err();
            assert!(format!("{e:#}").contains("mount point"), "{at}: {e:#}");
        }
        let _ = fs::remove_dir_all(&st.root);
    }

    /// `commit: false`: L2 built for config A, then rebuilt on the same upper for config B.
    /// The upper now holds B's packages, so A's key (and its aliases) must no longer read as
    /// built there, or going back to A would skip L2 over B's tree. Stages below the one being
    /// rebuilt stay.
    #[test]
    fn a_rebuild_forgets_the_stage_it_overwrites_and_every_later_one() {
        let st = bare_store();
        fs::create_dir_all(st.root.join("views")).unwrap();
        let v: ViewRecord = serde_json::from_value(serde_json::json!({
            "name": "avo-1-qemux86-64", "layer": EMPTY_KEY, "private": [], "updated": 0,
        }))
        .unwrap();
        st.save_view(&v).unwrap();
        let built = || st.built_in(&st.view(&v.name).unwrap().unwrap());
        let taint = |t: Taint| st.taint_with(&v.name, &t).unwrap();
        for (k, parent) in [("l1", None), ("l2a", Some("l1")), ("l3", Some("l2a"))] {
            taint(Taint {
                rebuild_on: parent.map(String::from),
                ..Default::default()
            });
            taint(Taint {
                built: vec![k.into()],
                ..Default::default()
            });
        }
        taint(Taint {
            aliases: vec![("l2a-pinned".into(), "l2a".into())],
            ..Default::default()
        });
        // B changes L2: it builds on L1's tree, over A's L2 and L3.
        taint(Taint {
            rebuild_on: Some("l1".into()),
            ..Default::default()
        });
        assert_eq!(built(), ["l1"]);
        taint(Taint {
            built: vec!["l2b".into()],
            ..Default::default()
        });
        assert_eq!(built(), ["l1", "l2b"]);
        // A step whose parent is not in the upper at all (rebuilt from scratch).
        taint(Taint {
            rebuild_on: Some("gone".into()),
            ..Default::default()
        });
        assert!(built().is_empty());
        let _ = fs::remove_dir_all(&st.root);
    }

    /// A private path behind a symlinked directory is not moved: it would be the link's target.
    #[test]
    fn private_paths_do_not_follow_symlinked_parents() {
        let root = std::env::temp_dir().join(format!("avo-stacks-priv-{}", uniq()));
        let elsewhere = root.join("store");
        fs::create_dir_all(elsewhere.join("img")).unwrap();
        fs::create_dir_all(elsewhere.join("x")).unwrap();
        let upper = root.join("upper");
        fs::create_dir_all(upper.join(".stamps")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, upper.join(".stamps/rootfs")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, upper.join("runtimes")).unwrap();
        let p = Private::new(&[".stamps/rootfs/*".to_string(), "runtimes/x".to_string()]);
        assert!(
            p.present_under(&upper).is_empty(),
            "{:?}",
            p.present_under(&upper)
        );
        fs::remove_file(upper.join(".stamps/rootfs")).unwrap();
        fs::create_dir_all(upper.join(".stamps/rootfs/img")).unwrap();
        assert_eq!(
            p.present_under(&upper),
            [PathBuf::from(".stamps/rootfs/img")]
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// A store without the empty layer, for tests that need no `mkcomposefs`.
    fn bare_store() -> Stacks {
        let root = std::env::temp_dir().join(format!("avo-stacks-bare-{}", uniq()));
        for d in ["objects", "tmp"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        Stacks {
            root,
            last_mode: Mutex::new(None),
        }
    }

    /// An upper file with a second link in a private path is copied into objects/, not moved:
    /// moved, the private file would be the shared object (and get its mode and owner).
    #[test]
    fn a_hard_linked_file_is_copied_not_moved() {
        use std::os::unix::fs::PermissionsExt;
        let st = bare_store();
        let body = [b'h'; 4096];
        let hex = sha256_hex(&body);
        let src = st.root.join("src");
        fs::write(&src, body).unwrap();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o600)).unwrap();
        let private = st.root.join("private");
        fs::hard_link(&src, &private).unwrap();
        assert!(st.put_object(&src, &hex, true).unwrap());
        let obj = st.obj_path(&hex);
        let md = |p: &Path| fs::metadata(p).unwrap();
        assert_ne!(md(&obj).ino(), md(&private).ino());
        assert_eq!(md(&private).mode() & 0o777, 0o600);
        // A later write to the private file leaves the shared object alone.
        fs::write(&private, b"changed").unwrap();
        assert_eq!(fs::read(&obj).unwrap(), body);
        // A file with one link is still moved.
        let solo = st.root.join("solo");
        let body2 = [b's'; 4096];
        fs::write(&solo, body2).unwrap();
        assert!(st.put_object(&solo, &sha256_hex(&body2), true).unwrap());
        assert!(!solo.exists());
        let _ = fs::remove_dir_all(&st.root);
    }

    /// A view record and its directory in a bare store, for the upper-swap tests.
    fn swap_view(st: &Stacks) -> (ViewRecord, PathBuf) {
        fs::create_dir_all(st.root.join("views")).unwrap();
        let v = ViewRecord {
            name: "v".into(),
            layer: EMPTY_KEY.into(),
            private: vec!["output".into(), ".stamps/rootfs/*".into()],
            ..Default::default()
        };
        (v, st.view_dir("v"))
    }

    fn put(p: &Path, body: &[u8]) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    /// The helper died while the private paths were moving into `upper.next`: the next swap
    /// must keep both halves, not start by deleting `upper.next`.
    #[test]
    fn a_swap_interrupted_while_moving_private_paths_loses_nothing() {
        let st = bare_store();
        let (v, dir) = swap_view(&st);
        put(&dir.join("upper/usr/bin/tool"), b"sdk");
        put(&dir.join("upper/output/img"), b"image");
        put(&dir.join("upper.next/.stamps/rootfs/rt/stamp"), b"stamp");
        st.reset_upper(&v).unwrap();
        assert_eq!(fs::read(dir.join("upper/output/img")).unwrap(), b"image");
        assert_eq!(
            fs::read(dir.join("upper/.stamps/rootfs/rt/stamp")).unwrap(),
            b"stamp"
        );
        assert!(!dir.join("upper/usr").exists());
        assert!(!dir.join("upper.next").exists() && !dir.join("upper.old").exists());
        let _ = fs::remove_dir_all(&st.root);
    }

    /// The helper died between the two renames: `upper.next` is the upper.
    #[test]
    fn a_swap_interrupted_between_the_renames_is_finished() {
        let st = bare_store();
        let (v, dir) = swap_view(&st);
        put(&dir.join("upper.old/usr/bin/tool"), b"sdk");
        put(&dir.join("upper.next/output/img"), b"image");
        st.reset_upper(&v).unwrap();
        assert_eq!(fs::read(dir.join("upper/output/img")).unwrap(), b"image");
        assert!(!dir.join("upper.next").exists() && !dir.join("upper.old").exists());
        // Mounting recovers the same way, before the upper is used.
        let st2 = bare_store();
        let (v2, dir2) = swap_view(&st2);
        put(&dir2.join("upper.next/output/img"), b"image");
        st2.recover_upper(&v2).unwrap();
        assert_eq!(fs::read(dir2.join("upper/output/img")).unwrap(), b"image");
        let _ = fs::remove_dir_all(&st.root);
        let _ = fs::remove_dir_all(&st2.root);
    }

    /// What `upper.next` holds beyond the recorded private paths is never deleted.
    #[test]
    fn recovery_keeps_what_it_cannot_place() {
        let st = bare_store();
        let (v, dir) = swap_view(&st);
        fs::create_dir_all(dir.join("upper")).unwrap();
        put(&dir.join("upper.next/extensions/x"), b"x");
        assert!(st.recover_upper(&v).is_err());
        assert!(dir.join("upper.next/extensions/x").exists());
        let _ = fs::remove_dir_all(&st.root);
    }

    /// An object a crash left truncated or zeroed under its hash is replaced, not reused.
    #[test]
    fn a_truncated_object_is_replaced() {
        let st = bare_store();
        let body = [b'x'; 4096];
        let hex = sha256_hex(&body);
        let src = st.root.join("src");
        fs::write(&src, body).unwrap();
        let dst = st.obj_path(&hex);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::write(&dst, &body[..100]).unwrap();
        assert!(st.put_object(&src, &hex, false).unwrap(), "rewritten");
        assert_eq!(fs::read(&dst).unwrap(), body);
        assert!(!st.put_object(&src, &hex, false).unwrap(), "whole: reused");
        // Same size, zeroed blocks: hashed and replaced too.
        fs::write(&dst, [0u8; 4096]).unwrap();
        assert!(
            st.put_object(&src, &hex, false).unwrap(),
            "same size, wrong bytes"
        );
        assert_eq!(fs::read(&dst).unwrap(), body);
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn a_symlink_cannot_redirect_adoption() {
        let st = bare_store();
        let (mut v, _) = swap_view(&st);
        let target = st.root.join("target");
        let outside = st.root.join("outside");
        put(&outside.join("keep"), b"safe");
        std::os::unix::fs::symlink(&outside, &target).unwrap();
        v.at = Some(target.clone());
        assert!(st.adopt(&v, &target, true).is_err());
        assert_eq!(fs::read(outside.join("keep")).unwrap(), b"safe");
        for path in [target.clone(), target.join("missing")] {
            let err = st
                .mount_view_at("v", None, &[], Some(&path), None, false)
                .unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");
        }
        assert!(st.view("v").unwrap().is_none());
        fs::remove_dir_all(st.root).unwrap();
    }

    #[test]
    fn adoption_merges_private_outputs_and_clears_only_the_plain_tree() {
        let st = bare_store();
        let (mut v, dir) = swap_view(&st);
        let target = st.root.join("target");
        v.at = Some(target.clone());
        put(&target.join("sdk/bin/tool"), b"old");
        put(&target.join("output/new"), b"new");
        put(&dir.join("upper/output/keep"), b"keep");
        assert!(st
            .adopt(&v, &target, false)
            .unwrap_err()
            .to_string()
            .contains("NEEDS_ADOPT"));
        st.adopt(&v, &target, true).unwrap();
        assert!(fs::read_dir(&target).unwrap().next().is_none());
        assert_eq!(fs::read(dir.join("upper/output/new")).unwrap(), b"new");
        assert_eq!(fs::read(dir.join("upper/output/keep")).unwrap(), b"keep");
        fs::remove_dir_all(st.root).unwrap();
    }

    #[test]
    fn mount_cannot_rebase_an_existing_upper() {
        let st = bare_store();
        let (v, _) = swap_view(&st);
        st.save_view(&v).unwrap();
        let err = st.mount_view("v", Some("other"), &[]).unwrap_err();
        assert!(err.to_string().contains("use `use`"), "{err}");
        assert_eq!(st.view("v").unwrap().unwrap().layer, EMPTY_KEY);
        fs::remove_dir_all(st.root).unwrap();
    }

    #[test]
    fn failed_verification_mount_releases_its_lease() {
        let dir = std::env::temp_dir().join(format!("avo-stacks-test-{}", uniq()));
        let st = Stacks::open(&dir).unwrap();
        // Fail creation of the staging mount directory after the lease is written.
        fs::remove_dir(dir.join("tmp")).unwrap();
        fs::write(dir.join("tmp"), b"").unwrap();
        let err = st.verify(EMPTY_KEY).unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().raw_os_error(),
            Some(libc::ENOTDIR)
        );
        assert!(st.views().unwrap().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mount_points_decode_kernel_escapes() {
        let mi = br"1 0 0:1 / /a\040b/x\134y rw - x x rw";
        assert_eq!(
            mounts_under(mi, Path::new("/a b")),
            [PathBuf::from(r"/a b/x\y")]
        );
    }

    /// Stale mounts under tmp/ are found (deepest handled first by the caller), and only those.
    #[test]
    fn stale_mounts_under_tmp_are_found() {
        let mi = b"36 35 0:1 / / rw - x x rw\n\
            37 36 0:2 / /srv/stacks/tmp/erofs.v.1 ro - erofs x ro\n\
            38 36 0:3 / /srv/stacks/tmpx ro - x x ro\n\
            39 36 0:4 / /srv/stacks/tmp ro - x x ro\n";
        assert_eq!(
            mounts_under(mi, Path::new("/srv/stacks/tmp")),
            [PathBuf::from("/srv/stacks/tmp/erofs.v.1")]
        );
    }

    #[test]
    fn a_view_name_is_checked_before_it_reaches_a_path_or_mount() {
        assert!(check_view_name("avo-1-raspberrypi4-64").is_ok());
        for bad in ["", "..", "a/../b", "a,upperdir=/", "a/b", "a b"] {
            assert!(check_view_name(bad).is_err(), "{bad:?}");
        }
    }

    /// GC evicts unprotected layers and their objects, and a pinned *alias* keeps its target.
    /// Needs `mkcomposefs` on PATH (no root: GC never mounts).
    #[test]
    fn gc_keeps_alias_targets_and_drops_the_rest() {
        let dir = std::env::temp_dir().join(format!("avo-stacks-test-{}", uniq()));
        let st = Stacks::open(&dir).unwrap();
        let file = |name: &str, body: &[u8]| {
            let p = dir.join(name);
            fs::write(&p, body).unwrap();
            let hex = sha256_hex(body);
            st.put_object(&p, &hex, false).unwrap();
            Entry {
                path: format!("/{name}").into_bytes(),
                size: body.len() as u64,
                mode: S_IFREG | 0o644,
                hardlink: false,
                uid: 0,
                gid: 0,
                rdev: 0,
                mtime: (0, 0),
                payload: Some(format!("{}/{}", &hex[..2], &hex[2..]).into_bytes()),
                content: None,
                xattrs: vec![],
            }
        };
        let root = st.dump(EMPTY_KEY).unwrap().remove(0);
        let a = file("a", &[b'a'; 100]);
        let b = file("b", &[b'b'; 100]);
        st.write_layer(
            "kept",
            None,
            &[root.clone(), a.clone()],
            serde_json::json!({}),
            (1, 100),
            0.0,
        )
        .unwrap();
        st.write_layer(
            "dropped",
            None,
            &[root, b.clone()],
            serde_json::json!({}),
            (1, 100),
            0.0,
        )
        .unwrap();
        st.alias("kept-alias", "kept").unwrap();
        st.pin("p", &["kept-alias".to_string()]).unwrap();
        let r = st.gc(0, 0, false).unwrap();
        assert!(st.has_layer("kept") && st.has_layer("kept-alias"), "{r}");
        assert!(!st.has_layer("dropped"), "{r}");
        let obj = |e: &Entry| {
            dir.join("objects")
                .join(std::str::from_utf8(e.payload.as_ref().unwrap()).unwrap())
        };
        assert!(obj(&a).exists(), "the pinned alias's object must survive");
        assert!(!obj(&b).exists(), "the evicted layer's object must go");
        let _ = fs::remove_dir_all(&dir);
    }

    fn test_stacks() -> (PathBuf, Stacks) {
        let dir = std::env::temp_dir().join(format!("avo-stacks-test-{}", uniq()));
        let st = Stacks::open(&dir).unwrap();
        (dir, st)
    }

    /// A regular-file entry backed by a real object holding `body`.
    fn obj_entry(st: &Stacks, dir: &Path, name: &str, body: &[u8]) -> Entry {
        let p = dir.join(format!("src-{name}"));
        fs::write(&p, body).unwrap();
        let hex = sha256_hex(body);
        st.put_object(&p, &hex, false).unwrap();
        Entry {
            path: format!("/{name}").into_bytes(),
            size: body.len() as u64,
            mode: S_IFREG | 0o644,
            hardlink: false,
            uid: 0,
            gid: 0,
            rdev: 0,
            mtime: (0, 0),
            payload: Some(format!("{}/{}", &hex[..2], &hex[2..]).into_bytes()),
            content: None,
            xattrs: vec![],
        }
    }

    fn layer(st: &Stacks, key: &str, parent: Option<&str>, files: &[Entry]) {
        let mut entries = vec![st.dump(EMPTY_KEY).unwrap().remove(0)];
        entries.extend(files.iter().cloned());
        st.write_layer(
            key,
            parent,
            &entries,
            serde_json::json!({"label": key}),
            (0, 0),
            0.0,
        )
        .unwrap();
    }

    fn age(st: &Stacks, key: &str, secs_ago: i64) {
        let p = cstr(&st.layer_file(key, "json"));
        let t = now_secs() as i64 - secs_ago;
        let ts = [libc::timespec {
            tv_sec: t,
            tv_nsec: 0,
        }; 2];
        unsafe { libc::utimensat(libc::AT_FDCWD, p.as_ptr(), ts.as_ptr(), 0) };
    }

    /// GC evicts a layer before the base it was built on, even when the base is older: the
    /// base is what every project needs again.
    #[test]
    fn gc_evicts_leaves_before_the_base_they_were_built_on() {
        let (dir, st) = test_stacks();
        let shared = obj_entry(&st, &dir, "shared", &[b's'; 4096]);
        let top = obj_entry(&st, &dir, "top", &[b't'; 4096]);
        layer(&st, "base", None, std::slice::from_ref(&shared));
        layer(&st, "child", Some("base"), &[shared, top]);
        age(&st, "base", 1000);
        age(&st, "child", 10);
        let before = st.gc(u64::MAX, 0, true).unwrap()["before_bytes"]
            .as_u64()
            .unwrap();
        // Ask for just under the current size: one eviction is enough.
        let r = st.gc(0, before - 1, false).unwrap();
        let ev: Vec<&str> = r["evicted_layers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["key"].as_str().unwrap())
            .collect();
        assert_eq!(ev, vec!["child"], "{r}");
        assert!(st.has_layer("base"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// An alias of an alias resolves to the real layer, so a step that looks a layer up by
    /// either name finds it in the view's chain.
    #[test]
    fn alias_chains_resolve_to_the_real_layer() {
        let (dir, st) = test_stacks();
        let a = obj_entry(&st, &dir, "a", &[b'a'; 4096]);
        layer(&st, "real", None, &[a]);
        st.alias("one", "real").unwrap();
        st.alias("two", "one").unwrap();
        assert_eq!(st.canonical("two"), "real");
        assert_eq!(
            fs::read_link(st.layer_file("two", "json")).unwrap(),
            PathBuf::from("real.json"),
            "aliases point at the real layer, never at another alias"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A view holds its layer and every layer under it: evicting a base would make the next
    /// install rebuild what the view already contains.
    #[test]
    fn gc_keeps_the_layers_a_view_was_built_on() {
        let (dir, st) = test_stacks();
        let a = obj_entry(&st, &dir, "a", &[b'a'; 4096]);
        let b = obj_entry(&st, &dir, "b", &[b'b'; 4096]);
        layer(&st, "l0", None, std::slice::from_ref(&a));
        layer(&st, "l1", Some("l0"), &[a.clone(), b]);
        layer(&st, "other", None, &[a]);
        st.save_view(&ViewRecord {
            name: "v".into(),
            layer: "l1".into(),
            ..ViewRecord::default()
        })
        .unwrap();
        st.save_view(&ViewRecord {
            name: "w".into(),
            layer: "l1".into(),
            ..ViewRecord::default()
        })
        .unwrap();
        let r = st.gc(0, 0, false).unwrap();
        assert!(st.has_layer("l0") && st.has_layer("l1"), "{r}");
        assert!(!st.has_layer("other"), "{r}");
        let rep = st.report().unwrap();
        let l0 = rep["layers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["key"] == "l0")
            .unwrap()
            .clone();
        let mut by: Vec<String> = serde_json::from_value(l0["protected_by"].clone()).unwrap();
        by.sort();
        assert_eq!(by, vec!["base of view v", "base of view w"]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An alias is not a second layer: it is not counted, not evicted on its own, and goes
    /// with its target.
    #[test]
    fn gc_folds_aliases_into_their_target() {
        let (dir, st) = test_stacks();
        let a = obj_entry(&st, &dir, "a", &[b'a'; 4096]);
        layer(&st, "real", None, &[a]);
        st.alias("other-name", "real").unwrap();
        let rep = st.report().unwrap();
        let keys: Vec<&str> = rep["layers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["key"].as_str().unwrap())
            .collect();
        assert!(
            keys.contains(&"real") && !keys.contains(&"other-name"),
            "{rep}"
        );
        let real = rep["layers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["key"] == "real")
            .unwrap();
        assert_eq!(real["aliases"], serde_json::json!(["other-name"]));
        let r = st.gc(0, 0, false).unwrap();
        assert_eq!(r["evicted_layers"].as_array().unwrap().len(), 1, "{r}");
        assert!(!st.has_layer("real") && !st.has_layer("other-name"));
        assert!(fs::symlink_metadata(st.layer_file("other-name", "json")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// `unique_bytes` is what evicting that layer alone frees: objects shared with another
    /// layer don't count.
    #[test]
    fn report_unique_bytes_excludes_shared_objects() {
        let (dir, st) = test_stacks();
        let shared = obj_entry(&st, &dir, "shared", &[b's'; 8192]);
        let mine = obj_entry(&st, &dir, "mine", &[b'm'; 4096]);
        layer(&st, "one", None, &[shared.clone(), mine]);
        layer(&st, "two", None, &[shared]);
        st.pin("keep", &["two".to_string()]).unwrap();
        let rep = st.report().unwrap();
        let get = |k: &str| {
            rep["layers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|l| l["key"] == k)
                .unwrap()
                .clone()
        };
        let one = get("one");
        let meta = one["meta_bytes"].as_u64().unwrap();
        assert_eq!(one["unique_bytes"].as_u64().unwrap(), meta + 4096, "{one}");
        assert_eq!(get("two")["protected_by"], serde_json::json!(["pin keep"]));
        // Only "one" is reclaimable; evicting it frees exactly its unique bytes.
        assert_eq!(rep["reclaimable_bytes"], one["unique_bytes"], "{rep}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dump_paths_must_be_rooted_and_canonical() {
        for good in [&b"/"[..], b"/a", b"/a/b.c", b"/.stamps/x"] {
            assert!(valid_dump_path(good), "{}", String::from_utf8_lossy(good));
        }
        for bad in [
            &b""[..],
            b"a",
            b"//a",
            b"/a/",
            b"/a/../b",
            b"/./a",
            b"/..",
            b"/a//b",
        ] {
            assert!(!valid_dump_path(bad), "{}", String::from_utf8_lossy(bad));
        }
        let ok = format!("ab/{}", "c".repeat(62));
        assert!(valid_object_ref(ok.as_bytes()));
        for bad in [
            "../etc/shadow",
            "/abs/path",
            &format!("AB/{}", "c".repeat(62)),
            "ab/cd",
        ] {
            assert!(!valid_object_ref(bad.as_bytes()), "{bad}");
        }
    }

    /// A dump that would make checkout or mount reach outside its tree is refused.
    #[test]
    fn parse_dump_refuses_escaping_entries() {
        let line = |path: &str, mode: &str, payload: &str, xattr: &str| {
            format!("{path} 100 {mode} 1 0 0 0 0.0 {payload} - -{xattr}\n")
        };
        let obj = format!("ab/{}", "c".repeat(62));
        let root = line("/", "40755", "-", "");
        assert!(parse_dump((root.clone() + &line("/f", "100644", &obj, "")).as_bytes()).is_ok());
        for bad in [
            line("/../views/x/upper/planted", "100644", &obj, ""),
            line("relative", "100644", &obj, ""),
            line("/f", "100644", "../../views/x/upper/secret", ""),
            line("/f", "@100644", "../outside", ""),
            line("/f", "100644", &obj, " trusted.overlay.redirect=/etc"),
        ] {
            assert!(
                parse_dump((root.clone() + &bad).as_bytes()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn private_paths_match_nested_and_per_directory_entries() {
        let p = Private::new(&[
            "includes".to_string(),
            ".stamps/ext".to_string(),
            ".stamps/rootfs/*".to_string(),
        ]);
        assert!(p.matches(b"includes", true));
        assert!(p.matches(b".stamps/ext", true));
        assert!(!p.matches(b".stamps", true));
        assert!(!p.matches(b".stamps/sdk", true));
        // Every runtime's image-stamp dir, but not the install stamp beside them.
        assert!(p.matches(b".stamps/rootfs/dev", true));
        assert!(!p.matches(b".stamps/rootfs/install.stamp", false));
        assert!(!p.matches(b".stamps/rootfs/dev/image.stamp", false));
        assert!(!p.matches(b"sdk/includes", true));
    }

    /// A walk (what commit harvests) leaves private paths out at any depth, and keeps the
    /// shared files beside them.
    #[test]
    fn walk_skips_nested_private_paths() {
        let dir = std::env::temp_dir().join(format!("avo-walk-{}", uniq()));
        for d in [
            ".stamps/ext/app",
            ".stamps/rootfs/dev",
            ".stamps/sdk/x86_64",
            "includes",
        ] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        for f in [
            ".stamps/ext/app/build.stamp",
            ".stamps/rootfs/dev/image.stamp",
            ".stamps/rootfs/install.stamp",
            ".stamps/sdk/x86_64/install.stamp",
            "includes/x",
        ] {
            fs::write(dir.join(f), b"1").unwrap();
        }
        let p = Private::new(&[
            "includes".into(),
            ".stamps/ext".into(),
            ".stamps/rootfs/*".into(),
        ]);
        let w = walk(&dir, &p, &|_, _, _| Ok((None, None))).unwrap();
        let paths: Vec<String> = w
            .entries
            .iter()
            .map(|e| String::from_utf8_lossy(&e.path).into_owned())
            .collect();
        assert!(
            paths.contains(&"/.stamps/rootfs/install.stamp".to_string()),
            "{paths:?}"
        );
        assert!(paths.contains(&"/.stamps/sdk/x86_64/install.stamp".to_string()));
        for gone in ["/includes", "/.stamps/ext", "/.stamps/rootfs/dev"] {
            assert!(
                !paths.iter().any(|p| p.starts_with(gone)),
                "{gone} in {paths:?}"
            );
        }
        let present = p.present_under(&dir);
        assert_eq!(
            present,
            vec![
                PathBuf::from(".stamps/ext"),
                PathBuf::from(".stamps/rootfs/dev"),
                PathBuf::from("includes"),
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Integration tests: real mounts. They need root, `mkcomposefs`, kernel 6.12+ and a stacks root
    /// directory on a filesystem that can hold an overlay upper (not overlayfs or tmpfs inside
    /// a container): `tests/integration.sh` runs them in the helper image with
    /// AVOCADO_STACKS_IT_DIR set.
    fn it_stacks() -> (PathBuf, Stacks) {
        let base = std::env::var("AVOCADO_STACKS_IT_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .expect("AVOCADO_STACKS_IT_DIR required: run tests/integration.sh");
        let dir = Path::new(&base).join(format!("it-{}", uniq()));
        let st = Stacks::open(&dir).unwrap();
        (dir, st)
    }

    fn it_cleanup(dir: &Path, st: &Stacks) {
        for v in st.views().unwrap() {
            let _ = st.drop_view(&v.name);
        }
        let _ = fs::remove_dir_all(dir);
    }

    fn file_object(st: &Stacks, key: &str, path: &str) -> Option<String> {
        st.dump(key)
            .unwrap()
            .into_iter()
            .find(|e| e.path == path.as_bytes())
            .and_then(|e| e.object().map(String::from))
    }

    #[test]
    #[ignore = "needs root and real mounts: tests/integration.sh"]
    fn it_commit_use_round_trip_and_verify() {
        let (dir, st) = it_stacks();
        let priv_ = vec!["includes".to_string(), ".stamps/ext".to_string()];
        let v = st.mount_view("v", Some(EMPTY_KEY), &priv_).unwrap();
        let m = st.merged(&v);
        fs::create_dir_all(m.join("sdk/bin")).unwrap();
        fs::write(m.join("sdk/bin/tool"), vec![b'x'; 10_000]).unwrap();
        fs::create_dir_all(m.join("includes")).unwrap();
        fs::write(m.join("includes/secret"), b"project only").unwrap();
        fs::create_dir_all(m.join(".stamps/ext/app")).unwrap();
        fs::write(m.join(".stamps/ext/app/build.stamp"), b"1").unwrap();
        let rec = st.commit_view("v", "k1", serde_json::json!({})).unwrap();
        assert_eq!(rec.parent.as_deref(), Some(EMPTY_KEY));
        let paths: Vec<String> = st
            .dump("k1")
            .unwrap()
            .iter()
            .map(|e| String::from_utf8_lossy(&e.path).into_owned())
            .collect();
        assert!(paths.contains(&"/sdk/bin/tool".to_string()), "{paths:?}");
        assert!(!paths
            .iter()
            .any(|p| p.starts_with("/includes") || p.starts_with("/.stamps/ext")));
        // The view is on k1 with its private files still there.
        assert_eq!(
            fs::read(m.join("includes/secret")).unwrap(),
            b"project only"
        );
        assert!(m.join(".stamps/ext/app/build.stamp").exists());
        // Switching layers keeps private paths and drops shared-path edits.
        fs::write(m.join("sdk/bin/scratch"), b"gone after use").unwrap();
        st.use_layer("v", EMPTY_KEY, &[]).unwrap();
        assert!(!m.join("sdk").exists());
        assert!(m.join("includes/secret").exists() && m.join(".stamps/ext/app").exists());
        st.use_layer("v", "k1", &[]).unwrap();
        assert!(!m.join("sdk/bin/scratch").exists());
        assert_eq!(st.ancestors("k1"), vec![EMPTY_KEY.to_string()]);
        let (ok, _, _) = st.verify("k1").unwrap();
        assert!(ok, "verify digest");
        it_cleanup(&dir, &st);
    }

    /// The mode follows `AVOCADO_STACKS_FORCE_LOOP` (tests/integration.sh runs the suite both
    /// ways), and a loop-mounted layer leaves no loop device behind once its view is gone.
    #[test]
    #[ignore = "needs root and real mounts: tests/integration.sh"]
    fn it_mount_mode_and_loop_release() {
        let (dir, st) = it_stacks();
        let v = st.mount_view("v", Some(EMPTY_KEY), &[]).unwrap();
        fs::write(st.merged(&v).join("f"), b"data").unwrap();
        st.commit_view("v", "k", serde_json::json!({})).unwrap();
        let mode = st.last_mode().unwrap();
        if force_loop() {
            assert_eq!(mode, ErofsMode::Loop);
        }
        assert_eq!(fs::read(st.merged(&v).join("f")).unwrap(), b"data");
        st.drop_view("v").unwrap();
        let attached = Command::new("losetup")
            .arg("-j")
            .arg(st.erofs_path("k"))
            .output()
            .unwrap();
        assert!(
            attached.stdout.is_empty(),
            "{mode:?}: loop device left attached: {}",
            String::from_utf8_lossy(&attached.stdout)
        );
        it_cleanup(&dir, &st);
    }

    /// Mounting over what a plain install left: refused unless asked (nothing hidden or deleted
    /// unasked, and `remount` leaves such a view alone); asked, the private paths merge into the
    /// upper file by file and the rest is cleared, not hidden.
    #[test]
    #[ignore = "needs root and real mounts: tests/integration.sh"]
    fn it_adopts_a_plain_install() {
        let (dir, st) = it_stacks();
        let at = dir.join("volume/qemux86-64");
        fs::create_dir_all(at.join("sdk/bin")).unwrap();
        fs::write(at.join("sdk/bin/old"), b"plain sdk").unwrap();
        fs::create_dir_all(at.join("runtimes/dev")).unwrap();
        fs::write(at.join("runtimes/dev/image"), b"built").unwrap();
        let private = vec!["runtimes".to_string()];
        let mount =
            |adopt| st.mount_view_at("v", Some(EMPTY_KEY), &private, Some(&at), None, adopt);
        let e = mount(false).unwrap_err();
        assert!(format!("{e:#}").contains("NEEDS_ADOPT"), "{e:#}");
        assert!(at.join("sdk/bin/old").exists(), "refusing touched nothing");
        mount(true).unwrap();
        assert!(!at.join("sdk").exists(), "plain SDK hidden, not cleared");
        assert_eq!(fs::read(at.join("runtimes/dev/image")).unwrap(), b"built");
        // Outputs only the view has: another runtime's.
        fs::create_dir_all(at.join("runtimes/prod")).unwrap();
        fs::write(at.join("runtimes/prod/image"), b"prod").unwrap();
        st.umount_view("v").unwrap();
        assert_eq!(
            fs::read_dir(&at).unwrap().count(),
            0,
            "left under the mount"
        );
        // A plain run while the view was unmounted rebuilt dev only.
        fs::create_dir_all(at.join("runtimes/dev")).unwrap();
        fs::write(at.join("runtimes/dev/image"), b"rebuilt").unwrap();
        let (mounted, blocked) = st.remount("v").unwrap();
        assert!(
            mounted.is_empty() && blocked == ["v"],
            "{mounted:?} {blocked:?}"
        );
        st.mount_view_at("v", None, &private, Some(&at), None, true)
            .unwrap();
        assert_eq!(fs::read(at.join("runtimes/dev/image")).unwrap(), b"rebuilt");
        assert_eq!(fs::read(at.join("runtimes/prod/image")).unwrap(), b"prod");
        it_cleanup(&dir, &st);
    }

    /// A step that ran without committing marks the view; switching layers clears it.
    #[test]
    #[ignore = "needs root and real mounts: tests/integration.sh"]
    fn it_taint_until_the_next_switch() {
        let (dir, st) = it_stacks();
        st.mount_view("v", Some(EMPTY_KEY), &[]).unwrap();
        st.taint("v").unwrap();
        assert!(st.view("v").unwrap().unwrap().dirty);
        st.use_layer("v", EMPTY_KEY, &[]).unwrap();
        assert!(!st.view("v").unwrap().unwrap().dirty);
        it_cleanup(&dir, &st);
    }

    /// Swapping two equal-size files is a metacopy rename; the committed layer must follow
    /// the view, not the parent's object for each name.
    #[test]
    #[ignore = "needs root and real mounts: tests/integration.sh"]
    fn it_commit_after_an_equal_size_swap_records_the_view() {
        let (dir, st) = it_stacks();
        let v = st.mount_view("v", Some(EMPTY_KEY), &[]).unwrap();
        let m = st.merged(&v);
        fs::write(m.join("a"), vec![b'A'; 4096]).unwrap();
        fs::write(m.join("b"), vec![b'B'; 4096]).unwrap();
        st.commit_view("v", "base", serde_json::json!({})).unwrap();
        fs::rename(m.join("a"), m.join("t")).unwrap();
        fs::rename(m.join("b"), m.join("a")).unwrap();
        fs::rename(m.join("t"), m.join("b")).unwrap();
        assert_eq!(fs::read(m.join("a")).unwrap(), vec![b'B'; 4096]);
        st.commit_view("v", "swapped", serde_json::json!({}))
            .unwrap();
        let hex = |b: u8| {
            let h = sha256_hex(&[b; 4096]);
            format!("{}/{}", &h[..2], &h[2..])
        };
        assert_eq!(file_object(&st, "swapped", "/a"), Some(hex(b'B')));
        assert_eq!(file_object(&st, "swapped", "/b"), Some(hex(b'A')));
        assert_eq!(fs::read(m.join("a")).unwrap(), vec![b'B'; 4096]);
        it_cleanup(&dir, &st);
    }

    /// A commit that fails after the upper was harvested puts the view back on its parent,
    /// mounted, with private paths kept, so the step can simply rerun.
    #[test]
    #[ignore = "needs root and real mounts: tests/integration.sh"]
    fn it_failed_commit_leaves_the_view_on_its_parent() {
        let (dir, st) = it_stacks();
        let v = st
            .mount_view("v", Some(EMPTY_KEY), &["includes".to_string()])
            .unwrap();
        let m = st.merged(&v);
        fs::write(m.join("big"), vec![b'z'; 100_000]).unwrap();
        fs::create_dir_all(m.join("includes")).unwrap();
        fs::write(m.join("includes/keep"), b"k").unwrap();
        // mkcomposefs that always fails, first on PATH.
        let shim = dir.join("shim");
        fs::create_dir_all(&shim).unwrap();
        fs::write(shim.join("mkcomposefs"), "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(
            shim.join("mkcomposefs"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", format!("{}:{path}", shim.display()));
        let r = st.commit_view("v", "never", serde_json::json!({}));
        std::env::set_var("PATH", path);
        assert!(r.is_err());
        assert!(!st.has_layer("never"));
        assert!(is_mounted(&m), "the view must be mounted again");
        assert_eq!(st.view("v").unwrap().unwrap().layer, EMPTY_KEY);
        assert!(!m.join("big").exists());
        assert_eq!(fs::read(m.join("includes/keep")).unwrap(), b"k");
        it_cleanup(&dir, &st);
    }

    /// A layer file or directory moved into a private path leaves an overlay stub in the upper
    /// (metacopy data, a redirect) that resolves against the layer it was made on. A commit or
    /// a switch must carry the private path's content, not the stub, onto the next layer.
    #[test]
    #[ignore = "needs root and real mounts: tests/integration.sh"]
    fn it_a_layer_file_moved_into_a_private_path_keeps_its_content() {
        let (dir, st) = it_stacks();
        let v = st
            .mount_view("v", Some(EMPTY_KEY), &["runtimes".to_string()])
            .unwrap();
        let m = st.merged(&v);
        fs::create_dir_all(m.join("usr/d")).unwrap();
        fs::write(m.join("usr/f"), vec![b'F'; 8192]).unwrap();
        fs::write(m.join("usr/d/g"), vec![b'G'; 8192]).unwrap();
        st.commit_view("v", "base", serde_json::json!({})).unwrap();
        fs::create_dir_all(m.join("runtimes")).unwrap();
        fs::rename(m.join("usr/f"), m.join("runtimes/f")).unwrap();
        fs::rename(m.join("usr/d"), m.join("runtimes/d")).unwrap();
        let check = |when: &str| {
            let has = |p: &str, b: u8| fs::read(m.join(p)).ok() == Some(vec![b; 8192]);
            assert!(has("runtimes/f", b'F'), "runtimes/f {when}");
            assert!(has("runtimes/d/g", b'G'), "runtimes/d/g {when}");
        };
        check("before");
        // The committed layer no longer has usr/f or usr/d.
        st.commit_view("v", "moved", serde_json::json!({})).unwrap();
        check("after the commit");
        fs::write(m.join("usr/h"), vec![b'H'; 8192]).unwrap();
        st.commit_view("v", "with-h", serde_json::json!({}))
            .unwrap();
        fs::rename(m.join("usr/h"), m.join("runtimes/h")).unwrap();
        st.use_layer("v", EMPTY_KEY, &[]).unwrap();
        check("after the switch");
        assert!(fs::read(m.join("runtimes/h")).ok() == Some(vec![b'H'; 8192]));
        it_cleanup(&dir, &st);
    }

    /// A view with a file open cannot be dropped out from under its user: the drop fails and
    /// the view is still recorded and mounted.
    #[test]
    #[ignore = "needs root and real mounts: tests/integration.sh"]
    fn it_drop_refuses_a_busy_view() {
        let (dir, st) = it_stacks();
        let v = st.mount_view("v", Some(EMPTY_KEY), &[]).unwrap();
        let m = st.merged(&v);
        fs::write(m.join("f"), b"x").unwrap();
        let held = File::open(m.join("f")).unwrap();
        assert!(st.drop_view("v").is_err());
        assert!(st.view("v").unwrap().is_some() && is_mounted(&m));
        drop(held);
        st.drop_view("v").unwrap();
        assert!(st.view("v").unwrap().is_none());
        it_cleanup(&dir, &st);
    }

    #[test]
    fn dump_round_trips_escapes() {
        let e = Entry {
            path: b"/a dir/x=y\\-".to_vec(),
            size: 3,
            mode: S_IFREG | 0o644,
            hardlink: false,
            uid: 1,
            gid: 2,
            rdev: 0,
            mtime: (5, 7),
            payload: None,
            content: Some(b"a\nb".to_vec()),
            xattrs: vec![(b"user.k=1".to_vec(), b"v \x00".to_vec())],
        };
        let mut l = e.clone();
        l.path = b"/-".to_vec();
        l.hardlink = true;
        l.content = None;
        l.payload = Some(b"/a dir/x=y\\-".to_vec());
        let d = write_dump(&[e.clone(), l.clone()]);
        assert_eq!(parse_dump(&d).unwrap(), vec![e, l]);
    }
}
