//! Stamp input matrix: for every install and build stamp, changing each
//! declared input makes the stamp stale, and nothing else does.
//!
//! The unit tests in `src/utils/stamps.rs` pin individual hashes. This target
//! walks the (stamp, input) pairs as one table so a hash that quietly drops an
//! input fails here under a name that says which pair: the escape pattern is a
//! stamp that reads fresh over a changed input, so the next command skips its
//! work and the user gets the old result with exit 0.
//!
//! Every case, for one stamp kind:
//!
//! 1. write a stamp from the baseline fixture and validate it: Current;
//! 2. change exactly one input, validate: `Stale` (and the hash field the
//!    stamp records for that input is the one that moved);
//! 3. put the input back, validate: Current again;
//!
//! and every "noise" case changes something no stamp of that kind declares (a
//! file outside the declared trees, an mtime-only touch, an unrelated config
//! key) and expects Current.

#![cfg(unix)]

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use avocado_cli::utils::lockfile::{LockedPackage, PackageVersions};
use avocado_cli::utils::stamps::{
    compute_compile_deps_input_hash, compute_ext_build_input_hash, compute_ext_image_input_hash,
    compute_ext_install_input_hash_with_deps, compute_initramfs_input_hash,
    compute_rootfs_input_hash, compute_runtime_build_input_hash,
    compute_runtime_install_input_hash, compute_sdk_compile_input_hash, compute_sdk_input_hash,
    compute_sysroot_image_input_hash, validate_stamp, Stamp, StampInputs, StampOutputs,
    StampRequirement, StampStatus, SysrootStampInputs,
};

const TARGET: &str = "qemux86-64";

const BASE_YAML: &str = r#"
src_dir: .
sdk:
  image: sdk:1
  repo_url: https://feed.example/a
  repo_release: r1
  packages:
    gcc: "*"
  container_args: ["-v", "/a:/b"]
  container:
    network: host
  compile:
    app-compile:
      compile: compile.sh
      packages:
        gcc: "*"
    idle-compile:
      compile: idle.sh
      packages:
        make: "*"
kernel:
  package: kernel
  version: "6.1"
  compile: kc
  install: kernel-install.sh
  metadata: m1
  cmdline: quiet
permissions:
  admin: {mode: "0600"}
source_date_epoch: 1000
connect:
  org: org-1
  server_key: key-1
rootfs:
  packages:
    avocado-pkg-rootfs: "*"
  overlay:
    dir: rootfs-overlay
  post_install: rootfs-post.sh
  permissions:
    root: {mode: "0600"}
  filesystem: erofs
  image:
    type: raw
initramfs:
  packages:
    avocado-pkg-initramfs: "*"
  overlay:
    dir: initramfs-overlay
  post_install: initramfs-post.sh
  permissions:
    root: {mode: "0600"}
  filesystem: erofs
  image:
    type: raw
extensions:
  my-ext:
    version: {file: VERSION.txt, key: v}
    types: [sysext]
    image:
      type: raw
    overlay:
      dir: ext-overlay
    post_build: post.sh
    package_files: [src]
    packages:
      app:
        compile: app-compile
        install: install.sh
    docker_images: [img:1]
    boot_config: [a=b]
    device_tree_overlays:
      - src: dt/x.dtso
  other-ext:
    package_files: [other-src]
    packages:
      oapp:
        compile: app-compile
runtimes:
  rt:
    target: qemux86-64
    targets: [qemux86-64]
    packages:
      avocado-runtime: "*"
      rt-app:
        compile: app-compile
        install: rt-install.sh
    kernel:
      package: kernel
      version: "6.1"
      install: rt-kernel-install.sh
      cmdline: quiet
      cmdline_extra: ro
    var:
      size: 1G
    var_files:
      - source: var.txt
    post_build: rt-post.sh
    signing:
      key: k1
    extensions: [my-ext]
"#;

/// Files the baseline fixture holds, relative to the project root.
const BASE_FILES: &[(&str, &str)] = &[
    ("compile.sh", "make\n"),
    ("idle.sh", "true\n"),
    ("install.sh", "install app\n"),
    ("rt-install.sh", "install rt\n"),
    ("rt-post.sh", "echo rt\n"),
    ("rt-kernel-install.sh", "kinstall\n"),
    ("post.sh", "echo post\n"),
    ("post2.sh", "echo other post\n"),
    ("VERSION.txt", "v: 1.0\n"),
    ("var.txt", "var\n"),
    ("dt/x.dtso", "/dts-v1/;\n"),
    ("src/main.c", "int main() {}\n"),
    ("other-src/o.c", "int o;\n"),
    ("ext-overlay/etc/a.conf", "a\n"),
    ("ext-overlay/etc/sub/b.conf", "b\n"),
    ("ext-overlay2/etc/a.conf", "a\n"),
    ("rootfs-overlay/etc/motd", "hello\n"),
    ("rootfs-overlay/etc/sub/x", "x\n"),
    ("rootfs-post.sh", "echo rootfs\n"),
    ("initramfs-overlay/etc/motd", "hello\n"),
    ("initramfs-overlay/etc/sub/x", "x\n"),
    ("initramfs-post.sh", "echo initramfs\n"),
    ("docs/readme.md", "not an input\n"),
];

/// One mutable copy of everything a stamp hash reads: the config, the files
/// under the project root, and the facts the callers pass in.
struct Fx {
    dir: tempfile::TempDir,
    cfg: serde_yaml::Value,
    // ext install
    dep_state: Vec<(String, String)>,
    resolved_kernel: Option<String>,
    // sdk compile / compile-deps
    env: BTreeMap<String, String>,
    sections: Vec<String>,
    // ext build / image
    sysroot_tree: Option<String>,
    build_content_hash: Option<String>,
    filesystem: Option<String>,
    // sysroot install
    rootfs_pkgs: HashMap<String, serde_yaml::Value>,
    repo_url: Option<String>,
    repo_release: Option<String>,
    feed_projection: Option<String>,
    weak_deps_off: bool,
    dnf_args: Option<Vec<String>>,
    locked: Option<PackageVersions>,
    // sysroot image / runtime build
    install_content_hash: String,
    upstream: BTreeMap<String, String>,
}

impl Fx {
    fn new() -> Self {
        let mut fx = Fx {
            dir: tempfile::tempdir().unwrap(),
            cfg: serde_yaml::Value::Null,
            dep_state: vec![],
            resolved_kernel: None,
            env: BTreeMap::new(),
            sections: vec![],
            sysroot_tree: None,
            build_content_hash: None,
            filesystem: None,
            rootfs_pkgs: HashMap::new(),
            repo_url: None,
            repo_release: None,
            feed_projection: None,
            weak_deps_off: false,
            dnf_args: None,
            locked: None,
            install_content_hash: String::new(),
            upstream: BTreeMap::new(),
        };
        fx.reset();
        fx
    }

    /// Back to the baseline: config, facts, and the file tree (extra files
    /// removed, edited ones rewritten, modes and mtimes fresh).
    fn reset(&mut self) {
        let root = self.dir.path().to_path_buf();
        for entry in std::fs::read_dir(&root).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                std::fs::remove_dir_all(&p).unwrap();
            } else {
                std::fs::remove_file(&p).unwrap();
            }
        }
        for (rel, body) in BASE_FILES {
            self.write(rel, body);
        }
        self.cfg = serde_yaml::from_str(BASE_YAML).unwrap();
        self.dep_state = vec![("a".into(), "fp1".into()), ("b".into(), "fp2".into())];
        self.resolved_kernel = Some("6.1.1".into());
        self.env = BTreeMap::from([("SDK_LOCK".into(), "sha256:aa".into())]);
        self.sections = vec!["app-compile".into()];
        self.sysroot_tree = Some("/opt/_avocado/ext-sysroots/rt".into());
        self.build_content_hash = Some("sha256:build1".into());
        self.filesystem = Some("erofs".into());
        self.rootfs_pkgs = HashMap::from([("avocado-pkg-rootfs".into(), "*".into())]);
        self.repo_url = Some("https://feed.example/a".into());
        self.repo_release = Some("r1".into());
        self.feed_projection = Some("feeds-1".into());
        self.weak_deps_off = false;
        self.dnf_args = Some(vec!["--enablerepo=a".into()]);
        self.locked = Some(PackageVersions::from([(
            "glibc".to_string(),
            LockedPackage::new("2.39"),
        )]));
        self.install_content_hash = "sha256:install1".into();
        self.upstream = BTreeMap::from([("my-ext.image".into(), "sha256:img1".into())]);
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.root().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    fn remove(&self, rel: &str) {
        std::fs::remove_file(self.root().join(rel)).unwrap();
    }

    /// Rewrite a file with its own bytes and push its mtime an hour ahead:
    /// content, path and mode are unchanged.
    fn touch(&self, rel: &str) {
        let p = self.root().join(rel);
        let body = std::fs::read(&p).unwrap();
        std::fs::write(&p, body).unwrap();
        let f = std::fs::File::options().write(true).open(&p).unwrap();
        f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(3600))
            .unwrap();
    }

    /// Set a dotted path in the config to a YAML value, creating parents.
    fn set(&mut self, path: &str, yaml: &str) {
        let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let parts: Vec<&str> = path.split('.').collect();
        let mut node = &mut self.cfg;
        for part in &parts[..parts.len() - 1] {
            let map = node.as_mapping_mut().unwrap();
            node = map
                .entry(serde_yaml::Value::String((*part).to_string()))
                .or_insert_with(|| serde_yaml::Value::Mapping(Default::default()));
        }
        node.as_mapping_mut().unwrap().insert(
            serde_yaml::Value::String(parts[parts.len() - 1].into()),
            value,
        );
    }

    fn del(&mut self, path: &str) {
        let parts: Vec<&str> = path.split('.').collect();
        let mut node = &mut self.cfg;
        for part in &parts[..parts.len() - 1] {
            node = node.get_mut(*part).unwrap();
        }
        let removed = node
            .as_mapping_mut()
            .unwrap()
            .remove(parts[parts.len() - 1]);
        assert!(removed.is_some(), "baseline config has no `{path}`");
    }

    fn runtime(&self) -> serde_yaml::Value {
        self.cfg["runtimes"]["rt"].clone()
    }

    fn ext(&self, name: &str) -> serde_yaml::Value {
        self.cfg["extensions"][name].clone()
    }

    fn sysroot_inputs<'a>(&'a self) -> SysrootStampInputs<'a> {
        SysrootStampInputs {
            image_section: None,
            packages: &self.rootfs_pkgs,
            repo_url: self.repo_url.as_deref(),
            repo_release: self.repo_release.as_deref(),
            disable_weak_dependencies: self.weak_deps_off,
            dnf_args: self.dnf_args.as_deref(),
            locked_packages: self.locked.as_ref(),
            feed_projection: self.feed_projection.as_deref(),
        }
    }
}

/// Which of the two hashes a stamp records an input moves.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Moves {
    Config,
    PackageList,
}

type Mutation = Box<dyn Fn(&mut Fx)>;

struct Case {
    input: String,
    moves: Moves,
    mutate: Mutation,
}

fn case(input: &str, f: impl Fn(&mut Fx) + 'static) -> Case {
    Case {
        input: input.to_string(),
        moves: Moves::Config,
        mutate: Box::new(f),
    }
}

fn pkg_case(input: &str, f: impl Fn(&mut Fx) + 'static) -> Case {
    Case {
        moves: Moves::PackageList,
        ..case(input, f)
    }
}

struct Kind {
    name: &'static str,
    req: StampRequirement,
    make: fn(StampInputs) -> Stamp,
    hash: Box<dyn Fn(&Fx) -> StampInputs>,
    inputs: Vec<Case>,
    noise: Vec<Case>,
}

fn status(kind: &Kind, stamp_json: &str, current: &StampInputs) -> StampStatus {
    validate_stamp(&kind.req, Some(stamp_json), Some(current))
}

/// Run one kind's matrix; every failure names its (stamp, input) pair.
fn run(kind: Kind) {
    let mut failures: Vec<String> = Vec::new();
    let mut fx = Fx::new();
    let baseline = (kind.hash)(&fx);
    let json = (kind.make)(baseline.clone())
        .to_json()
        .expect("stamp serializes");

    // An identical re-save of the inputs is not a change.
    let again = (kind.hash)(&fx);
    if again != baseline || !matches!(status(&kind, &json, &again), StampStatus::Current(_)) {
        failures.push(format!(
            "[{}/baseline] a stamp must validate against its own unchanged inputs",
            kind.name
        ));
    }

    for c in &kind.inputs {
        let label = format!("[{}/{}]", kind.name, c.input);
        fx.reset();
        (c.mutate)(&mut fx);
        let changed = (kind.hash)(&fx);
        match status(&kind, &json, &changed) {
            StampStatus::Stale { reason } => {
                if reason != "config hash mismatch" {
                    failures.push(format!("{label} stale for the wrong reason: {reason}"));
                }
                let config_moved = changed.config_hash != baseline.config_hash;
                let list_moved = changed.package_list_hash != baseline.package_list_hash;
                let expected = match c.moves {
                    Moves::Config => config_moved && !list_moved,
                    Moves::PackageList => list_moved && !config_moved,
                };
                if !expected {
                    failures.push(format!(
                        "[{}/{}] expected only {:?} to move (config moved: {config_moved}, package list moved: {list_moved})",
                        kind.name, c.input, c.moves
                    ));
                }
            }
            other => failures.push(format!(
                "{label} changing this input left the stamp {} (want Stale)",
                variant(&other)
            )),
        }
        fx.reset();
        let restored = (kind.hash)(&fx);
        if restored != baseline
            || !matches!(status(&kind, &json, &restored), StampStatus::Current(_))
        {
            failures.push(format!("{label} restoring the input did not read Current"));
        }
    }

    for c in &kind.noise {
        let label = format!("[{}/unrelated: {}]", kind.name, c.input);
        fx.reset();
        (c.mutate)(&mut fx);
        let changed = (kind.hash)(&fx);
        if !matches!(status(&kind, &json, &changed), StampStatus::Current(_)) {
            failures.push(format!(
                "{label} a change outside the declared inputs made the stamp stale"
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "{} stamp-input failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn variant(s: &StampStatus) -> &'static str {
    match s {
        StampStatus::Current(_) => "Current",
        StampStatus::Stale { .. } => "Stale",
        StampStatus::Missing => "Missing",
        StampStatus::Unreadable { .. } => "Unreadable",
    }
}

fn empty_outputs() -> StampOutputs {
    StampOutputs::default()
}

// ---- stamp kinds ---------------------------------------------------------

#[test]
fn sdk_install_stamp_inputs() {
    run(Kind {
        name: "sdk install",
        req: StampRequirement::sdk_install(),
        make: |i| Stamp::sdk_install(TARGET, i, empty_outputs()),
        hash: Box::new(|fx| compute_sdk_input_hash(&fx.cfg).unwrap()),
        inputs: vec![
            case("sdk.packages: version", |fx| {
                fx.set("sdk.packages.gcc", "\"13\"")
            }),
            case("sdk.packages: added package", |fx| {
                fx.set("sdk.packages.make", "\"*\"")
            }),
            case("sdk.image", |fx| fx.set("sdk.image", "sdk:2")),
            case("sdk.repo_url", |fx| {
                fx.set("sdk.repo_url", "https://feed.example/b")
            }),
            case("sdk.repo_url: removed", |fx| fx.del("sdk.repo_url")),
            case("sdk.repo_release", |fx| fx.set("sdk.repo_release", "r2")),
            case("sdk.container_args", |fx| {
                fx.set("sdk.container_args", "[\"-v\", \"/c:/d\"]")
            }),
            case("sdk.container", |fx| {
                fx.set("sdk.container", "{network: none}")
            }),
            case("src_dir", |fx| fx.set("src_dir", "elsewhere")),
        ],
        noise: vec![
            case("rootfs.packages", |fx| {
                fx.set("rootfs.packages.extra", "\"*\"")
            }),
            case("extensions", |fx| {
                fx.set("extensions.my-ext.types", "[confext]")
            }),
            case("runtimes", |fx| fx.set("runtimes.rt.var", "{size: 2G}")),
            case("sdk.compile section", |fx| {
                fx.set("sdk.compile.app-compile.compile", "other.sh")
            }),
        ],
    });
}

#[test]
fn compile_deps_install_stamp_inputs() {
    run(Kind {
        name: "compile-deps install",
        req: StampRequirement::compile_deps_install(),
        make: |i| Stamp::compile_deps_install(TARGET, i, empty_outputs()),
        hash: Box::new(|fx| compute_compile_deps_input_hash(&fx.cfg, &fx.sections).unwrap()),
        inputs: vec![
            case("active compile sections: one added", |fx| {
                fx.sections.push("idle-compile".into())
            }),
            case("active compile sections: replaced", |fx| {
                fx.sections = vec!["idle-compile".into()]
            }),
            case("active compile sections: emptied", |fx| fx.sections.clear()),
            case("active section packages: version", |fx| {
                fx.set("sdk.compile.app-compile.packages.gcc", "\"13\"")
            }),
            case("active section packages: added", |fx| {
                fx.set("sdk.compile.app-compile.packages.make", "\"*\"")
            }),
        ],
        noise: vec![
            case("inactive section packages", |fx| {
                fx.set("sdk.compile.idle-compile.packages.make", "\"4\"")
            }),
            case("compile script name", |fx| {
                fx.set("sdk.compile.app-compile.compile", "other.sh")
            }),
            case("sdk.packages", |fx| fx.set("sdk.packages.gcc", "\"13\"")),
        ],
    });
}

fn sdk_compile_hash(fx: &Fx) -> StampInputs {
    let exts = [
        ("my-ext".to_string(), fx.ext("my-ext")),
        ("other-ext".to_string(), fx.ext("other-ext")),
    ];
    compute_sdk_compile_input_hash(
        &fx.cfg,
        "app-compile",
        "compile.sh",
        &exts,
        fx.root(),
        &fx.env,
    )
    .unwrap()
}

#[test]
fn sdk_compile_stamp_inputs() {
    run(Kind {
        name: "sdk compile",
        req: StampRequirement::sdk_compile("app-compile"),
        make: |i| Stamp::sdk_compile("app-compile", TARGET, i, empty_outputs()),
        hash: Box::new(sdk_compile_hash),
        inputs: vec![
            case("sdk.compile section: packages", |fx| {
                fx.set("sdk.compile.app-compile.packages.gcc", "\"13\"")
            }),
            case("sdk.compile section: other key", |fx| {
                fx.set("sdk.compile.app-compile.args", "[-O2]")
            }),
            case("compile script: content", |fx| {
                fx.write("compile.sh", "make -j\n")
            }),
            case("compile source: file edited", |fx| {
                fx.write("src/main.c", "int main() { return 1; }\n")
            }),
            case("compile source: file added", |fx| {
                fx.write("src/extra.c", "int extra;\n")
            }),
            case("compile source: file removed", |fx| fx.remove("src/main.c")),
            case("compile source: second extension's tree edited", |fx| {
                fx.write("other-src/o.c", "int o2;\n")
            }),
            case(
                "compile source: second extension's package_files list",
                |fx| fx.set("extensions.other-ext.package_files", "[other-src, src]"),
            ),
            case("compile source: extension source", |fx| {
                fx.set("extensions.my-ext.source", "{type: path, path: .}")
            }),
            case("sdk.image", |fx| fx.set("sdk.image", "sdk:2")),
            case("sdk.repo_url", |fx| {
                fx.set("sdk.repo_url", "https://feed.example/b")
            }),
            case("sdk.repo_release", |fx| fx.set("sdk.repo_release", "r2")),
            case("sdk.container_args", |fx| {
                fx.set("sdk.container_args", "[\"-v\", \"/c:/d\"]")
            }),
            case("environment (lock pins): changed", |fx| {
                fx.env.insert("SDK_LOCK".into(), "sha256:bb".into());
            }),
            case("environment (lock pins): added", |fx| {
                fx.env.insert("TARGET_LOCK".into(), "sha256:cc".into());
            }),
            case("environment (lock pins): removed", |fx| fx.env.clear()),
        ],
        noise: vec![
            case("file outside package_files", |fx| {
                fx.write("docs/readme.md", "edited, still not an input\n")
            }),
            case("new file outside package_files", |fx| {
                fx.write("docs/new.md", "new\n")
            }),
            case("mtime-only touch of a source", |fx| fx.touch("src/main.c")),
            case("mtime-only touch of the compile script", |fx| {
                fx.touch("compile.sh")
            }),
            case("rootfs.packages", |fx| {
                fx.set("rootfs.packages.extra", "\"*\"")
            }),
            case("another section's definition", |fx| {
                fx.set("sdk.compile.idle-compile.compile", "other.sh")
            }),
        ],
    });
}

fn ext_install_hash(fx: &Fx) -> StampInputs {
    compute_ext_install_input_hash_with_deps(
        &fx.cfg,
        "my-ext",
        &fx.dep_state,
        fx.resolved_kernel.as_deref(),
    )
    .unwrap()
}

#[test]
fn ext_install_stamp_inputs() {
    run(Kind {
        name: "ext install",
        req: StampRequirement::ext_install("my-ext"),
        make: |i| Stamp::ext_install("my-ext", TARGET, i, empty_outputs()),
        hash: Box::new(ext_install_hash),
        inputs: vec![
            case("ext packages: added", |fx| {
                fx.set("extensions.my-ext.packages.libfoo", "\"*\"")
            }),
            case("ext packages: version", |fx| {
                fx.set("extensions.my-ext.packages.app.version", "\"2\"")
            }),
            case("ext types", |fx| {
                fx.set("extensions.my-ext.types", "[confext]")
            }),
            case("ext source", |fx| {
                fx.set("extensions.my-ext.source", "{type: path, path: .}")
            }),
            case("ext depends_on", |fx| {
                fx.set("extensions.my-ext.depends_on", "[base]")
            }),
            case("kernel.package", |fx| fx.set("kernel.package", "kernel-rt")),
            case("kernel.version", |fx| fx.set("kernel.version", "\"6.6\"")),
            case("kernel.compile", |fx| fx.set("kernel.compile", "kc2")),
            case("kernel.install", |fx| {
                fx.set("kernel.install", "other-install.sh")
            }),
            case("dependency fingerprint (seeded_from)", |fx| {
                fx.dep_state = vec![("a".into(), "fp9".into()), ("b".into(), "fp2".into())]
            }),
            case("dependency added (seeded_from)", |fx| {
                fx.dep_state.push(("extra".into(), "fp3".into()))
            }),
            case("dependency removed (seeded_from)", |fx| {
                fx.dep_state.clear()
            }),
            case("resolved kernel pin: changed", |fx| {
                fx.resolved_kernel = Some("6.1.2".into())
            }),
            case("resolved kernel pin: cleared", |fx| {
                fx.resolved_kernel = None
            }),
        ],
        noise: vec![
            case("kernel.metadata", |fx| fx.set("kernel.metadata", "m2")),
            case("kernel.cmdline", |fx| fx.set("kernel.cmdline", "debug")),
            case("ext overlay file (build input only)", |fx| {
                fx.write("ext-overlay/etc/a.conf", "changed\n")
            }),
            case("ext post_build (build input only)", |fx| {
                fx.write("post.sh", "echo changed\n")
            }),
            case("another extension's packages", |fx| {
                fx.set("extensions.other-ext.packages.zzz", "\"*\"")
            }),
            case("sdk.image", |fx| fx.set("sdk.image", "sdk:2")),
            case("dependency order in dep_state", |fx| {
                // Same set, different order: sorted before hashing.
                fx.dep_state.reverse();
            }),
        ],
    });
}

fn ext_build_hash(fx: &Fx) -> StampInputs {
    compute_ext_build_input_hash(
        &fx.cfg,
        "my-ext",
        fx.root(),
        Some(TARGET),
        None,
        None,
        fx.sysroot_tree.as_deref(),
    )
    .unwrap()
}

#[test]
fn ext_build_stamp_inputs() {
    let mut inputs = vec![
        case("sysroot tree", |fx| {
            fx.sysroot_tree = Some("/opt/_avocado/ext-sysroots/other".into())
        }),
        case("sysroot tree: absent", |fx| fx.sysroot_tree = None),
        case("ext packages: added", |fx| {
            fx.set("extensions.my-ext.packages.libfoo", "\"*\"")
        }),
        case("package install script: content", |fx| {
            fx.write("install.sh", "install app --changed\n")
        }),
        case("package compile script: content", |fx| {
            fx.write("compile.sh", "make -j\n")
        }),
        case("version: value", |fx| {
            fx.set("extensions.my-ext.version", "\"2.0\"")
        }),
        case("version file: content", |fx| {
            fx.write("VERSION.txt", "v: 2.0\n")
        }),
        case("overlay: dir declaration", |fx| {
            fx.set("extensions.my-ext.overlay.dir", "ext-overlay2")
        }),
        case("overlay: file content", |fx| {
            fx.write("ext-overlay/etc/a.conf", "changed\n")
        }),
        case("overlay: nested file content", |fx| {
            fx.write("ext-overlay/etc/sub/b.conf", "changed\n")
        }),
        case("overlay: file added", |fx| {
            fx.write("ext-overlay/etc/new.conf", "new\n")
        }),
        case("overlay: file removed", |fx| {
            fx.remove("ext-overlay/etc/a.conf")
        }),
        case("overlay: file mode", |fx| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                fx.root().join("ext-overlay/etc/a.conf"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }),
        case("post_build: content", |fx| {
            fx.write("post.sh", "echo changed\n")
        }),
        case("post_build: path", |fx| {
            fx.set("extensions.my-ext.post_build", "post2.sh")
        }),
        case("package_files: file edited", |fx| {
            fx.write("src/main.c", "int main() { return 1; }\n")
        }),
        case("package_files: file added", |fx| {
            fx.write("src/extra.c", "int extra;\n")
        }),
        case("package_files: file removed", |fx| fx.remove("src/main.c")),
        case("package_files: list", |fx| {
            fx.set("extensions.my-ext.package_files", "[src, other-src]")
        }),
    ];
    for (key, yaml) in [
        ("types", "[confext]"),
        ("source", "{type: path, path: .}"),
        ("image", "{type: kab}"),
        ("enable_services", "[a.service]"),
        ("modprobe", "[mod]"),
        ("on_merge", "[cmd]"),
        ("on_unmerge", "[cmd]"),
        ("sysusers", "[u]"),
        ("kernel_modules", "[m]"),
        ("ld_so_conf_d", "[l]"),
        ("scopes", "[system]"),
        ("reload_service_manager", "true"),
        ("users", "{u: {}}"),
        ("groups", "{g: {}}"),
    ] {
        inputs.push(case(&format!("yaml key `{key}`"), move |fx| {
            fx.set(&format!("extensions.my-ext.{key}"), yaml)
        }));
        inputs.push(case(
            &format!("yaml key `target-{TARGET}.{key}`"),
            move |fx| fx.set(&format!("extensions.my-ext.target-{TARGET}.{key}"), yaml),
        ));
    }
    run(Kind {
        name: "ext build",
        req: StampRequirement::ext_build("my-ext"),
        make: |i| Stamp::ext_build("my-ext", TARGET, i, empty_outputs()),
        hash: Box::new(ext_build_hash),
        inputs,
        noise: vec![
            case("var_files (image step only)", |fx| {
                fx.set("extensions.my-ext.var_files", "[a]")
            }),
            case("subvolumes (image step only)", |fx| {
                fx.set("extensions.my-ext.subvolumes", "[s]")
            }),
            case("file outside the overlay", |fx| {
                fx.write("docs/readme.md", "edited\n")
            }),
            case("new file outside the overlay", |fx| {
                fx.write("ext-overlay2/etc/new", "new\n")
            }),
            case("mtime-only touch of an overlay file", |fx| {
                fx.touch("ext-overlay/etc/a.conf")
            }),
            case("mtime-only touch of post_build", |fx| fx.touch("post.sh")),
            case("file outside package_files", |fx| {
                fx.write("other-src/o.c", "edited\n")
            }),
            case("another extension's packages", |fx| {
                fx.set("extensions.other-ext.packages.zzz", "\"*\"")
            }),
            case("kernel", |fx| fx.set("kernel.version", "\"6.6\"")),
            case("runtime block", |fx| {
                fx.set("runtimes.rt.var", "{size: 2G}")
            }),
        ],
    });
}

fn ext_image_hash(fx: &Fx) -> StampInputs {
    compute_ext_image_input_hash(
        &fx.cfg,
        "my-ext",
        fx.filesystem.as_deref(),
        fx.root(),
        Some(TARGET),
        None,
        None,
        fx.build_content_hash.as_deref(),
    )
    .unwrap()
}

#[test]
fn ext_image_stamp_inputs() {
    run(Kind {
        name: "ext image",
        req: StampRequirement::ext_image("my-ext"),
        make: |i| Stamp::ext_image("my-ext", TARGET, i, empty_outputs()),
        hash: Box::new(ext_image_hash),
        inputs: vec![
            case("build content hash (ext build output)", |fx| {
                fx.build_content_hash = Some("sha256:build2".into())
            }),
            case("build content hash: absent", |fx| {
                fx.build_content_hash = None
            }),
            case("filesystem", |fx| fx.filesystem = Some("ext4".into())),
            case("filesystem: absent", |fx| fx.filesystem = None),
            case("version", |fx| {
                fx.set("extensions.my-ext.version", "\"2.0\"")
            }),
            case("types", |fx| fx.set("extensions.my-ext.types", "[confext]")),
            case("image", |fx| {
                fx.set("extensions.my-ext.image.type", "erofs")
            }),
            case("var_files", |fx| {
                fx.set("extensions.my-ext.var_files", "[a]")
            }),
            case("subvolumes", |fx| {
                fx.set("extensions.my-ext.subvolumes", "[s]")
            }),
        ],
        noise: vec![
            case(
                "overlay file (reaches the image through the build digest)",
                |fx| fx.write("ext-overlay/etc/a.conf", "changed\n"),
            ),
            case("post_build content (build digest)", |fx| {
                fx.write("post.sh", "echo changed\n")
            }),
            case("packages (build digest)", |fx| {
                fx.set("extensions.my-ext.packages.libfoo", "\"*\"")
            }),
            case("enable_services (build digest)", |fx| {
                fx.set("extensions.my-ext.enable_services", "[a.service]")
            }),
            case("package_files source (build digest)", |fx| {
                fx.write("src/main.c", "changed\n")
            }),
            case("mtime-only touch of a source", |fx| fx.touch("src/main.c")),
        ],
    });
}

fn sysroot_install_kind(section: &'static str) -> Kind {
    let overlay = format!("{section}-overlay");
    let post = format!("{section}-post.sh");
    let inputs = vec![
        case("effective packages: version", |fx| {
            fx.rootfs_pkgs
                .insert("avocado-pkg-rootfs".into(), "1.0".into());
        }),
        case("effective packages: added", |fx| {
            fx.rootfs_pkgs.insert("extra".into(), "*".into());
        }),
        case("effective packages: removed", |fx| fx.rootfs_pkgs.clear()),
        case("overlay: dir declaration", move |fx| {
            fx.set(&format!("{section}.overlay.dir"), "ext-overlay2")
        }),
        case("overlay: file content", {
            let o = overlay.clone();
            move |fx| fx.write(&format!("{o}/etc/motd"), "changed\n")
        }),
        case("overlay: nested file content", {
            let o = overlay.clone();
            move |fx| fx.write(&format!("{o}/etc/sub/x"), "changed\n")
        }),
        case("overlay: file added", {
            let o = overlay.clone();
            move |fx| fx.write(&format!("{o}/etc/new"), "new\n")
        }),
        case("overlay: file removed", {
            let o = overlay.clone();
            move |fx| fx.remove(&format!("{o}/etc/motd"))
        }),
        case("post_install: content", {
            let p = post.clone();
            move |fx| fx.write(&p, "echo changed\n")
        }),
        case("post_install: path", move |fx| {
            fx.set(&format!("{section}.post_install"), "post2.sh")
        }),
        case("section permissions", move |fx| {
            fx.set(&format!("{section}.permissions.root.mode"), "\"0644\"")
        }),
        case("top-level permissions", |fx| {
            fx.set("permissions.admin.mode", "\"0644\"")
        }),
        case("kernel.package", |fx| fx.set("kernel.package", "kernel-rt")),
        case("kernel.version", |fx| fx.set("kernel.version", "\"6.6\"")),
        case("sdk.repo_url (resolved)", |fx| {
            fx.repo_url = Some("https://feed.example/b".into())
        }),
        case("sdk.repo_release (resolved)", |fx| {
            fx.repo_release = Some("r2".into())
        }),
        case("feed projection", |fx| {
            fx.feed_projection = Some("feeds-2".into())
        }),
        case("sdk.disable_weak_dependencies", |fx| {
            fx.weak_deps_off = true
        }),
        case("sdk.image", |fx| fx.set("sdk.image", "sdk:2")),
        case("dnf args: changed", |fx| {
            fx.dnf_args = Some(vec!["--enablerepo=b".into()])
        }),
        case("dnf args: added", |fx| {
            fx.dnf_args
                .as_mut()
                .unwrap()
                .push("--setopt=x=y".to_string())
        }),
        pkg_case("locked package pin: version", |fx| {
            fx.locked = Some(PackageVersions::from([(
                "glibc".to_string(),
                LockedPackage::new("2.40"),
            )]))
        }),
        pkg_case("locked package pin: added", |fx| {
            fx.locked
                .as_mut()
                .unwrap()
                .insert("zlib".to_string(), LockedPackage::new("1.3"));
        }),
        pkg_case("locked package pin: cleared", |fx| fx.locked = None),
    ];
    let hash: Box<dyn Fn(&Fx) -> StampInputs> = if section == "rootfs" {
        Box::new(|fx| {
            compute_rootfs_input_hash(&fx.cfg, fx.root(), None, &fx.sysroot_inputs()).unwrap()
        })
    } else {
        Box::new(|fx| {
            compute_initramfs_input_hash(&fx.cfg, fx.root(), None, &fx.sysroot_inputs()).unwrap()
        })
    };
    Kind {
        name: if section == "rootfs" {
            "rootfs install"
        } else {
            "initramfs install"
        },
        req: if section == "rootfs" {
            StampRequirement::rootfs_install()
        } else {
            StampRequirement::initramfs_install()
        },
        make: if section == "rootfs" {
            |i| Stamp::rootfs_install(TARGET, i, empty_outputs())
        } else {
            |i| Stamp::initramfs_install(TARGET, i, empty_outputs())
        },
        hash,
        inputs,
        noise: vec![
            case("kernel.metadata", |fx| fx.set("kernel.metadata", "m2")),
            case("kernel.cmdline", |fx| fx.set("kernel.cmdline", "debug")),
            case("file outside the overlay", |fx| {
                fx.write("docs/readme.md", "edited\n")
            }),
            case("mtime-only touch of an overlay file", {
                let o = overlay.clone();
                move |fx| fx.touch(&format!("{o}/etc/motd"))
            }),
            case("mtime-only touch of post_install", {
                let p = post.clone();
                move |fx| fx.touch(&p)
            }),
            case("identical dnf args re-passed", |fx| {
                fx.dnf_args = Some(vec!["--enablerepo=a".into()])
            }),
            case("image filesystem (image step only)", move |fx| {
                fx.set(&format!("{section}.filesystem"), "ext4")
            }),
            case("extensions", |fx| {
                fx.set("extensions.my-ext.types", "[confext]")
            }),
            case("runtimes", |fx| fx.set("runtimes.rt.var", "{size: 2G}")),
        ],
    }
}

#[test]
fn rootfs_install_stamp_inputs() {
    run(sysroot_install_kind("rootfs"));
}

#[test]
fn initramfs_install_stamp_inputs() {
    run(sysroot_install_kind("initramfs"));
}

fn sysroot_image_kind(section: &'static str) -> Kind {
    let post = format!("{section}-post.sh");
    Kind {
        name: if section == "rootfs" {
            "rootfs image"
        } else {
            "initramfs image"
        },
        req: if section == "rootfs" {
            StampRequirement::rootfs_image("rt")
        } else {
            StampRequirement::initramfs_image("rt")
        },
        make: if section == "rootfs" {
            |i| Stamp::rootfs_image("rt", TARGET, i, empty_outputs())
        } else {
            |i| Stamp::initramfs_image("rt", TARGET, i, empty_outputs())
        },
        hash: Box::new(move |fx| {
            compute_sysroot_image_input_hash(
                section,
                &fx.cfg[section],
                &fx.install_content_hash,
                &fx.cfg,
                Some("rt"),
                fx.root(),
            )
            .unwrap()
        }),
        inputs: vec![
            case("install content hash (install output)", |fx| {
                fx.install_content_hash = "sha256:install2".into()
            }),
            case("image section: filesystem", move |fx| {
                fx.set(&format!("{section}.filesystem"), "ext4")
            }),
            case("image section: image args", move |fx| {
                fx.set(&format!("{section}.image.type"), "erofs")
            }),
            case("image section: any other key", move |fx| {
                fx.set(&format!("{section}.future_key"), "1")
            }),
            case("post_install: content", {
                let p = post.clone();
                move |fx| fx.write(&p, "echo changed\n")
            }),
            case("post_install: path", move |fx| {
                fx.set(&format!("{section}.post_install"), "post2.sh")
            }),
            case("top-level permissions", |fx| {
                fx.set("permissions.admin.mode", "\"0644\"")
            }),
            case("source_date_epoch", |fx| {
                fx.set("source_date_epoch", "2000")
            }),
            case("sdk.image", |fx| fx.set("sdk.image", "sdk:2")),
            case("runtime var", |fx| fx.set("runtimes.rt.var.size", "2G")),
            case("runtime version", |fx| {
                fx.set("runtimes.rt.version", "\"2\"")
            }),
            case("runtime rootfs block", |fx| {
                fx.set("runtimes.rt.rootfs", "{permissions: {a: 1}}")
            }),
            case("runtime initramfs block", |fx| {
                fx.set("runtimes.rt.initramfs", "{permissions: {a: 1}}")
            }),
            case("runtime target override: var", |fx| {
                fx.set(&format!("runtimes.rt.target-{TARGET}.var"), "{size: 3G}")
            }),
        ],
        noise: vec![
            case("runtime extensions", |fx| {
                fx.set("runtimes.rt.extensions", "[my-ext, other-ext]")
            }),
            case("runtime packages", |fx| {
                fx.set("runtimes.rt.packages.extra", "\"*\"")
            }),
            case("sdk.packages", |fx| fx.set("sdk.packages.gcc", "\"13\"")),
            case("connect", |fx| fx.set("connect.org", "org-2")),
            case("file outside the declared hooks", |fx| {
                fx.write("docs/readme.md", "edited\n")
            }),
            case("mtime-only touch of post_install", {
                let p = post.clone();
                move |fx| fx.touch(&p)
            }),
        ],
    }
}

#[test]
fn rootfs_image_stamp_inputs() {
    run(sysroot_image_kind("rootfs"));
}

#[test]
fn initramfs_image_stamp_inputs() {
    run(sysroot_image_kind("initramfs"));
}

#[test]
fn runtime_install_stamp_inputs() {
    run(Kind {
        name: "runtime install",
        req: StampRequirement::runtime_install("rt"),
        make: |i| Stamp::runtime_install("rt", TARGET, i, empty_outputs()),
        hash: Box::new(|fx| compute_runtime_install_input_hash(&fx.runtime(), "rt").unwrap()),
        inputs: vec![
            case("runtime packages: added", |fx| {
                fx.set("runtimes.rt.packages.extra", "\"*\"")
            }),
            case("runtime packages: version", |fx| {
                fx.set("runtimes.rt.packages.avocado-runtime", "\"2\"")
            }),
            case("runtime target", |fx| {
                fx.set("runtimes.rt.target", "other-board")
            }),
            case("runtime targets (scope)", |fx| {
                fx.set("runtimes.rt.targets", "[qemux86-64, other-board]")
            }),
        ],
        noise: vec![
            case("runtime kernel", |fx| {
                fx.set("runtimes.rt.kernel.version", "\"6.6\"")
            }),
            case("runtime var", |fx| fx.set("runtimes.rt.var.size", "2G")),
            case("runtime post_build content", |fx| {
                fx.write("rt-post.sh", "echo changed\n")
            }),
            case("runtime signing", |fx| {
                fx.set("runtimes.rt.signing.key", "k2")
            }),
            case("extensions", |fx| {
                fx.set("extensions.my-ext.types", "[confext]")
            }),
        ],
    });
}

fn runtime_build_hash(fx: &Fx) -> StampInputs {
    compute_runtime_build_input_hash(&fx.runtime(), "rt", &fx.cfg, fx.root(), &fx.upstream).unwrap()
}

#[test]
fn runtime_build_stamp_inputs() {
    let mut inputs = vec![
        case("upstream content hash: changed", |fx| {
            fx.upstream
                .insert("my-ext.image".into(), "sha256:img2".into());
        }),
        case("upstream content hash: added", |fx| {
            fx.upstream
                .insert("my-ext.build".into(), "sha256:b1".into());
        }),
        case("upstream content hash: removed", |fx| fx.upstream.clear()),
        case("runtime packages: added", |fx| {
            fx.set("runtimes.rt.packages.extra", "\"*\"")
        }),
        case("runtime package install script: content", |fx| {
            fx.write("rt-install.sh", "install rt --changed\n")
        }),
        case("runtime package compile script: content", |fx| {
            fx.write("compile.sh", "make -j\n")
        }),
        case("runtime target", |fx| {
            fx.set("runtimes.rt.target", "other-board")
        }),
        case("runtime targets (scope)", |fx| {
            fx.set("runtimes.rt.targets", "[qemux86-64, other-board]")
        }),
        case("runtime kernel.version", |fx| {
            fx.set("runtimes.rt.kernel.version", "\"6.6\"")
        }),
        case("runtime kernel.cmdline", |fx| {
            fx.set("runtimes.rt.kernel.cmdline", "debug")
        }),
        case("runtime kernel.cmdline_extra", |fx| {
            fx.set("runtimes.rt.kernel.cmdline_extra", "rw")
        }),
        case("runtime kernel.install: path", |fx| {
            fx.set("runtimes.rt.kernel.install", "post2.sh")
        }),
        case("runtime kernel.install: script content", |fx| {
            fx.write("rt-kernel-install.sh", "kinstall --changed\n")
        }),
        case("runtime var", |fx| fx.set("runtimes.rt.var.size", "2G")),
        case("runtime var_files: declaration", |fx| {
            fx.set("runtimes.rt.var_files", "[{source: var2.txt}]");
            fx.write("var2.txt", "var\n");
        }),
        case("runtime var_files: source content", |fx| {
            fx.write("var.txt", "changed\n")
        }),
        case("runtime post_build: content", |fx| {
            fx.write("rt-post.sh", "echo changed\n")
        }),
        case("runtime post_build: path", |fx| {
            fx.set("runtimes.rt.post_build", "post2.sh")
        }),
        case("runtime signing", |fx| {
            fx.set("runtimes.rt.signing.key", "k2")
        }),
        case("connect.org", |fx| fx.set("connect.org", "org-2")),
        case("connect.server_key", |fx| {
            fx.set("connect.server_key", "key-2")
        }),
        case("ext docker_images", |fx| {
            fx.set("extensions.my-ext.docker_images", "[img:2]")
        }),
        case("ext boot_config", |fx| {
            fx.set("extensions.my-ext.boot_config", "[a=c]")
        }),
        case("ext device_tree_overlays: declaration", |fx| {
            fx.set(
                "extensions.my-ext.device_tree_overlays",
                "[{src: dt/y.dtso}]",
            );
            fx.write("dt/y.dtso", "/dts-v1/;\n");
        }),
        case("ext device_tree_overlays: source content", |fx| {
            fx.write("dt/x.dtso", "/dts-v1/; /* changed */\n")
        }),
        case("permissions", |fx| {
            fx.set("permissions.admin.mode", "\"0644\"")
        }),
    ];
    for section in ["rootfs", "initramfs"] {
        for key in ["filesystem", "image", "permissions"] {
            inputs.push(case(&format!("{section}.{key}"), move |fx| {
                fx.set(&format!("{section}.{key}"), "{changed: true}")
            }));
        }
    }
    run(Kind {
        name: "runtime build",
        req: StampRequirement::runtime_build("rt"),
        make: |i| Stamp::runtime_build("rt", TARGET, i, empty_outputs()),
        hash: Box::new(runtime_build_hash),
        inputs,
        noise: vec![
            case("kernel.metadata", |fx| {
                fx.set("runtimes.rt.kernel.metadata", "m2")
            }),
            case(
                "top-level kernel.cmdline when the runtime names its own",
                |fx| fx.set("kernel.cmdline", "debug"),
            ),
            case("sdk.image", |fx| fx.set("sdk.image", "sdk:2")),
            case(
                "ext overlay file (reaches the build through the digest)",
                |fx| fx.write("ext-overlay/etc/a.conf", "changed\n"),
            ),
            case("file outside every declared path", |fx| {
                fx.write("docs/readme.md", "edited\n")
            }),
            case("mtime-only touch of post_build", |fx| {
                fx.touch("rt-post.sh")
            }),
            case("mtime-only touch of a var_files source", |fx| {
                fx.touch("var.txt")
            }),
            case("mtime-only touch of a device-tree source", |fx| {
                fx.touch("dt/x.dtso")
            }),
        ],
    });
}

/// `KAB_KEYSET_FILE` is the one auth-like file input: a rotated key must
/// re-wrap a kab image. Env is process-global, so every case that sets it
/// lives in this one test; no other case in this target uses a kab image.
#[test]
fn kab_keyset_file_is_an_input_of_the_image_stamps() {
    let mut fx = Fx::new();
    fx.set("extensions.my-ext.image.type", "kab");
    fx.set("rootfs.image.type", "kab");
    fx.write("keys/keyset.pem", "key-1\n");
    let keyset = fx.root().join("keys/keyset.pem");
    std::env::set_var("KAB_KEYSET_FILE", &keyset);

    let hashes = |fx: &Fx| {
        (ext_image_hash(fx), {
            compute_sysroot_image_input_hash(
                "rootfs",
                &fx.cfg["rootfs"],
                &fx.install_content_hash,
                &fx.cfg,
                Some("rt"),
                fx.root(),
            )
            .unwrap()
        })
    };
    let (ext_base, rootfs_base) = hashes(&fx);
    let ext_json = Stamp::ext_image("my-ext", TARGET, ext_base.clone(), empty_outputs())
        .to_json()
        .unwrap();
    let rootfs_json = Stamp::rootfs_image("rt", TARGET, rootfs_base.clone(), empty_outputs())
        .to_json()
        .unwrap();
    let ext_req = StampRequirement::ext_image("my-ext");
    let rootfs_req = StampRequirement::rootfs_image("rt");

    let (e, r) = hashes(&fx);
    assert!(matches!(
        validate_stamp(&ext_req, Some(&ext_json), Some(&e)),
        StampStatus::Current(_)
    ));
    assert!(matches!(
        validate_stamp(&rootfs_req, Some(&rootfs_json), Some(&r)),
        StampStatus::Current(_)
    ));

    // Key rotated in place: new bytes under the same path.
    fx.write("keys/keyset.pem", "key-2\n");
    let (e, r) = hashes(&fx);
    assert!(
        matches!(
            validate_stamp(&ext_req, Some(&ext_json), Some(&e)),
            StampStatus::Stale { .. }
        ),
        "[ext image/KAB_KEYSET_FILE content] a rotated key left the stamp fresh"
    );
    assert!(
        matches!(
            validate_stamp(&rootfs_req, Some(&rootfs_json), Some(&r)),
            StampStatus::Stale { .. }
        ),
        "[rootfs image/KAB_KEYSET_FILE content] a rotated key left the stamp fresh"
    );

    // Restored: fresh again. mtime-only touch: still fresh.
    fx.write("keys/keyset.pem", "key-1\n");
    fx.touch("keys/keyset.pem");
    let (e, r) = hashes(&fx);
    assert!(matches!(
        validate_stamp(&ext_req, Some(&ext_json), Some(&e)),
        StampStatus::Current(_)
    ));
    assert!(matches!(
        validate_stamp(&rootfs_req, Some(&rootfs_json), Some(&r)),
        StampStatus::Current(_)
    ));

    std::env::remove_var("KAB_KEYSET_FILE");
}
