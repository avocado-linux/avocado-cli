//! Shell-fragment generator for wrapping a built layer image into a
//! signed `.kab` using the SDK's nativesdk-kabtool.
//!
//! Used by:
//!   * `rootfs image`     — wraps the erofs into a kos.layer.basefs kab
//!   * `initramfs image`  — wraps the cpio into a kos.layer.initramfs kab
//!   * `kernel image`     — wraps the kernel binary into a kos.layer.kernel kab
//!   * `runtime build`    — wraps each role-relevant artifact during a runtime build
//!
//! The fragment expects these env vars to be set at execution time:
//!   * `$<env_var>`        — host path of the layer image to wrap (e.g. `$AVOCADO_ROOTFS_IMAGE`)
//!   * `$KAB_KEYSET_FILE`  — path to the keyset (bind-mounted into the container)
//!   * `$OUTPUT_DIR`       — directory the resulting `.kab` lands in
//!
//! and the image's SBOM at `sbom_path(label)`, below the source directory.
//!
//! It re-exports `$<env_var>` to point at the produced `.kab` so downstream
//! steps in the same script can pick up the wrapped artifact directly.

/// Where this process stages the SBOM of the KAB `label`, below the source
/// directory, which the builds of several boards can share.
pub fn sbom_path(label: &str) -> String {
    format!(".avocado/kab-sbom/{label}.{}.json", std::process::id())
}

/// The kernel has no sysroot of its own to list, so its SBOM is a placeholder.
const KERNEL_SBOM: &str = r#"{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
{"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "$(date -u +%FT%TZ)", "createdBy": ["https://avocadolinux.org/spdx/placeholder/agent"]},
{"type": "Agent", "spdxId": "https://avocadolinux.org/spdx/placeholder/agent", "creationInfo": "_:c", "name": "Avocado Linux"},
{"type": "software_Sbom", "spdxId": "https://avocadolinux.org/spdx/placeholder/kernel", "creationInfo": "_:c", "name": "kernel", "comment": "Placeholder: the contents of the kernel image are not listed yet."}
]}"#;

/// Build a bash fragment that, when sourced, wraps the file at
/// `$<env_var>` into a signed `.kab` using `kabtool` with `image_args`.
///
/// `label` shows up in echo lines and the embedded `descriptor.json`.
/// `source_id_expr` is a bash expression interpolated into the
/// descriptor's `kos.build.source` field — e.g. `"$AVOCADO_RUNTIME_VERSION"`
/// for runtime builds, or just `"standalone-$(date +%s)"` for one-off
/// invocations.
pub fn generate_kab_wrap_script(
    label: &str,
    env_var: &str,
    image_args: &str,
    source_id_expr: &str,
) -> String {
    let add_sbom = if label == "kernel" {
        format!("cat > \"$KAB_TMPDIR/sbom.json\" << SBOMEOF\n{KERNEL_SBOM}\nSBOMEOF")
    } else {
        format!(
            "mv \"/opt/src/{}\" \"$KAB_TMPDIR/sbom.json\"",
            sbom_path(label)
        )
    };
    format!(
        r#"
# --- KAB wrap: {label} ---
if [ -n "${env_var}" ] && [ -f "${env_var}" ]; then
    echo "Wrapping {label} as KAB..."
    KAB_TMPDIR=$(mktemp -d)
    cp "${env_var}" "$KAB_TMPDIR/layer.img"
    cat > "$KAB_TMPDIR/descriptor.json" << DESCEOF
{{"kos":{{"build":{{"source":"{label}-{source_id_expr}"}}}}}}
DESCEOF
    {add_sbom}
    (cd "$KAB_TMPDIR" && zip -Z store tmp.zip layer.img descriptor.json sbom.json)
    KAB_OUTPUT="$OUTPUT_DIR/$(basename "${env_var}").kab"
    rm -f "$KAB_OUTPUT"
    kabtool {image_args} \
        -k "$KAB_KEYSET_FILE" \
        -z "$KAB_TMPDIR/tmp.zip" "$KAB_TMPDIR/output.kab"
    cp "$KAB_TMPDIR/output.kab" "$KAB_OUTPUT"
    rm -rf "$KAB_TMPDIR"
    export {env_var}="$KAB_OUTPUT"
    echo "Wrapped {label} -> $KAB_OUTPUT"
fi
"#
    )
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Runs the wrap script with stubs that make the KAB the zipped files, one
    /// after the other. Like the real one, this `zip` skips a missing file.
    fn wrap(label: &str) -> (bool, Option<String>) {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("img");
        std::fs::write(&image, "x").unwrap();
        let stubs = r#"set -e
zip() { cat "${@:4}" > tmp.zip || :; }
kabtool() { cp "$KAB_TMPDIR/tmp.zip" "$KAB_TMPDIR/output.kab"; }"#;
        let script = generate_kab_wrap_script(label, "IMAGE", "-b", "1");
        let status = std::process::Command::new("bash")
            .args(["-c", &format!("{stubs}\n{script}")])
            .env("IMAGE", &image)
            .env("OUTPUT_DIR", dir.path())
            .env("KAB_KEYSET_FILE", "/dev/null")
            .status()
            .unwrap();
        let kab = std::fs::read_to_string(dir.path().join("img.kab")).ok();
        (status.success(), kab)
    }

    #[test]
    fn the_kernel_gets_a_placeholder_sbom() {
        let (ok, kab) = wrap("kernel");
        assert!(ok);
        let kab = kab.unwrap();
        let sbom = &kab[kab.find(r#"{"@context""#).unwrap()..];
        let sbom: serde_json::Value = serde_json::from_str(sbom).unwrap();
        let comment = sbom["@graph"][2]["comment"].as_str().unwrap();
        assert!(comment.starts_with("Placeholder"), "{comment}");
    }

    #[test]
    fn a_missing_sbom_stops_the_wrap() {
        assert_eq!(wrap("rootfs"), (false, None));
    }
}
