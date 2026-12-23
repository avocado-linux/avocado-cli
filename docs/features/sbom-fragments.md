# SBOM Fragments

`avocado sbom` and `connect upload` build the SBOM from the RPM databases of the root filesystem, each runtime and each extension. Software that an install step copies into an extension tree leaves no RPM database row, so it does not appear unless the extension declares it. An SBOM fragment is a small JSON file that does that.

The SBOM lists what the RPM databases report plus the components that extensions declare in fragments. A component that nobody declares is not listed, so the SBOM does not claim to cover everything an extension ships.

## Where fragments live

An extension's install step writes fragments into `usr/share/avocado/sbom.d` of the extension tree (`$AVOCADO_BUILD_EXT_SYSROOT/usr/share/avocado/sbom.d` in an install script). Every regular file in that directory whose name ends in `.json` is read.

- Only extension trees are read. A fragment in the root filesystem or in a runtime root is ignored.
- A file name may hold only letters, digits, dot, dash and underscore.
- Symbolic links are never followed. A file that is a link, or sits below a link (including the directory itself), is skipped.
- Components appear in the same scope as the extension's RPM packages, in both the runtime-scoped and the per-target scope forms when the scan holds both.

## Format 1

A fragment is a JSON object:

```json
{
  "format": 1,
  "components": [
    {
      "name": "my-library",
      "version": "2.4.1",
      "purl": "pkg:cargo/my-library@2.4.1",
      "license": "MIT",
      "supplier": "Example Corp",
      "homepage": "https://example.com/my-library"
    }
  ]
}
```

| Member | Where | Required | Rule |
|---|---|---|---|
| `format` | fragment | yes | The number `1`. |
| `components` | fragment | yes | An array. It may be empty. |
| `name` | component | yes | A non-empty string. |
| `version` | component | yes | A non-empty string. |
| `purl` | component | yes | A package URL of the form `pkg:<type>/...` whose type is not `rpm`. |
| `license` | component | no | An SPDX license expression. |
| `supplier` | component | no | A string. |
| `homepage` | component | no | A string. |

Members that format 1 does not define, in the fragment or in a component, are ignored without a warning, so a later format can add members without breaking readers of this one.

The package URL must not have type `rpm`. RPM packages come from the RPM databases, and a fragment must not duplicate or impersonate one of them. A component with an `rpm` package URL makes the whole file be skipped.

Components of one scope that share a package URL are reported once, taking the first by file name order and then by array order. Fragment components are not subject to seed subtraction against a dependency extension, so each extension lists the components of its own fragments.

## Limits

- At most 16 files are read per extension, in file name order.
- A file larger than 512 KiB is ignored.
- At most 1,000 components are read per extension. A file whose components would take the extension past that is ignored whole; files after it are still read. A component whose package URL an earlier file already reported does not count again.
- `connect upload` warns when one image's SBOM lists more than 10,000 packages, RPM packages and components together, since an image that large may be rejected when indexed. The upload still goes ahead.

## Why there is no hash member

Format 1 has no hash member, so a fragment component carries no verification value. In the SBOM document each such component carries a comment of the form `declared by SBOM fragment <file>`.

## Declaring that there is nothing to report

An extension that builds content but ships no RPM packages gets a warning (see below). A fragment with an empty `components` array records that the extension has nothing to report and silences the warning:

```json
{"format": 1, "components": []}
```

## Warnings

Warnings never change the document or the exit status, and the scan always completes.

- **A file is refused.** The whole file is skipped and nothing from it is reported. The warning names the scope and the file, and gives the cause: not valid JSON, `format` missing or not 1, a component that breaks the rules above (it names the component index), an `rpm` package URL, a file name with other characters, a file larger than 512 KiB, a file whose components would take the extension past 1,000, a file that is or sits below a symbolic link, or a file beyond the limit of 16 files (it names the first file not read). One bad component in a file refuses all of its components.
- **An extension builds content and reports nothing.** When an extension of the configuration has a compile section or an install script, is part of the scan, and its scope holds no RPM package and no fragment, the warning names the extension and the content and points at `usr/share/avocado/sbom.d`. An extension the scan does not hold is not flagged.

`avocado sbom` prints warnings to stderr as `[WARN]` lines, keeping stdout for the document. `connect upload` prints them above its progress output, and under `--json` it also emits a `warning` event on its event stream, so a consumer that reads only the stream sees them. The per-image documents that `connect upload` sends hold the same fragment components as `avocado sbom` for the same scan.

## Implementation Notes

- **Parser**: [src/commands/sbom/component_files.rs](../../src/commands/sbom/component_files.rs)
- **Empty-scope warning**: [src/commands/sbom/empty_scopes.rs](../../src/commands/sbom/empty_scopes.rs)
- **Directory scan**: [src/utils/sysroot_scan.rs](../../src/utils/sysroot_scan.rs)
