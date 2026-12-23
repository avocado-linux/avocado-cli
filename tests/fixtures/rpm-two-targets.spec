# Source of tests/fixtures/rpm-two-targets.rpm.b64, built with rpm 6.0.1 as:
#   SOURCE_DATE_EPOCH=0 rpmbuild -bb --define "_topdir <dir>" --define "_buildhost fixture" \
#     --define "_build_id_links none" --define "__gpg_reserved_space 0" \
#     --define "build_mtime_policy clamp_to_source_date_epoch" \
#     --define "source_date_epoch_from_changelog 0" rpm-two-targets.spec
# and stored as text with: base64 -w 76 <dir>/RPMS/noarch/acme-ext-1.0.0-r0.noarch.rpm > tests/fixtures/rpm-two-targets.rpm.b64
# (the raw RPM starts with a 0x01 byte, which the public-names push check cannot scan).
# __gpg_reserved_space 0 drops the 4 KiB signature padding; two builds give the same sha256.
Name:           acme-ext
Version:        1.0.0
Release:        r0
Summary:        Fixture extension for publish guard tests
License:        MIT
BuildArch:      noarch
Provides:       avocado-target(qemux86-64)
Provides:       avocado-target(imx93)
AutoReqProv:    no

%description
Fixture.

%files
