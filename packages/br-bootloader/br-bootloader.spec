%global _cross_first_party 1
# Firmware consumes PE/COFF, which the ELF debug-package and strip steps cannot process.
%global debug_package %{nil}
%global __strip %{_bindir}/true
%if "%{_cross_arch}" == "aarch64"
%global __cargo /usr/libexec/rust-uefi/bin/cargo
%global __rustc /usr/libexec/rust-uefi/bin/rustc
%global __rustdoc /usr/libexec/rust-uefi/bin/rustdoc
%endif
%global __cargo_target %{_cross_arch}-unknown-uefi
%global efidir /boot/efi/EFI/BOOT
%global cross_generate_sbom %{shrink: \
  mkdir -p %{_builddir}/sbom-temp && \
  sbomtool generate \
    --name br-bootloader \
    --out-dir %{_builddir}/sbom-temp \
    --build-dir %{_builddir}/sources \
    --spdx --cyclonedx}

Name: %{_cross_os}br-bootloader
Version: 0.1
Release: 1%{?dist}
Epoch: 1
Summary: Rust UEFI loader for authenticated Bottlerocket slots
License: Apache-2.0 OR MIT
URL: https://github.com/bottlerocket-os/bottlerocket-kernel-kit

Source0: clarify.toml

Provides: %{_cross_os}bootloader(rust-efi)
Requires: %{_cross_os}image-feature(rust-bootloader)
Conflicts: %{_cross_os}image-feature(uki-image)

%description
%{summary}.

%prep
%setup -T -c
%cargo_prep

%build
%cargo_build --manifest-path %{_builddir}/sources/Cargo.toml \
  --config %{_builddir}/sources/.cargo/config.toml \
  -p br-bootloader-efi --features firmware

%install
install -d %{buildroot}%{efidir}
install -p -m 0644 %{__cargo_outdir}/br-bootloader.efi \
  %{buildroot}%{efidir}/brboot%{_cross_efi_arch}.efi

%cross_scan_attribution --clarify %{S:0} \
  cargo --offline --locked %{_builddir}/sources/Cargo.toml

%files
%dir %{efidir}
%{efidir}/brboot%{_cross_efi_arch}.efi
%{_cross_attribution_vendor_dir}
