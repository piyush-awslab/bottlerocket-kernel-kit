# Bottlerocket Rust bootloader

The Rust loader boots an authenticated Linux kernel from Bottlerocket's existing GPT and ext4 layout.
Firmware starts the signed `br-bootloader-efi` application directly.
The loader implements the boot behavior that Bottlerocket uses from GRUB.
It has no interactive shell, module loader, network stack, or general GRUB interpreter.

## Trust and boot parameters

Image assembly signs the loader with a certificate issued by the firmware db CA.
Two signed PE sections contain the public configuration key and vendor certificate.
The vendor certificate stays outside firmware db.
This prevents firmware from directly trusting vendor-signed kernels that bypass the authenticated boot policy.

The loader verifies the detached OpenPGP signature on `grub/grub.cfg`.
The shared `bottlerocket-boot-policy` crate recognizes the complete supported configuration grammar.
It substitutes the selected installed BOOT partition UUID and preserves `BOOT_IMAGE=/vmlinuz`.
The signed configuration continues to authenticate the dm-verity root digest.

The kernel must be a Linux PE32+ executable for the current architecture.
Its Authenticode signature uses RSA PKCS1 v1.5 with SHA256.
The signer must be a direct code-signing certificate under the embedded vendor root.
RSA keys use 2048 to 4096 bits and exponent 65537.
Certificate signatures support SHA256, SHA384, and SHA512.
ECDSA, intermediate authorities, and multiple Authenticode signers are unsupported.

The verifier checks firmware dbx image hashes, certificates, and certificate TBS hashes.
Malformed or unsupported revocation records stop boot.
Certificate expiry does not depend on the firmware clock.
Revocation still applies when booting an older slot.

The optional PRIVATE `bootconfig.data` file remains an opaque initrd.
The loader passes its bytes through Linux's EFI LoadFile2 interface.
The existing settings API and Twoliter bootconfig crate continue to own its contents.
A missing file permits boot without mutable parameters, matching GRUB.

## Slots and updates

Selection uses the existing GPT priority, retry, and successful-boot attributes.
An attempt consumes a positive retry count before opening its payload.
GPT writes update the backup before the primary.
When only the backup is valid, the loader restores the unchanged primary before consuming a retry.
An attempt with zero retries performs no GPT writes.
An authentication or boot failure reboots after 30 seconds.

The BOOT partition still contains the signed kernel and GRUB configuration.
Installed GRUB loaders can consume new update payloads.
New Rust loaders can consume compatible older payloads.
Ordinary updates leave the ESP unchanged, so they do not replace an installed loader.
Loader trust rotation requires a separate ESP deployment procedure.

## Firmware handoff

`VerifiedKernel` owns the authenticated bytes and both the complete-file and Authenticode digests.
The firmware adapter permits one `LoadImage` operation for that exact buffer and device path.
It temporarily replaces the Security2 authentication callback and restores the original callback before `StartImage`.
All other image requests retain the original policy.

UEFI does not specify callback replacement as an extension interface.
This handoff therefore requires qualification on each firmware platform.
When TCG2 is present, the adapter requires an untruncated SHA256 event log, replays PCR4 against the live TPM, and records exactly one kernel image event.
It refuses unexpected kernel measurements.

## Source checks

Run these commands from `sources` inside the companion SDK.

```sh
cargo test -p bottlerocket-boot-policy -p br-bootloader --locked
cargo clippy -p bottlerocket-boot-policy -p br-bootloader --all-targets --locked -- -D warnings
cargo build -p br-bootloader-efi --features firmware --release --target x86_64-unknown-uefi
RUSTC=/usr/libexec/rust-uefi/bin/rustc \
RUSTDOC=/usr/libexec/rust-uefi/bin/rustdoc \
    /usr/libexec/rust-uefi/bin/cargo build -p br-bootloader-efi \
    --features firmware --release --target aarch64-unknown-uefi
```

The ARM firmware RPM selects the SDK's complete, pinned upstream Rust 1.98
toolchain under `/usr/libexec/rust-uefi`.
The x86 firmware RPM and Linux packages use the SDK's default compiler.
The kernel kit therefore requires the companion SDK change before enabling
the ARM loader.
The default compiler's ARM EFI application links successfully, but that check
does not establish boot compatibility.
The same loader source built with Rust 1.98 boots the tested EC2 ARM families.
The tested Rust 1.99 builds stall before kernel handoff.
The compiler-level cause remains unproven.

The library tests cover slot selection, interrupted GPT writes, configuration grammar, OpenPGP authentication, Authenticode verification, and revocation.
Public signed fixtures include both PE machine types and invalid signing chains.
Source checks do not establish firmware compatibility or in-place update behavior.
Those checks require built images and actual boot, settings, refusal, update, downgrade, and recovery tests.

## Image checks

`tools/test-rust-bootloader` boots disposable copies of an assembled x86_64 image.
It requires Python 3.11 or later, QEMU, swtpm, e2fsprogs, gdisk, and sbsigntools.
Use Secure Boot OVMF code and two matching variable stores: one containing the image's firmware db certificate and one containing an unrelated certificate.
Both stores must have Secure Boot enabled and setup mode disabled.

Run this command from the repository root.
The output directory must be new and its path must contain no whitespace.

```sh
tools/test-rust-bootloader \
    --image /path/to/os.raw \
    --data /path/to/data.raw \
    --firmware /path/to/OVMF_CODE.secboot.fd \
    --vars /path/to/trusted-vars.fd \
    --wrong-vars /path/to/unrelated-vars.fd \
    --output /path/to/results
```

The runner checks trusted boot, firmware rejection of an untrusted loader, rejection of modified or unsigned kernels, rejection of modified configuration and signatures, a missing optional bootconfig file, retry exhaustion followed by booting the other slot, and legacy BIOS boot.
Successful UEFI cases require Secure Boot and the loader's verified single kernel measurement.
Each case records input hashes, the QEMU command, serial output, and a result.
The retry case reuses the disk changed by the failed first boot.

This runner establishes boot behavior on the selected OVMF version.
It does not test settings API changes, dm-verity failure recovery, the updater, or another firmware platform.
Run those tests separately against the same packaged image.
