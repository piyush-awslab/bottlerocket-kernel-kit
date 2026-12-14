# Firmware image authorization observer

This test application records firmware state and the result of loading one
identified EFI image. It never starts that image. It unloads any returned
image handle, including a handle returned with `SECURITY_VIOLATION`.

The application requires Secure Boot enabled and setup mode disabled.
It reads the target from `\EFI\TEST\target.efi` on its own filesystem.
`PROBE_TARGET_SHA256` binds the build to the target's complete SHA256.
`PROBE_EXPERIMENT` identifies the experiment in the output.

The standalone workspace has a host-testable library and an optional
`firmware` executable. The qualified ARM build used Rust 1.98.0.
Its build command has this form:

```sh
PROBE_EXPERIMENT=policy-pair \
PROBE_TARGET_SHA256="$TARGET_SHA256" \
cargo +1.98.0 build --locked --release --features firmware \
	--target aarch64-unknown-uefi
```

The observer itself needs a signature trusted by both test environments.
An authorization comparison uses identical observer and target bytes,
identical PK, KEK, and dbx, and two db values that differ only in whether
they trust the target's signer. Each environment must still trust the
observer's signer.

`BRPROBE` records contain variable attributes, lengths, hashes, selected
variable bytes, the target identity, and raw load and unload statuses.
The terminal record binds preceding records with a count and digest.
A complete observation is not an authorization verdict. The expected
load result and the paired environment identities determine that verdict.
The application waits 180 seconds after the terminal record, then powers
off so a console collector has time to retain the output.

The capability records describe installed Debug Support protocols and,
on ARM, the stack allocation HOB and the sampled stack pointer. The HOB
describes a producer allocation. It does not measure maximum stack use or
establish a stack-overflow diagnosis.

The native qualification used an M6g instance. The trusted target loaded
successfully. Removing its signing certificate from db returned
`SECURITY_VIOLATION`, and the returned handle was unloaded successfully.
This establishes application-origin `LoadImage` behavior. It does not
replace a firmware boot-manager test or a missing original console record.
