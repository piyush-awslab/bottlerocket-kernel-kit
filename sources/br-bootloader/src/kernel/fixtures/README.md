# Kernel authentication fixtures

These synthetic PE images test authentication and Linux header recognition. They do not contain a working Linux kernel.

`x86_64.efi` and `aarch64.efi` contain the supported Linux architecture headers. `efi-app.efi` has a valid vendor signature and lacks a Linux header. The test requires the loader to reject it.

`x86_64-sha384.efi` and `x86_64-sha512.efi` use SHA384 and SHA512 RSA certificate signatures, respectively, with matching `vendor-sha384.der` and `vendor-sha512.der` roots. Their Authenticode content signatures remain SHA256.

`vendor.der` is the test root. `signer.der` is its direct code-signing leaf. `other.der` is an unrelated root. All certificates are public. Private keys exist only in a temporary directory outside the repository during generation, then the generator removes that directory.

`generate.py` creates the fixtures with OpenSSL and sbsign. It checks each signature with sbverify. Regeneration changes keys, signatures, and certificate dates.

```sh
python3 generate.py
```
