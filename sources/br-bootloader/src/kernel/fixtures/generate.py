from pathlib import Path
import os
import struct
import subprocess
import tempfile

fixtures = Path(__file__).resolve().parent
fixtures.mkdir(exist_ok=True)

def command(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

def image(architecture):
    data = bytearray(1536)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 0x84, 0x8664 if architecture == 'x86_64' else 0xaa64, 1, 0, 0, 0, 240, 0x202)
    optional = 0x98
    struct.pack_into('<H', data, optional, 0x20b)
    struct.pack_into('<I', data, optional + 16, 0x1000)
    struct.pack_into('<Q', data, optional + 24, 0x400000 if architecture == 'x86_64' else 0x80000)
    struct.pack_into('<II', data, optional + 32, 4096, 512)
    struct.pack_into('<II', data, optional + 56, 8192, 1024)
    struct.pack_into('<H', data, optional + 68, 10)
    struct.pack_into('<I', data, optional + 108, 16)
    section = optional + 240
    data[section:section + 8] = b'.text\0\0\0'
    struct.pack_into('<IIII', data, section + 8, 512, 4096, 512, 1024)
    struct.pack_into('<I', data, section + 36, 0x60000020)
    if architecture == 'x86_64':
        data[0x1fe:0x200] = b'\x55\xaa'
        data[0x202:0x206] = b'HdrS'
        struct.pack_into('<H', data, 0x206, 0x20f)
        struct.pack_into('<H', data, 0x236, 0x7f)
    else:
        struct.pack_into('<Q', data, 0x10, 8192)
        data[0x38:0x3c] = b'ARM\x64'
    data[1024:1032] = b'fixture\0'
    return data

with tempfile.TemporaryDirectory(prefix='kernel-auth-keys-') as name:
    private = Path(name)
    os.chmod(private, 0o700)
    for root in ['vendor', 'other']:
        command('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '3650', '-subj', f'/CN=Bootloader test {root}', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', str(private / f'{root}.key'), '-out', str(private / f'{root}.pem'))
        command('openssl', 'x509', '-in', str(private / f'{root}.pem'), '-outform', 'DER', '-out', str(fixtures / f'{root}.der'))
    command('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Bootloader test signer', '-keyout', str(private / 'signer.key'), '-out', str(private / 'signer.csr'))
    (private / 'extensions').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n')
    command('openssl', 'x509', '-req', '-in', str(private / 'signer.csr'), '-CA', str(private / 'vendor.pem'), '-CAkey', str(private / 'vendor.key'), '-set_serial', '42', '-days', '3650', '-sha256', '-extfile', str(private / 'extensions'), '-out', str(private / 'signer.pem'))
    command('openssl', 'x509', '-in', str(private / 'signer.pem'), '-outform', 'DER', '-out', str(fixtures / 'signer.der'))
    for architecture in ['x86_64', 'aarch64', 'efi-app']:
        source = private / f'{architecture}.unsigned'
        contents = image('x86_64' if architecture == 'efi-app' else architecture)
        if architecture == 'efi-app':
            contents[0x202:0x206] = b'App!'
        source.write_bytes(contents)
        command('sbsign', '--key', str(private / 'signer.key'), '--cert', str(private / 'signer.pem'), '--output', str(fixtures / f'{architecture}.efi'), str(source))
        command('sbverify', '--cert', str(private / 'signer.pem'), str(fixtures / f'{architecture}.efi'))
    for digest in ['sha384', 'sha512']:
        vendor = private / f'vendor-{digest}.pem'
        signer = private / f'signer-{digest}.pem'
        command('openssl', 'req', '-x509', '-key', str(private / 'vendor.key'), '-' + digest, '-days', '3650', '-subj', '/CN=Bootloader test vendor', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-out', str(vendor))
        command('openssl', 'x509', '-in', str(vendor), '-outform', 'DER', '-out', str(fixtures / f'vendor-{digest}.der'))
        command('openssl', 'x509', '-req', '-in', str(private / 'signer.csr'), '-CA', str(vendor), '-CAkey', str(private / 'vendor.key'), '-set_serial', '42', '-days', '3650', '-' + digest, '-extfile', str(private / 'extensions'), '-out', str(signer))
        command('sbsign', '--key', str(private / 'signer.key'), '--cert', str(signer), '--output', str(fixtures / f'x86_64-{digest}.efi'), str(private / 'x86_64.unsigned'))
        command('sbverify', '--cert', str(signer), str(fixtures / f'x86_64-{digest}.efi'))
print('Generated public parser fixtures and removed temporary private keys.')
