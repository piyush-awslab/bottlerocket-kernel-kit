use bottlerocket_boot_policy::{BootUuid, Command, Config};

const CONFIG: &[u8] = include_bytes!("fixtures/grub.cfg");

#[test]
fn resolves_installed_identity_and_preserves_initrd() {
    let config = Config::parse(CONFIG).unwrap();
    let uuid = BootUuid::from_gpt_bytes([
        0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
        0xf0,
    ]);
    let command_line = config.command_line(uuid).unwrap();
    assert!(command_line.starts_with("BOOT_IMAGE=/vmlinuz console=tty0 "));
    assert!(command_line.contains("PARTUUID=12345678-9abc-def0-1234-56789abcdef0/PARTNROFF=1"));
    assert!(command_line.contains("PARTUUID=12345678-9abc-def0-1234-56789abcdef0/PARTNROFF=2"));
    assert!(command_line.contains("dm-mod.create=\"root,,,ro,0 643912 verity "));
    assert!(command_line.contains("\" -- systemd.log_target=journal-or-kmsg"));
    assert!(!command_line.contains('$'));
    assert!(config.uses_bootconfig());
    assert_eq!(
        config.entry().commands()[1],
        Command::Initrd {
            path: "($private)/bootconfig.data".into()
        }
    );
    assert_eq!(Config::parse(config.encode().as_bytes()).unwrap(), config);
}

#[test]
fn refuses_ambiguous_or_executable_configuration() {
    let original = std::str::from_utf8(CONFIG).unwrap();
    for (name, changed) in [
        ("second entry", format!("{original}{original}")),
        ("trailing command", format!("{original}\nreboot\n")),
        (
            "duplicate assignment",
            format!("set default=\"0\"\n{original}"),
        ),
        (
            "second kernel",
            original.replace("   boot\n", "   linux ($root)/vmlinuz other\n   boot\n"),
        ),
        (
            "unknown command",
            original.replace("   boot\n", "   insmod ext2\n   boot\n"),
        ),
        (
            "wrong initrd",
            original.replace(INITRD, "($root)/initramfs"),
        ),
        (
            "wrong kernel",
            original.replace("($root)/vmlinuz", "($root)/grub.efi"),
        ),
        (
            "unknown variable",
            original.replace("$boot_uuid", "$other_uuid"),
        ),
        (
            "command substitution",
            original.replace("$dm_verity_root", "$(reboot)"),
        ),
        (
            "unclosed quote",
            original.replace("set default=\"0\"", "set default=\"0"),
        ),
        ("unknown set", original.replace("set timeout", "set root")),
    ] {
        assert!(Config::parse(changed.as_bytes()).is_err(), "{name}");
    }
}

const INITRD: &str = "($private)/bootconfig.data";

#[test]
fn supports_the_historical_entry_without_external_initrd() {
    let text = std::str::from_utf8(CONFIG)
        .unwrap()
        .replace("       bootconfig \\\n", "")
        .replace("   initrd ($private)/bootconfig.data\n", "");
    let config = Config::parse(text.as_bytes()).unwrap();
    assert!(!config.uses_bootconfig());
}
