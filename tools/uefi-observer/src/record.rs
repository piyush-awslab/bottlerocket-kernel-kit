use alloc::format;
use alloc::string::String;
use core::fmt::{self, Write};
use sha2::{Digest, Sha256};

pub struct Records {
    digest: Sha256,
    count: usize,
}

impl Records {
    pub fn new() -> Self {
        Self {
            digest: Sha256::new(),
            count: 0,
        }
    }

    pub fn emit(&mut self, args: fmt::Arguments<'_>) {
        let line = format!("BRPROBE {args}");
        self.digest.update(line.as_bytes());
        self.digest.update(b"\n");
        self.count += 1;
        uefi::println!("{line}");
    }

    pub fn finish(self, complete: bool) {
        uefi::println!(
            "BRPROBE end complete={} records={} sha256={}",
            u8::from(complete),
            self.count,
            hex(&self.digest.finalize())
        );
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut text, "{byte:02x}").expect("formatting into String cannot fail");
    }
    text
}
