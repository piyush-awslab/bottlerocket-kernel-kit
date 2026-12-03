//! The signed configuration shared by Bottlerocket image tools and firmware.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod lexer;

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use lexer::Line;
use snafu::Snafu;

const MAX_CONFIG_BYTES: usize = 64 * 1024;
const KERNEL_PATH: &str = "($root)/vmlinuz";
const INITRD_PATH: &str = "($private)/bootconfig.data";

/// The supported GRUB document, including every recognized statement.
#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    assignments: Vec<Assignment>,
    entry: MenuEntry,
}

/// A top-level assignment in its original order.
#[derive(Debug, PartialEq, Eq)]
pub struct Assignment {
    name: String,
    value: String,
}

/// The single boot entry emitted by the image builder.
#[derive(Debug, PartialEq, Eq)]
pub struct MenuEntry {
    title: String,
    options: Vec<String>,
    commands: Vec<Command>,
}

/// An explicitly supported command in a signed boot entry.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Linux {
        kernel: String,
        arguments: Vec<String>,
    },
    Initrd {
        path: String,
    },
    Boot,
    Echo {
        arguments: Vec<String>,
    },
    Sleep {
        seconds: u32,
    },
    Reboot,
}

/// A configuration did not match Bottlerocket's boot contract.
#[derive(Debug, Snafu, PartialEq, Eq)]
pub enum Error {
    #[snafu(display("Boot configuration exceeds {MAX_CONFIG_BYTES} bytes"))]
    TooLarge,
    #[snafu(display("Boot configuration is not ASCII text"))]
    Text,
    #[snafu(display("Unsupported boot configuration syntax at line {line}"))]
    Syntax { line: usize },
    #[snafu(display("Unsupported boot configuration variable '{name}'"))]
    Variable { name: String },
    #[snafu(display("Boot configuration requires exactly one Bottlerocket entry"))]
    Entry,
    #[snafu(display("Boot configuration does not contain the required Linux boot policy"))]
    Policy,
}

/// The UUID of the selected installed BOOT partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootUuid([u8; 16]);

impl BootUuid {
    /// Construct a UUID from the GPT's little-endian field representation.
    pub fn from_gpt_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl core::fmt::Display for BootUuid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        )
    }
}

impl Config {
    /// Recognize the complete document without executing GRUB commands.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(Error::TooLarge);
        }
        let text = core::str::from_utf8(bytes).map_err(|_| Error::Text)?;
        if !text.is_ascii() || text.bytes().any(|b| b < 32 && !b"\t\r\n".contains(&b)) {
            return Err(Error::Text);
        }
        let mut lines = lexer::lines(text)?.into_iter();
        let mut assignments = Vec::new();
        let entry_line = loop {
            let line = lines.next().ok_or(Error::Entry)?;
            if line.words.first().map(String::as_str) != Some("set") {
                break line;
            }
            let assignment = Assignment::parse(&line)?;
            if assignments
                .iter()
                .any(|old: &Assignment| old.name == assignment.name)
            {
                return Err(Error::Syntax { line: line.number });
            }
            assignments.push(assignment);
        };
        let entry = MenuEntry::parse(entry_line, &mut lines)?;
        if lines.next().is_some() {
            return Err(Error::Entry);
        }
        let config = Self { assignments, entry };
        config.check_contract()?;
        Ok(config)
    }

    /// Return every top-level assignment in document order.
    pub fn assignments(&self) -> &[Assignment] {
        &self.assignments
    }

    /// Return the one entry accepted by this format.
    pub fn entry(&self) -> &MenuEntry {
        &self.entry
    }

    /// Resolve the signed command line using the installed slot identity.
    pub fn command_line(&self, boot_uuid: BootUuid) -> Result<String, Error> {
        let uuid = boot_uuid.to_string();
        let verity = self
            .assignments
            .iter()
            .find(|assignment| assignment.name == "dm_verity_root")
            .ok_or(Error::Policy)?;
        let verity = expand(&verity.value, &[("boot_uuid", uuid.as_str())])?;
        let mut output = String::from("BOOT_IMAGE=/vmlinuz");
        for command in &self.entry.commands {
            if let Command::Linux { arguments, .. } = command {
                for argument in arguments {
                    output.push(' ');
                    output.push_str(&expand(argument, &[("dm_verity_root", &verity)])?);
                }
            }
        }
        Ok(output)
    }

    /// Whether the signed entry requests the unchanged PRIVATE bootconfig file.
    pub fn uses_bootconfig(&self) -> bool {
        self.entry
            .commands
            .iter()
            .any(|command| matches!(command, Command::Initrd { .. }))
    }

    /// Render the complete recognized document in a stable form.
    pub fn encode(&self) -> String {
        let mut output = String::new();
        for assignment in &self.assignments {
            output.push_str(&format!(
                "set {}=\"{}\"\n",
                assignment.name, assignment.value
            ));
        }
        output.push_str(&format!(
            "\nmenuentry {} {} {{\n",
            self.entry.title,
            self.entry.options.join(" ")
        ));
        for command in &self.entry.commands {
            output.push_str("    ");
            match command {
                Command::Linux { kernel, arguments } => {
                    output.push_str(&format!("linux {kernel} {}", arguments.join(" ")))
                }
                Command::Initrd { path } => output.push_str(&format!("initrd {path}")),
                Command::Boot => output.push_str("boot"),
                Command::Echo { arguments } => {
                    output.push_str(&format!("echo {}", arguments.join(" ")))
                }
                Command::Sleep { seconds } => output.push_str(&format!("sleep {seconds}")),
                Command::Reboot => output.push_str("reboot"),
            }
            output.push('\n');
        }
        output.push_str("}\n");
        output
    }

    fn check_contract(&self) -> Result<(), Error> {
        for (name, value) in [("default", "0"), ("timeout", "0")] {
            if !self
                .assignments
                .iter()
                .any(|a| a.name == name && a.value == value)
            {
                return Err(Error::Policy);
            }
        }
        let mut commands = self.entry.commands.iter();
        let Some(Command::Linux { kernel, arguments }) = commands.next() else {
            return Err(Error::Policy);
        };
        if kernel != KERNEL_PATH
            || arguments.iter().filter(|a| a.as_str() == "--").count() != 1
            || arguments
                .iter()
                .filter(|a| a.as_str() == "root=/dev/dm-0")
                .count()
                != 1
            || arguments
                .iter()
                .filter(|a| a.starts_with("dm-mod.create="))
                .count()
                != 1
        {
            return Err(Error::Policy);
        }
        let mut next = commands.next();
        if let Some(Command::Initrd { path }) = next {
            if path != INITRD_PATH || !arguments.iter().any(|a| a == "bootconfig") {
                return Err(Error::Policy);
            }
            next = commands.next();
        }
        if next != Some(&Command::Boot) {
            return Err(Error::Policy);
        }
        match (
            commands.next(),
            commands.next(),
            commands.next(),
            commands.next(),
        ) {
            (None, None, None, None) => {}
            (
                Some(Command::Echo { arguments }),
                Some(Command::Sleep { seconds: 30 }),
                Some(Command::Reboot),
                None,
            ) if arguments.len() == 1 && arguments[0] == "\"rebooting in 30 seconds...\"" => {}
            _ => return Err(Error::Policy),
        }
        self.command_line(BootUuid([0; 16]))?;
        Ok(())
    }
}

impl Assignment {
    fn parse(line: &Line) -> Result<Self, Error> {
        let [_, assignment] = line.words.as_slice() else {
            return Err(Error::Syntax { line: line.number });
        };
        let (name, raw) = assignment
            .split_once('=')
            .ok_or(Error::Syntax { line: line.number })?;
        let value = unquote(raw).ok_or(Error::Syntax { line: line.number })?;
        match name {
            "superusers" if value.is_empty() => {}
            "check_signatures" if value == "no" => {}
            "default" | "timeout" if value == "0" => {}
            "dm_verity_root" => {}
            _ => {
                return Err(Error::Variable {
                    name: name.to_string(),
                })
            }
        }
        Ok(Self {
            name: name.to_string(),
            value: value.to_string(),
        })
    }

    /// Return the recognized variable name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return its unquoted value before variable expansion.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl MenuEntry {
    fn parse(line: Line, lines: &mut impl Iterator<Item = Line>) -> Result<Self, Error> {
        let [command, title, option, open] = line.words.as_slice() else {
            return Err(Error::Entry);
        };
        if command != "menuentry"
            || unquote(title).is_none()
            || title.contains('$')
            || option != "--unrestricted"
            || open != "{"
        {
            return Err(Error::Entry);
        }
        let mut commands = Vec::new();
        for body in lines {
            if body.words.as_slice() == ["}"] {
                return Ok(Self {
                    title: title.clone(),
                    options: alloc::vec![option.clone()],
                    commands,
                });
            }
            commands.push(Command::parse(body)?);
        }
        Err(Error::Entry)
    }

    /// Return the entry's quoted title.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Return all entry options.
    pub fn options(&self) -> &[String] {
        &self.options
    }

    /// Return all ordered entry commands.
    pub fn commands(&self) -> &[Command] {
        &self.commands
    }
}

impl Command {
    fn parse(line: Line) -> Result<Self, Error> {
        let invalid = || Error::Syntax { line: line.number };
        let mut words = line.words.into_iter();
        let name = words.next().ok_or_else(invalid)?;
        let arguments: Vec<_> = words.collect();
        match (name.as_str(), arguments.as_slice()) {
            ("linux", [kernel, rest @ ..]) if !rest.is_empty() => Ok(Self::Linux {
                kernel: kernel.clone(),
                arguments: rest.to_vec(),
            }),
            ("initrd", [path]) => Ok(Self::Initrd { path: path.clone() }),
            ("boot", []) => Ok(Self::Boot),
            ("echo", [_, ..]) => Ok(Self::Echo { arguments }),
            ("sleep", [seconds]) => Ok(Self::Sleep {
                seconds: seconds.parse().map_err(|_| invalid())?,
            }),
            ("reboot", []) => Ok(Self::Reboot),
            _ => Err(invalid()),
        }
    }
}

fn unquote(value: &str) -> Option<&str> {
    value.strip_prefix('"')?.strip_suffix('"')
}

fn expand(text: &str, variables: &[(&str, &str)]) -> Result<String, Error> {
    let mut rest = text;
    let mut output = String::new();
    while let Some(index) = rest.find('$') {
        let (before, variable) = rest.split_at(index);
        output.push_str(before);
        let variable = variable.strip_prefix('$').ok_or(Error::Policy)?;
        let (name, tail) = if let Some(braced) = variable.strip_prefix('{') {
            braced.split_once('}').ok_or(Error::Policy)?
        } else {
            let length = variable
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            variable.split_at(length)
        };
        let value = variables
            .iter()
            .find(|(key, _)| *key == name)
            .ok_or_else(|| Error::Variable {
                name: name.to_string(),
            })?
            .1;
        output.push_str(value);
        rest = tail;
    }
    output.push_str(rest);
    Ok(output)
}
