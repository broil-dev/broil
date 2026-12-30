// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{
    paths::Paths,
    step::{Command, Mark, Step, q},
    tools::Tool,
};

pub const ABSENT: u8 = 10;

pub const STAT_FORMAT: &str = "%n|%F|%u|%g|%a|%h|%s|%d|%i";

const STAT_LINE: usize = 160;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FileType {
    Regular,
    Directory,
    Symlink,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stat {
    pub name: String,
    pub kind: FileType,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub links: u64,
    pub size: u64,
    pub device: u64,
    pub inode: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParseError {
    Malformed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FindEntry {
    pub kind: char,
    pub mode: u32,
    pub path: String,
    pub link: String,
}

pub fn mode_text(mode: u32) -> String {
    format!("{mode:04o}")
}

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) => "/",
        Some(i) => &path[..i],
        None => path,
    }
}

fn absence(path: &str) -> Command {
    let path = q(path);
    Command::checked(
        format!("[ -e {path} ] || [ -L {path} ]"),
        ABSENT,
        Mark::None,
    )
}

fn stat_command(paths: &Paths, operands: &[String], code: u8) -> Command {
    let quoted: Vec<String> = operands.iter().map(|o| q(o)).collect();
    Command::checked(
        format!(
            "{} -c '{STAT_FORMAT}' -- {}",
            paths.tool(Tool::Stat),
            quoted.join(" ")
        ),
        code,
        Mark::None,
    )
}

pub fn inspect(paths: &Paths, path: &str) -> Step {
    let target = paths.at(path);
    Step {
        name: "inspect",
        commands: vec![
            absence(&target),
            stat_command(paths, std::slice::from_ref(&target), 11),
        ],
        stdout_bound: target.len() + STAT_LINE,
    }
}

pub fn inspect_components(paths: &Paths, path: &str) -> Step {
    let target = paths.at(path);
    let components = paths.components(path);
    let stdout_bound = components.iter().map(|c| c.len() + STAT_LINE).sum();
    Step {
        name: "inspect-components",
        commands: vec![absence(&target), stat_command(paths, &components, 11)],
        stdout_bound,
    }
}

pub fn read_bounded(paths: &Paths, path: &str, bound: usize) -> Step {
    Step {
        name: "read",
        commands: vec![Command::checked(
            format!(
                "{} -c {} -- {}",
                paths.tool(Tool::Head),
                bound + 1,
                q(&paths.at(path))
            ),
            10,
            Mark::None,
        )],
        stdout_bound: bound + 1,
    }
}

pub fn hash(paths: &Paths, path: &str) -> Step {
    Step {
        name: "hash",
        commands: vec![Command::checked(
            format!("{} < {}", paths.tool(Tool::Sha256sum), q(&paths.at(path))),
            10,
            Mark::None,
        )],
        stdout_bound: 68,
    }
}

fn temporary(dir: &str, nonce: &str) -> String {
    format!("{dir}/.broil-tmp-{nonce}")
}

fn publication(
    paths: &Paths,
    dir: &str,
    tmp: &str,
    name: &str,
    mode: u32,
    first: u8,
) -> Vec<Command> {
    let t = q(tmp);
    vec![
        Command::checked(
            format!("{} {} -- {t}", paths.tool(Tool::Chmod), mode_text(mode)),
            first,
            Mark::None,
        ),
        Command::checked(
            format!("{} root:root -- {t}", paths.tool(Tool::Chown)),
            first + 1,
            Mark::None,
        ),
        Command::checked(
            format!("{} -- {t}", paths.tool(Tool::Sync)),
            first + 2,
            Mark::None,
        ),
        Command::checked(
            format!(
                "{} -T -- {t} {}",
                paths.tool(Tool::Mv),
                q(&format!("{dir}/{name}"))
            ),
            first + 3,
            Mark::Rename,
        ),
        Command::checked(
            format!("{} -- {}", paths.tool(Tool::Sync), q(dir)),
            first + 4,
            Mark::DirSync,
        ),
    ]
}

pub fn write_atomic(paths: &Paths, dir: &str, name: &str, mode: u32, nonce: &str) -> Step {
    let dir = paths.at(dir);
    let tmp = temporary(&dir, nonce);
    let mut commands = vec![
        Command::plain("set -C"),
        Command::checked(
            format!("{} > {}", paths.tool(Tool::Cat), q(&tmp)),
            10,
            Mark::Create,
        ),
    ];
    commands.extend(publication(paths, &dir, &tmp, name, mode, 11));
    Step {
        name: "write",
        commands,
        stdout_bound: 0,
    }
}

pub fn copy_to_temporary(paths: &Paths, source: &str, dir: &str, nonce: &str) -> Step {
    let tmp = temporary(&paths.at(dir), nonce);
    Step {
        name: "copy",
        commands: vec![
            Command::plain("set -C"),
            Command::checked(
                format!(
                    "{} -- {} > {}",
                    paths.tool(Tool::Cat),
                    q(&paths.at(source)),
                    q(&tmp)
                ),
                10,
                Mark::Write,
            ),
        ],
        stdout_bound: 0,
    }
}

pub fn publish_temporary(paths: &Paths, dir: &str, nonce: &str, name: &str, mode: u32) -> Step {
    let dir = paths.at(dir);
    let tmp = temporary(&dir, nonce);
    Step {
        name: "publish",
        commands: publication(paths, &dir, &tmp, name, mode, 10),
        stdout_bound: 0,
    }
}

pub fn create_exclusive_empty(paths: &Paths, path: &str, mode: u32) -> Step {
    let target = paths.at(path);
    let t = q(&target);
    Step {
        name: "create",
        commands: vec![
            Command::plain("set -C"),
            Command::checked(
                format!("{} </dev/null > {t}", paths.tool(Tool::Cat)),
                10,
                Mark::Create,
            ),
            Command::checked(
                format!("{} {} -- {t}", paths.tool(Tool::Chmod), mode_text(mode)),
                11,
                Mark::None,
            ),
            Command::checked(
                format!("{} root:root -- {t}", paths.tool(Tool::Chown)),
                12,
                Mark::None,
            ),
            Command::checked(format!("{} -- {t}", paths.tool(Tool::Sync)), 13, Mark::None),
            Command::checked(
                format!("{} -- {}", paths.tool(Tool::Sync), q(parent(&target))),
                14,
                Mark::DirSync,
            ),
        ],
        stdout_bound: 0,
    }
}

pub fn make_dir(paths: &Paths, dir: &str, mode: u32) -> Step {
    let d = q(&paths.at(dir));
    Step {
        name: "mkdir",
        commands: vec![
            Command::checked(
                format!("{} -m {} -- {d}", paths.tool(Tool::Mkdir), mode_text(mode)),
                10,
                Mark::None,
            ),
            Command::checked(
                format!("{} root:root -- {d}", paths.tool(Tool::Chown)),
                11,
                Mark::None,
            ),
        ],
        stdout_bound: 0,
    }
}

pub fn remove_file(paths: &Paths, path: &str) -> Step {
    Step {
        name: "remove",
        commands: vec![Command::checked(
            format!("{} -f -- {}", paths.tool(Tool::Rm), q(&paths.at(path))),
            10,
            Mark::Removal,
        )],
        stdout_bound: 0,
    }
}

pub fn remove_tree(paths: &Paths, dir: &str) -> Step {
    Step {
        name: "remove-tree",
        commands: vec![Command::checked(
            format!(
                "{} -r --one-file-system -- {}",
                paths.tool(Tool::Rm),
                q(&paths.at(dir))
            ),
            10,
            Mark::Removal,
        )],
        stdout_bound: 0,
    }
}

fn decimal<T: std::str::FromStr>(field: &str) -> Result<T, ParseError> {
    if field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::Malformed);
    }
    field.parse().map_err(|_| ParseError::Malformed)
}

fn octal(field: &str) -> Result<u32, ParseError> {
    if field.is_empty() || !field.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(ParseError::Malformed);
    }
    u32::from_str_radix(field, 8).map_err(|_| ParseError::Malformed)
}

fn lines(stdout: &[u8]) -> Result<Vec<&str>, ParseError> {
    let text = std::str::from_utf8(stdout).map_err(|_| ParseError::Malformed)?;
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let body = text.strip_suffix('\n').ok_or(ParseError::Malformed)?;
    Ok(body.split('\n').collect())
}

pub fn parse_stat(stdout: &[u8], operands: usize) -> Result<Vec<Stat>, ParseError> {
    let lines = lines(stdout)?;
    if lines.len() != operands {
        return Err(ParseError::Malformed);
    }
    lines
        .into_iter()
        .map(|line| {
            let mut fields: Vec<&str> = line.rsplitn(9, '|').collect();
            if fields.len() != 9 {
                return Err(ParseError::Malformed);
            }
            fields.reverse();
            let name = fields[0];
            if name.is_empty() {
                return Err(ParseError::Malformed);
            }
            let kind = match fields[1] {
                "regular file" | "regular empty file" => FileType::Regular,
                "directory" => FileType::Directory,
                "symbolic link" => FileType::Symlink,
                "" => return Err(ParseError::Malformed),
                _ => FileType::Other,
            };
            Ok(Stat {
                name: name.to_owned(),
                kind,
                uid: decimal(fields[2])?,
                gid: decimal(fields[3])?,
                mode: octal(fields[4])?,
                links: decimal(fields[5])?,
                size: decimal(fields[6])?,
                device: decimal(fields[7])?,
                inode: decimal(fields[8])?,
            })
        })
        .collect()
}

pub fn parse_sha256(stdout: &[u8]) -> Result<[u8; 32], ParseError> {
    if stdout.len() != 68 || &stdout[64..] != b"  -\n" {
        return Err(ParseError::Malformed);
    }
    let mut digest = [0u8; 32];
    for (i, pair) in stdout[..64].chunks(2).enumerate() {
        let nibble = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(ParseError::Malformed),
        };
        digest[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(digest)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}

pub fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_find(stdout: &[u8]) -> Result<Vec<FindEntry>, ParseError> {
    lines(stdout)?
        .into_iter()
        .map(|line| {
            let mut chars = line.chars();
            let kind = chars.next().ok_or(ParseError::Malformed)?;
            if !kind.is_ascii_alphabetic() || chars.next() != Some(' ') {
                return Err(ParseError::Malformed);
            }
            let rest = &line[2..];
            let (mode, rest) = rest.split_once(' ').ok_or(ParseError::Malformed)?;
            let (path, link) = rest.rsplit_once(' ').ok_or(ParseError::Malformed)?;
            if path.is_empty() || (kind == 'l') == link.is_empty() {
                return Err(ParseError::Malformed);
            }
            Ok(FindEntry {
                kind,
                mode: octal(mode)?,
                path: path.to_owned(),
                link: link.to_owned(),
            })
        })
        .collect()
}
