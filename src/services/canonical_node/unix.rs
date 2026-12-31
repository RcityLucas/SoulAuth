//! The root-owned configuration and key must remain under administrator control.
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path},
};

fn key_allowed(uid: u32, gid: u32, mode: u32, group: Option<u32>) -> bool {
    uid == 0
        && match mode & 0o7777 {
            0o400 | 0o600 => gid == 0 || group == Some(gid),
            0o440 | 0o640 => gid != 0 && group == Some(gid),
            _ => false,
        }
}

pub(super) fn load(path: &Path, credential: bool) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        path.is_absolute() && !path.components().any(|c| matches!(c, Component::ParentDir)),
        "absolute protected canonical file required"
    );
    // Check from the root down, so no untrusted parent can replace a later component.
    let mut dir = std::path::PathBuf::new();
    for part in path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent"))?
        .components()
    {
        dir.push(part);
        let m = std::fs::symlink_metadata(&dir)?;
        anyhow::ensure!(
            m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "untrusted canonical file directory"
        );
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    anyhow::ensure!(
        m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0,
        "canonical file must be root owned and protected"
    );
    if credential {
        let group = match std::env::var("SOULAUTH_CANONICAL_KEY_GID") {
            Ok(value) => Some(value.parse::<u32>()?),
            Err(std::env::VarError::NotPresent) => None,
            Err(e) => return Err(e.into()),
        };
        anyhow::ensure!(
            key_allowed(m.uid(), m.gid(), m.mode(), group),
            "untrusted canonical credential ownership or mode"
        );
    }
    let limit = if credential { 4096 } else { 16384 };
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= limit as usize, "canonical file too large");
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_root_or_dedicated_group_access() {
        for mode in [0o400, 0o600] {
            assert!(key_allowed(0, 0, mode, None));
        }
        for mode in [0o440, 0o640] {
            assert!(key_allowed(0, 123, mode, Some(123)));
            assert!(!key_allowed(0, 123, mode, None));
            assert!(!key_allowed(0, 0, mode, Some(0)));
        }
        for mode in [0o400, 0o600, 0o440, 0o640] {
            assert!(!key_allowed(1000, 123, mode, Some(123)));
            assert!(!key_allowed(0, 124, mode, Some(123)));
        }
        for mode in [0o644, 0o660, 0o666, 0o700, 0o641, 0o4640, 0o000] {
            assert!(!key_allowed(0, 123, mode, Some(123)));
        }
    }
    #[test]
    fn refuses_unprotected_paths_before_reading() {
        assert!(load(Path::new("relative"), true).is_err());
        assert!(load(Path::new("/tmp/../etc/not-a-key"), true).is_err());
        assert!(load(Path::new("/tmp/test-only"), true).is_err());
    }
}
