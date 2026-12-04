// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::admit::{Identity, LIGHTDM_BINDS};
use super::LightDmMounts;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _};
use std::mem::{size_of, MaybeUninit};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

const MAX_MOUNTINFO: u64 = 1024 * 1024;

/// Observe only the packaged PAM binds and their descendants.
pub(super) fn check_mounts(pid: u32) -> io::Result<LightDmMounts> {
    let process = open_directory(&format!("/proc/{pid}"), libc::O_NOFOLLOW)?;
    let proc_dir = format!("/proc/self/fd/{}", process.as_raw_fd());
    let process_root = format!("{proc_dir}/root");
    let target = open_directory(&process_root, 0)?;
    let host = open_directory("/", 0)?;
    let mut identities = Vec::with_capacity(LIGHTDM_BINDS.len());
    let mut mounted = Vec::with_capacity(LIGHTDM_BINDS.len());
    for (source, destination, optional) in LIGHTDM_BINDS {
        let parent = Path::new(destination)
            .parent()
            .and_then(Path::to_str)
            .expect("LightDM bind destinations have fixed absolute parents");
        let source_dir = match beneath(&host, source) {
            Ok(dir) => dir,
            Err(error) if optional && error.kind() == io::ErrorKind::NotFound => {
                if optional_destination_is_empty(&target, destination, parent)? {
                    continue;
                }
                return Err(unexpected_mount(destination));
            }
            Err(error) => return Err(error),
        };
        let destination_dir = beneath(&target, destination)?;
        let parent = beneath(&target, parent)?;
        let source_id = trusted_identity(&source_dir)?;
        let destination_mount = mount_id(&destination_dir)?;
        if source_id != trusted_identity(&destination_dir)?
            || destination_mount == mount_id(&parent)?
        {
            return Err(unexpected_mount(destination));
        }
        identities.push((source_id, destination_mount));
        mounted.push(destination_dir);
    }
    let mut table = Vec::new();
    File::open(format!("{proc_dir}/mountinfo"))?
        .take(MAX_MOUNTINFO + 1)
        .read_to_end(&mut table)?;
    check_mount_table(&table, &identities)?;
    // Holding the destination descriptors prevents mount ID reuse while
    // checking their entries and descendants in the namespace's table.
    drop(mounted);
    // The pinned proc directory cannot resolve through a reused PID.
    // Its root link ceases to resolve when the main process exits.
    if trusted_identity(&target)? != trusted_identity(&open_directory(&process_root, 0)?)? {
        return Err(io::Error::other("LightDM's process root changed"));
    }
    Ok(identities)
}

fn optional_destination_is_empty(target: &File, path: &str, parent: &str) -> io::Result<bool> {
    let directory = match beneath(target, path) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error),
    };
    trusted_identity(&directory)?;
    Ok(
        mount_id(&directory)? == mount_id(&beneath(target, parent)?)?
            && std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))?
                .next()
                .is_none(),
    )
}

fn check_mount_table(table: &[u8], binds: &LightDmMounts) -> io::Result<()> {
    if table.len() as u64 > MAX_MOUNTINFO {
        return Err(io::Error::other(
            "LightDM's mount table exceeds the read limit",
        ));
    }
    let mut seen = [false; LIGHTDM_BINDS.len()];
    for line in table
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let mut fields = line.split(|byte| *byte == b' ');
        let mut next_id = || -> io::Result<u64> {
            fields
                .next()
                .and_then(|bytes| std::str::from_utf8(bytes).ok()?.parse().ok())
                .ok_or_else(|| io::Error::other("invalid LightDM mount table"))
        };
        let id = next_id()?;
        let parent = next_id()?;
        // Field six is per-mount; the later superblock flags can differ.
        let options = fields.nth(3);
        for (index, &(_, bind)) in binds.iter().enumerate() {
            if parent == bind {
                return Err(io::Error::other(
                    "an unexpected mount covers part of LightDM's private PAM mounts",
                ));
            }
            if id == bind {
                if std::mem::replace(&mut seen[index], true) {
                    return Err(io::Error::other("a LightDM PAM mount appears twice"));
                }
                if !options.is_some_and(|options| {
                    options
                        .split(|byte| *byte == b',')
                        .any(|option| option == b"ro")
                }) {
                    return Err(io::Error::other("a LightDM PAM mount is not read-only"));
                }
            }
        }
    }
    if seen[..binds.len()].contains(&false) {
        return Err(io::Error::other(
            "a LightDM PAM mount is missing from the process mount table",
        ));
    }
    Ok(())
}

fn unexpected_mount(destination: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{destination} is not the expected read-only bind"),
    )
}

fn open_directory(path: &str, flags: libc::c_int) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | flags)
        .open(path)
}

fn beneath(root: &File, path: &str) -> io::Result<File> {
    let path = CString::new(path.trim_start_matches('/')).map_err(io::Error::other)?;
    // SAFETY: open_how has three integer fields; zero is valid for all.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: the directory descriptor and both input pointers are live.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &raw const how,
            size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat2 returned a newly owned file descriptor.
    Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
}

fn trusted_identity(dir: &File) -> io::Result<Identity> {
    let meta = dir.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a root-owned directory writable only by root",
        ));
    }
    Ok((meta.dev(), meta.ino()))
}

fn mount_id(dir: &File) -> io::Result<u64> {
    let mut stat = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: the descriptor is live and stat points to writable storage.
    let result = unsafe {
        libc::statx(
            dir.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            stat.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful statx initialized stat.
    let stat = unsafe { stat.assume_init() };
    if stat.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(io::Error::other("the kernel did not report a mount ID"));
    }
    Ok(stat.stx_mnt_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_table_requires_read_only_mount_options() {
        let binds = vec![((1, 2), 42)];
        let read_only_bind = b"42 1 1:1 / /etc/pam.d ro,nosuid - tmpfs tmpfs rw\n";
        let read_only_filesystem = b"42 1 1:1 / /etc/pam.d rw,nosuid - tmpfs tmpfs ro\n";
        assert!(check_mount_table(read_only_bind, &binds).is_ok());
        assert!(check_mount_table(read_only_filesystem, &binds).is_err());
    }

    #[test]
    fn mount_table_refuses_shadowed_or_unidentified_pam_binds() {
        let binds = vec![((1, 2), 42), ((1, 3), 43)];
        let valid = b"42 1 1:1 / /etc/pam.d ro - tmpfs tmpfs rw\n\
                      43 1 1:1 / /run/irlume-lightdm ro - tmpfs tmpfs rw\n\
                      44 1 1:1 / /run/irlume-lightdm-source/here\\040there rw - tmpfs tmpfs rw\n";
        assert!(check_mount_table(valid, &binds).is_ok());
        for covered in [42, 43] {
            let mut table = valid.to_vec();
            table.extend_from_slice(
                format!("45 {covered} 1:1 / /etc/pam.d/file\\040name ro - tmpfs tmpfs rw\n")
                    .as_bytes(),
            );
            assert!(check_mount_table(&table, &binds)
                .unwrap_err()
                .to_string()
                .contains("unexpected mount"));
        }
        let only_first = valid.split(|byte| *byte == b'\n').next().unwrap();
        for wrong in [
            only_first,
            &valid.repeat(2),
            &vec![b' '; MAX_MOUNTINFO as usize + 1],
        ] {
            assert!(check_mount_table(wrong, &binds).is_err());
        }
    }
}
