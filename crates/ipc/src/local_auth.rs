//! Kernel-verified local control and data channel identity.
use std::io;
#[cfg(unix)]
pub use unix_impl::{ensure_cloexec, peer_identity, random_credential, unix_peer_identity};
#[cfg(not(unix))]
pub use unsupported_impl::random_credential;

/// Kernel-observed peer identity on a local IPC stream.
/// `instance_token` distinguishes process instances across PID reuse when the
/// OS provides it (macOS `LOCAL_PEERTOKEN`, Linux `/proc` starttime + exe dev/ino).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<u32>,
    pub instance_token: Option<[u8; 32]>,
}

/// Verify that `actual` matches `expected`.
/// Never falls back to PID-only matching when either side carries an instance token.
pub fn verify_peer_identity(expected: &PeerIdentity, actual: &PeerIdentity) -> bool {
    if expected.uid != actual.uid || expected.gid != actual.gid {
        return false;
    }
    if let Some(expected_pid) = expected.pid
        && actual.pid != Some(expected_pid)
    {
        return false;
    }
    expected.instance_token == actual.instance_token
}

#[cfg(not(unix))]
mod unsupported_impl {
    use super::*;

    pub fn random_credential() -> io::Result<String> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "local credential generation is not implemented on this platform",
        ))
    }
}
#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::fd::{AsFd, AsRawFd};
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::net::UnixStream;
    const HEX: &[u8; 16] = b"0123456789abcdef";

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    fn unsupported(msg: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, msg)
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    pub fn random_credential() -> io::Result<String> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open("/dev/urandom")?;
        let mut bytes = [0u8; 32];
        file.read_exact(&mut bytes)?;
        Ok(hex_encode(&bytes))
    }

    /// Ensure `FD_CLOEXEC` is set on an existing Unix file descriptor.
    pub fn ensure_cloexec(fd: &impl AsFd) -> io::Result<()> {
        let raw = fd.as_fd().as_raw_fd();
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::FD_CLOEXEC == 0 {
            let rc = unsafe { libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Query the kernel-verified peer identity of a connected Unix stream socket.
    pub fn unix_peer_identity(stream: &UnixStream) -> io::Result<PeerIdentity> {
        peer_identity(stream)
    }

    /// Query the kernel-verified peer identity of any connected Unix stream fd.
    pub fn peer_identity(fd: &impl AsFd) -> io::Result<PeerIdentity> {
        platform_peer_identity(fd.as_fd().as_raw_fd())
    }

    #[cfg(target_os = "macos")]
    fn platform_peer_identity(raw_fd: libc::c_int) -> io::Result<PeerIdentity> {
        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 0x002;
        const LOCAL_PEERTOKEN: libc::c_int = 0x006;

        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        if unsafe { libc::getpeereid(raw_fd, &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut peer_pid: libc::pid_t = 0;
        let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let pid = if unsafe {
            libc::getsockopt(
                raw_fd,
                SOL_LOCAL,
                LOCAL_PEERPID,
                std::ptr::addr_of_mut!(peer_pid).cast(),
                &mut pid_len,
            )
        } == 0
            && pid_len == std::mem::size_of::<libc::pid_t>() as libc::socklen_t
            && peer_pid > 0
        {
            Some(peer_pid as u32)
        } else {
            None
        };

        // macOS `audit_token_t` is 8 x u32 words (32 bytes) and includes `pidversion`
        // (word 7), which distinguishes a process instance across PID reuse.
        let mut raw_token = [0u32; 8];
        let mut token_len = std::mem::size_of_val(&raw_token) as libc::socklen_t;
        let instance_token = if unsafe {
            libc::getsockopt(
                raw_fd,
                SOL_LOCAL,
                LOCAL_PEERTOKEN,
                raw_token.as_mut_ptr().cast(),
                &mut token_len,
            )
        } == 0
            && token_len == std::mem::size_of_val(&raw_token) as libc::socklen_t
            && raw_token[1] == uid
            && raw_token[2] == gid
            && pid.is_none_or(|p| raw_token[5] == p)
        {
            let mut out = [0u8; 32];
            for (i, word) in raw_token.iter().enumerate() {
                out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
            }
            Some(out)
        } else {
            None
        };

        Ok(PeerIdentity {
            uid,
            gid,
            pid,
            instance_token,
        })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn parse_proc_stat_starttime(content: &str, expected_pid: u32) -> Option<u64> {
        let trimmed = content.trim();
        let (pid_str, rest) = trimmed.split_once(' ')?;
        if pid_str.parse::<u32>().ok()? != expected_pid {
            return None;
        }
        // Field 2 is `(comm)` and may contain spaces or `)`; anchor on the last `)`.
        let after_comm = rest.rfind(')')?.checked_add(1).map(|i| &rest[i..])?;
        // After `)`, index 0 is field 3 (state), so index 19 is field 22 (starttime).
        after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn platform_peer_identity(raw_fd: libc::c_int) -> io::Result<PeerIdentity> {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                std::ptr::addr_of_mut!(cred).cast(),
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if len != std::mem::size_of::<libc::ucred>() as libc::socklen_t {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected SO_PEERCRED length",
            ));
        }

        let pid = (cred.pid > 0).then_some(cred.pid as u32);
        let instance_token = if let Some(p) = pid {
            let stat_path = format!("/proc/{p}/stat");
            let exe_path = format!("/proc/{p}/exe");
            let stat_first = std::fs::read_to_string(&stat_path)
                .ok()
                .and_then(|s| parse_proc_stat_starttime(&s, p));
            // Metadata (dev/ino) binds the token to the executable image across
            // exec/PID reuse without reading or matching path strings.
            let exe_meta = std::fs::metadata(&exe_path).ok();
            let stat_second = std::fs::read_to_string(&stat_path)
                .ok()
                .and_then(|s| parse_proc_stat_starttime(&s, p));
            match (stat_first, stat_second, exe_meta) {
                (Some(t1), Some(t2), Some(meta)) if t1 == t2 => {
                    let mut out = [0u8; 32];
                    out[0..4].copy_from_slice(b"LNX1");
                    out[4..8].copy_from_slice(&p.to_le_bytes());
                    out[8..16].copy_from_slice(&t1.to_le_bytes());
                    out[16..24].copy_from_slice(&meta.dev().to_le_bytes());
                    out[24..32].copy_from_slice(&meta.ino().to_le_bytes());
                    Some(out)
                }
                _ => None,
            }
        } else {
            None
        };

        Ok(PeerIdentity {
            uid: cred.uid,
            gid: cred.gid,
            pid,
            instance_token,
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    fn platform_peer_identity(_raw_fd: libc::c_int) -> io::Result<PeerIdentity> {
        Err(unsupported(
            "peer identity verification is not implemented on this platform",
        ))
    }
}
#[cfg(all(test, unix))]
#[path = "internal_tests/local_auth_tests.rs"]
mod tests;
