use super::*;
use std::os::unix::net::UnixStream;

#[test]
fn random_credential_is_64_lowercase_hex_and_unique() {
    let a = random_credential().unwrap();
    let b = random_credential().unwrap();
    assert_eq!(a.len(), 64);
    assert_eq!(b.len(), 64);
    assert_ne!(a, b);
    assert!(
        a.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
}

#[test]
fn peer_identity_matches_current_process_and_rejects_mismatches() {
    let (a, _b) = UnixStream::pair().unwrap();
    let actual = unix_peer_identity(&a).unwrap();
    let my_uid = unsafe { libc::geteuid() };
    let my_gid = unsafe { libc::getegid() };
    assert_eq!(actual.uid, my_uid);
    assert_eq!(actual.gid, my_gid);
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
    {
        assert_eq!(actual.pid, Some(std::process::id()));
        assert!(actual.instance_token.is_some());
    }
    assert!(verify_peer_identity(&actual, &actual));

    let mut wrong_token = actual.clone();
    wrong_token.instance_token = Some([0xAA; 32]);
    assert!(!verify_peer_identity(&wrong_token, &actual));

    let mut missing_token = actual.clone();
    missing_token.instance_token = None;
    // Must never downgrade to PID-only when the other side has an instance token.
    assert!(!verify_peer_identity(&missing_token, &actual));
    assert!(!verify_peer_identity(&actual, &missing_token));

    let mut wrong_uid = actual.clone();
    wrong_uid.uid = actual.uid.wrapping_add(1);
    assert!(!verify_peer_identity(&wrong_uid, &actual));
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn linux_proc_stat_parser_handles_spaces_and_parens_in_comm() {
    let sample =
        "42 (my (weird) proc) S 1 42 42 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 12345678 0 0";
    assert_eq!(
        unix_impl::parse_proc_stat_starttime(sample, 42),
        Some(12345678)
    );
    assert_eq!(unix_impl::parse_proc_stat_starttime(sample, 43), None);
}
