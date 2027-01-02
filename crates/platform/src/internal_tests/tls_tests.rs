use super::security_material::tls_acceptor;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::PKey,
    rsa::Rsa,
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, SubjectAlternativeName},
    },
};
use someipx_config::{SocketQos, SocketTuning};
use std::time::Duration;

#[cfg(unix)]
async fn dtls_recv(
    session: &super::async_dtls::Session,
    timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    let mut buf = [0u8; 4096];
    let n = session.receive_into(&mut buf, timeout).await?;
    Ok(buf[..n].to_vec())
}
#[cfg(target_os = "macos")]
fn verify_macos_async_bound_security(cert: &X509, key: &PKey<openssl::pkey::Private>) {
    use std::os::fd::{AsRawFd, BorrowedFd};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let identity = super::security_material::IdentityMaterial::from_pem(
        &cert.to_pem().unwrap(),
        &key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    let trust =
        super::security_material::TrustMaterial::from_pem(&cert.to_pem().unwrap(), None).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let buffers = someipx_config::SocketBuffers {
                udp_receive_bytes: 192 * 1024,
                udp_send_bytes: 96 * 1024,
                tcp_receive_bytes: Some(48 * 1024),
                tcp_send_bytes: Some(80 * 1024),
            };
            use super::tests::buffer_sizes;
            for text in ["127.0.0.1:0", "[::1]:0"] {
                let local = text.parse().unwrap();
                let listener = super::bind_domain_tcp(
                    local,
                    "lo0",
                    SocketTuning::new(buffers.tcp(), SocketQos::default()),
                )
                .unwrap();
                let (_, tcp_send) = buffer_sizes(&socket2::SockRef::from(&listener));
                super::tests::assert_bound(&listener, local);
                listener.set_nonblocking(true).unwrap();
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let target = listener.local_addr().unwrap();
                let acceptor = tls_acceptor(&identity, None).unwrap();
                let context = super::async_security::client_context(&trust, None).unwrap();
                let server = async {
                    let (stream, _) = listener.accept().await.unwrap();
                    super::tests::assert_bound(&stream, local);
                    let tls = super::async_security::tls_accept(
                        &acceptor,
                        stream,
                        SocketTuning::new(buffers.tcp(), SocketQos::default()),
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                    super::tests::assert_bound(tls.get_ref(), local);
                    // TLS handshake traffic can trigger kernel receive
                    // autotuning. The plain TCP test reads it before I/O.
                    assert_eq!(
                        socket2::SockRef::from(tls.get_ref())
                            .send_buffer_size()
                            .unwrap(),
                        tcp_send
                    );
                    let (mut rd, mut wr) = super::async_security::split_tls(tls, ());
                    let mut byte = [0];
                    rd.read_exact(&mut byte).await.unwrap();
                    wr.write_all(&byte).await.unwrap();
                };
                let client = async {
                    let tls = super::async_security::tls_connect_bound_with_context(
                        local,
                        "lo0",
                        SocketTuning::new(buffers.tcp(), SocketQos::default()),
                        target,
                        "localhost",
                        &context,
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                    super::tests::assert_bound(tls.get_ref(), local);
                    assert_eq!(
                        socket2::SockRef::from(tls.get_ref())
                            .send_buffer_size()
                            .unwrap(),
                        tcp_send
                    );
                    let (mut rd, mut wr) = super::async_security::split_tls(tls, ());
                    wr.write_all(&[7]).await.unwrap();
                    let mut byte = [0];
                    rd.read_exact(&mut byte).await.unwrap();
                    assert_eq!(byte, [7]);
                };
                tokio::join!(server, client);
                let socket = super::bind_reusable_udp(
                    local,
                    "lo0",
                    SocketTuning::new(buffers.udp(), SocketQos::default()),
                )
                .unwrap();
                let udp_buffers = buffer_sizes(&socket2::SockRef::from(&socket));
                super::tests::assert_bound(&socket, local);
                socket.set_nonblocking(true).unwrap();
                let target = socket.local_addr().unwrap();
                let listener = tokio::net::UdpSocket::from_std(socket).unwrap();
                let server_context = super::async_dtls::server_context(&identity, None).unwrap();
                let client_context = super::async_dtls::client_context(&trust, None).unwrap();
                let server = async {
                    let mut peek = [0; 2048];
                    let (_, peer) = listener.peek_from(&mut peek).await.unwrap();
                    let socket = listener.into_std().unwrap();
                    let fd = socket.as_raw_fd();
                    let dtls = super::async_dtls::Session::accept_with_context(
                        socket,
                        peer,
                        &server_context,
                        Duration::from_secs(2),
                        1416,
                    )
                    .await
                    .unwrap();
                    // Session owns this descriptor until after the assertion.
                    let socket = unsafe { BorrowedFd::borrow_raw(fd) };
                    super::tests::assert_bound(&socket, local);
                    assert_eq!(buffer_sizes(&socket2::SockRef::from(&socket)), udp_buffers);
                    let bytes = dtls_recv(&dtls, Duration::from_secs(2)).await.unwrap();
                    dtls.send(&bytes, Duration::from_secs(2)).await.unwrap();
                };
                let client = async {
                    let socket = super::bind_domain_udp(
                        local,
                        "lo0",
                        SocketTuning::new(buffers.udp(), SocketQos::default()),
                    )
                    .unwrap();
                    let fd = socket.as_raw_fd();
                    let dtls = super::async_dtls::Session::connect_with_context(
                        socket,
                        target,
                        "localhost",
                        &client_context,
                        Duration::from_secs(2),
                        1416,
                    )
                    .await
                    .unwrap();
                    let socket = unsafe { BorrowedFd::borrow_raw(fd) };
                    super::tests::assert_bound(&socket, local);
                    assert_eq!(buffer_sizes(&socket2::SockRef::from(&socket)), udp_buffers);
                    dtls.send(&[9], Duration::from_secs(2)).await.unwrap();
                    assert_eq!(dtls_recv(&dtls, Duration::from_secs(2)).await.unwrap(), [9]);
                };
                tokio::join!(server, client);
            }
        });
}
#[test]
fn verified_tls_and_dtls_roundtrip_and_hostname_rejection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&cert.x509v3_context(None, None))
        .unwrap();
    cert.append_extension(san).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = cert.build();
    #[cfg(target_os = "macos")]
    verify_macos_async_bound_security(&cert, &key);
    let identity = super::security_material::IdentityMaterial::from_pem(
        &cert.to_pem().unwrap(),
        &key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    let trust =
        super::security_material::TrustMaterial::from_pem(&cert.to_pem().unwrap(), None).unwrap();
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let local: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    let buffers = someipx_config::SocketBuffers::default();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let acceptor = tls_acceptor(&identity, None).unwrap();
            let client_ctx = super::async_security::client_context(&trust, None).unwrap();
            let listener = super::bind_domain_tcp(
                local,
                interface,
                SocketTuning::new(buffers.tcp(), SocketQos::default()),
            )
            .unwrap();
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let addr = listener.local_addr().unwrap();
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                let tls = super::async_security::tls_accept(
                    &acceptor,
                    stream,
                    SocketTuning::new(buffers.tcp(), SocketQos::default()),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                let (mut rd, mut wr) = super::async_security::split_tls(tls, ());
                let mut bytes = [0; 4];
                rd.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"test");
                wr.write_all(b"okay").await.unwrap();
            };
            let client = async {
                let tls = super::async_security::tls_connect_bound_with_context(
                    local,
                    interface,
                    SocketTuning::new(buffers.tcp(), SocketQos::default()),
                    addr,
                    "localhost",
                    &client_ctx,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                let (mut rd, mut wr) = super::async_security::split_tls(tls, ());
                wr.write_all(b"test").await.unwrap();
                let mut response = [0; 4];
                rd.read_exact(&mut response).await.unwrap();
                assert_eq!(&response, b"okay");
            };
            tokio::join!(server, client);

            let bad_server = async {
                let (stream, _) = listener.accept().await.unwrap();
                assert!(
                    super::async_security::tls_accept(
                        &acceptor,
                        stream,
                        SocketTuning::new(buffers.tcp(), SocketQos::default()),
                        Duration::from_secs(2),
                    )
                    .await
                    .is_err()
                );
            };
            let bad_client = async {
                assert!(
                    super::async_security::tls_connect_bound_with_context(
                        local,
                        interface,
                        SocketTuning::new(buffers.tcp(), SocketQos::default()),
                        addr,
                        "wrong-host.invalid",
                        &client_ctx,
                        Duration::from_secs(2),
                    )
                    .await
                    .is_err()
                );
            };
            tokio::join!(bad_server, bad_client);

            #[cfg(unix)]
            {
                let raw = super::bind_reusable_udp(
                    local,
                    interface,
                    SocketTuning::new(buffers.udp(), SocketQos::default()),
                )
                .unwrap();
                raw.set_nonblocking(true).unwrap();
                let target = raw.local_addr().unwrap();
                let listener = tokio::net::UdpSocket::from_std(raw).unwrap();
                let server_ctx = super::async_dtls::server_context(&identity, None).unwrap();
                let client_ctx = super::async_dtls::client_context(&trust, None).unwrap();
                let dtls_server = async {
                    let mut first = [0; 2048];
                    let (_, peer) = listener.peek_from(&mut first).await.unwrap();
                    let association = super::async_dtls::Session::accept_with_context(
                        listener.into_std().unwrap(),
                        peer,
                        &server_ctx,
                        Duration::from_secs(3),
                        1400,
                    )
                    .await
                    .unwrap();
                    assert_eq!(
                        dtls_recv(&association, Duration::from_secs(2))
                            .await
                            .unwrap(),
                        b"datagram"
                    );
                    association
                        .send(b"secure", Duration::from_secs(2))
                        .await
                        .unwrap();
                };
                let dtls_client = async {
                    let udp = super::bind_domain_udp(
                        local,
                        interface,
                        SocketTuning::new(buffers.udp(), SocketQos::default()),
                    )
                    .unwrap();
                    let association = super::async_dtls::Session::connect_with_context(
                        udp,
                        target,
                        "localhost",
                        &client_ctx,
                        Duration::from_secs(3),
                        1400,
                    )
                    .await
                    .unwrap();
                    assert!(association.plaintext_budget() > 1000);
                    association
                        .send(b"datagram", Duration::from_secs(2))
                        .await
                        .unwrap();
                    assert_eq!(
                        dtls_recv(&association, Duration::from_secs(2))
                            .await
                            .unwrap(),
                        b"secure"
                    );
                };
                tokio::join!(dtls_server, dtls_client);

                // Verify stateless DTLSv1_listen cookie verification ignores
                // unverified/garbage datagrams without yielding peers, then
                // accepts a legitimate client via Session::accept_verified.
                let listen_raw = super::bind_reusable_udp(
                    local,
                    interface,
                    SocketTuning::new(buffers.udp(), SocketQos::default()),
                )
                .unwrap();
                let listen_addr = listen_raw.local_addr().unwrap();
                let mut dtls_listener =
                    super::async_dtls::Listener::new(listen_raw, server_ctx.clone()).unwrap();
                let spoof_task = async {
                    for _ in 0..48 {
                        let s = std::net::UdpSocket::bind(local).unwrap();
                        // Send malformed record and truncated ClientHello without completing cookie.
                        let _ = s.send_to(
                            &[
                                0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                0x00, 0x04, 0x01, 0x00, 0x00, 0x00,
                            ],
                            listen_addr,
                        );
                    }
                    let client_udp = super::bind_domain_udp(
                        local,
                        interface,
                        SocketTuning::new(buffers.udp(), SocketQos::default()),
                    )
                    .unwrap();
                    let client = super::async_dtls::Session::connect_with_context(
                        client_udp,
                        listen_addr,
                        "localhost",
                        &client_ctx,
                        Duration::from_secs(3),
                        1400,
                    )
                    .await
                    .unwrap();
                    client
                        .send(b"cookie-ok", Duration::from_secs(2))
                        .await
                        .unwrap();
                    assert_eq!(
                        dtls_recv(&client, Duration::from_secs(2)).await.unwrap(),
                        b"verified"
                    );
                };
                let listen_task = async {
                    let (verified, raw_peer) = tokio::time::timeout(
                        Duration::from_secs(3),
                        dtls_listener.listen_verified(),
                    )
                    .await
                    .expect("verified DTLS client timed out")
                    .unwrap();
                    let peer = super::scope_socket_addr(raw_peer, interface).unwrap();
                    let peer_sock = super::bind_reusable_udp(
                        listen_addr,
                        interface,
                        SocketTuning::new(buffers.udp(), SocketQos::default()),
                    )
                    .unwrap();
                    let server = super::async_dtls::Session::accept_verified(
                        verified,
                        peer_sock,
                        peer,
                        Duration::from_secs(3),
                        1400,
                    )
                    .await
                    .unwrap();
                    assert_eq!(
                        dtls_recv(&server, Duration::from_secs(2)).await.unwrap(),
                        b"cookie-ok"
                    );
                    server
                        .send(b"verified", Duration::from_secs(2))
                        .await
                        .unwrap();
                };
                tokio::join!(listen_task, spoof_task);
            }
        });
}

#[test]
fn mtls_tls_and_dtls_enforce_client_cert_ca_expiry_crl_and_allowed_names() {
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{
            X509, X509NameBuilder,
            extension::{BasicConstraints, SubjectAlternativeName},
        },
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_ca(cn: &str) -> (X509, PKey<openssl::pkey::Private>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        (cert.build(), key)
    }

    fn sign_leaf(
        ca: &X509,
        ca_key: &PKey<openssl::pkey::Private>,
        cn: &str,
        serial: u32,
        dns_san: Option<&str>,
        ip_san: Option<&str>,
        expired: bool,
    ) -> (X509, PKey<openssl::pkey::Private>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(ca.subject_name()).unwrap();
        cert.set_pubkey(&key).unwrap();
        if expired {
            let before = Asn1Time::from_unix(1_577_836_800).unwrap(); // 2020-01-01
            let after = Asn1Time::from_unix(1_577_923_200).unwrap(); // 2020-01-02
            cert.set_not_before(&before).unwrap();
            cert.set_not_after(&after).unwrap();
        } else {
            cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            cert.set_not_after(&Asn1Time::days_from_now(10).unwrap())
                .unwrap();
        }
        if dns_san.is_some() || ip_san.is_some() {
            let mut san = SubjectAlternativeName::new();
            if let Some(dns) = dns_san {
                san.dns(dns);
            }
            if let Some(ip) = ip_san {
                san.ip(ip);
            }
            let ext = san.build(&cert.x509v3_context(Some(ca), None)).unwrap();
            cert.append_extension(ext).unwrap();
        }
        cert.sign(ca_key, MessageDigest::sha256()).unwrap();
        (cert.build(), key)
    }

    // Build CRL revoking serial 12 via openssl CLI (OpenSSL 3/4 safe).
    let (ca, ca_key) = make_ca("mtls-ca");
    let (rogue_ca, rogue_ca_key) = make_ca("rogue-ca");
    let (server_cert, server_key) = sign_leaf(
        &ca,
        &ca_key,
        "localhost",
        10,
        Some("localhost"),
        None,
        false,
    );
    let (client_ok, client_ok_key) = sign_leaf(
        &ca,
        &ca_key,
        "client-ok.local",
        11,
        Some("client-ok.local"),
        None,
        false,
    );
    let (client_ip, client_ip_key) = sign_leaf(
        &ca,
        &ca_key,
        "client-ip",
        13,
        None,
        Some("127.0.0.1"),
        false,
    );
    let (client_revoked, client_revoked_key) = sign_leaf(
        &ca,
        &ca_key,
        "client-ok.local",
        12,
        Some("client-ok.local"),
        None,
        false,
    );
    let (client_wrong_name, client_wrong_name_key) = sign_leaf(
        &ca,
        &ca_key,
        "client-other.local",
        14,
        Some("client-other.local"),
        None,
        false,
    );
    let (client_expired, client_expired_key) = sign_leaf(
        &ca,
        &ca_key,
        "client-ok.local",
        15,
        Some("client-ok.local"),
        None,
        true,
    );
    let (client_rogue, client_rogue_key) = sign_leaf(
        &rogue_ca,
        &rogue_ca_key,
        "client-ok.local",
        16,
        Some("client-ok.local"),
        None,
        false,
    );

    let crl_pem = {
        let dir = std::env::temp_dir().join(format!(
            "sx-mtls-crl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let ca_path = dir.join("ca.pem");
        let ca_key_path = dir.join("ca.key");
        let rev_path = dir.join("revoked.pem");
        let crl_path = dir.join("crl.pem");
        let db_path = dir.join("index.txt");
        let serial_path = dir.join("crlnumber");
        let cnf_path = dir.join("openssl.cnf");
        std::fs::write(&ca_path, ca.to_pem().unwrap()).unwrap();
        std::fs::write(&ca_key_path, ca_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        std::fs::write(&rev_path, client_revoked.to_pem().unwrap()).unwrap();
        std::fs::write(&db_path, b"").unwrap();
        std::fs::write(&serial_path, b"01\n").unwrap();
        std::fs::write(
            &cnf_path,
            format!(
                "[ca]\ndefault_ca = CA_default\n[CA_default]\ndatabase = {}\ncrlnumber = {}\ndefault_md = sha256\ndefault_crl_days = 10\ncertificate = {}\nprivate_key = {}\n",
                db_path.display(),
                serial_path.display(),
                ca_path.display(),
                ca_key_path.display(),
            ),
        )
        .unwrap();
        let openssl = if cfg!(target_os = "macos")
            && std::path::Path::new("/opt/homebrew/opt/openssl@4/bin/openssl").exists()
        {
            "/opt/homebrew/opt/openssl@4/bin/openssl"
        } else if cfg!(target_os = "macos")
            && std::path::Path::new("/opt/homebrew/opt/openssl@3/bin/openssl").exists()
        {
            "/opt/homebrew/opt/openssl@3/bin/openssl"
        } else {
            "openssl"
        };
        let status = std::process::Command::new(openssl)
            .args(["ca", "-config"])
            .arg(&cnf_path)
            .args(["-revoke"])
            .arg(&rev_path)
            .status()
            .unwrap();
        assert!(status.success(), "openssl ca -revoke failed");
        let status = std::process::Command::new(openssl)
            .args(["ca", "-config"])
            .arg(&cnf_path)
            .args(["-gencrl", "-out"])
            .arg(&crl_path)
            .status()
            .unwrap();
        assert!(status.success(), "openssl ca -gencrl failed");
        let bytes = std::fs::read(&crl_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        bytes
    };

    let ca_pem = ca.to_pem().unwrap();
    let server_trust =
        super::security_material::TrustMaterial::from_pem(&ca_pem, Some(&crl_pem)).unwrap();
    let client_trust = super::security_material::TrustMaterial::from_pem(&ca_pem, None).unwrap();
    let server_id = super::security_material::IdentityMaterial::from_pem(
        &server_cert.to_pem().unwrap(),
        &server_key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    let mk_id = |c: &X509, k: &PKey<openssl::pkey::Private>| {
        super::security_material::IdentityMaterial::from_pem(
            &c.to_pem().unwrap(),
            &k.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap()
    };
    let allowed = vec!["client-ok.local".to_owned(), "127.0.0.1".to_owned()];
    let policy = super::security_material::ServerAuthPolicy {
        trust: &server_trust,
        allowed_client_names: &allowed,
    };
    let tls_acceptor = tls_acceptor(&server_id, Some(policy)).unwrap();
    #[cfg(unix)]
    let dtls_server_ctx = super::async_dtls::server_context(
        &server_id,
        Some(super::security_material::ServerAuthPolicy {
            trust: &server_trust,
            allowed_client_names: &allowed,
        }),
    )
    .unwrap();

    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let local: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    let buffers = someipx_config::SocketBuffers::default();
    let tcp_tuning = SocketTuning::new(buffers.tcp(), SocketQos::default());
    #[cfg(unix)]
    let udp_tuning = SocketTuning::new(buffers.udp(), SocketQos::default());

    let cases = [
        ("valid_dns", Some(mk_id(&client_ok, &client_ok_key)), true),
        ("valid_ip", Some(mk_id(&client_ip, &client_ip_key)), true),
        ("missing_client_cert", None, false),
        (
            "untrusted_ca",
            Some(mk_id(&client_rogue, &client_rogue_key)),
            false,
        ),
        (
            "expired_cert",
            Some(mk_id(&client_expired, &client_expired_key)),
            false,
        ),
        (
            "crl_revoked",
            Some(mk_id(&client_revoked, &client_revoked_key)),
            false,
        ),
        (
            "wrong_allowed_name",
            Some(mk_id(&client_wrong_name, &client_wrong_name_key)),
            false,
        ),
    ];

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = super::bind_domain_tcp(local, interface, tcp_tuning).unwrap();
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let tls_addr = listener.local_addr().unwrap();

            for (label, client_id, expect_ok) in &cases {
                let client_ctx =
                    super::async_security::client_context(&client_trust, client_id.as_ref())
                        .unwrap();
                let srv = async {
                    let (stream, _) = listener.accept().await.unwrap();
                    super::async_security::tls_accept(
                        &tls_acceptor,
                        stream,
                        tcp_tuning,
                        Duration::from_secs(2),
                    )
                    .await
                };
                let cli = async {
                    super::async_security::tls_connect_bound_with_context(
                        local,
                        interface,
                        tcp_tuning,
                        tls_addr,
                        "localhost",
                        &client_ctx,
                        Duration::from_secs(2),
                    )
                    .await
                };
                let (sr, cr) = tokio::join!(srv, cli);
                if *expect_ok {
                    let (s, c) = (sr.expect(label), cr.expect(label));
                    let (mut s_rd, _s_wr) = super::async_security::split_tls(s, ());
                    let (_c_rd, mut c_wr) = super::async_security::split_tls(c, ());
                    c_wr.write_all(b"hi").await.unwrap();
                    let mut buf = [0u8; 2];
                    s_rd.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"hi", "tls {label}");
                } else {
                    assert!(sr.is_err(), "tls server should reject {label}");
                }

                #[cfg(unix)]
                {
                    let raw = super::bind_reusable_udp(local, interface, udp_tuning).unwrap();
                    raw.set_nonblocking(true).unwrap();
                    let dtls_addr = raw.local_addr().unwrap();
                    let dlistener = tokio::net::UdpSocket::from_std(raw).unwrap();
                    let dtls_cli_ctx =
                        super::async_dtls::client_context(&client_trust, client_id.as_ref())
                            .unwrap();
                    let dsrv = async {
                        let mut peek = [0u8; 2048];
                        let (_, peer) = dlistener.peek_from(&mut peek).await.unwrap();
                        super::async_dtls::Session::accept_with_context(
                            dlistener.into_std().unwrap(),
                            peer,
                            &dtls_server_ctx,
                            Duration::from_secs(2),
                            1400,
                        )
                        .await
                    };
                    let dcli = async {
                        let udp = super::bind_domain_udp(local, interface, udp_tuning).unwrap();
                        super::async_dtls::Session::connect_with_context(
                            udp,
                            dtls_addr,
                            "localhost",
                            &dtls_cli_ctx,
                            Duration::from_secs(2),
                            1400,
                        )
                        .await
                    };
                    let (dsr, dcr) = tokio::join!(dsrv, dcli);
                    if *expect_ok {
                        let (s, c) = (dsr.expect(label), dcr.expect(label));
                        c.send(b"ok", Duration::from_secs(2)).await.unwrap();
                        assert_eq!(
                            dtls_recv(&s, Duration::from_secs(2)).await.unwrap(),
                            b"ok",
                            "dtls {label}"
                        );
                    } else {
                        assert!(dsr.is_err(), "dtls server should reject {label}");
                    }
                }
            }
        });
}
