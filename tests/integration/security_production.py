#!/usr/bin/env python3
"""Verify mTLS (TLS + DTLS), OSSL_STORE file: URI, and online CRL/cert hot-reload."""
import json
import os
import pathlib
import signal
import socket
import ssl
import subprocess
import tempfile
import time

from lifecycle_health import connect
from network_smoke import ROOT, request


OPENSSL = os.environ.get(
    'OPENSSL_CLI',
    '/opt/homebrew/opt/openssl@4/bin/openssl'
    if pathlib.Path('/opt/homebrew/opt/openssl@4/bin/openssl').exists()
    else '/opt/homebrew/opt/openssl@3/bin/openssl'
    if os.uname().sysname == 'Darwin'
    and pathlib.Path('/opt/homebrew/opt/openssl@3/bin/openssl').exists()
    else 'openssl',
)


def pick_port(sock_type):
    with socket.socket(socket.AF_INET, sock_type) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def wait_socket(path, proc):
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f'someipxd exited early with code {proc.returncode}')
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise AssertionError(f'socket {path} did not appear')


def run_openssl(*args, cwd=None):
    subprocess.run(
        [OPENSSL, *args],
        cwd=cwd,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def build_pki(tmp: pathlib.Path):
    ca_dir = tmp / 'ca'
    ca_dir.mkdir()
    (ca_dir / 'index.txt').write_text('')
    (ca_dir / 'crlnumber').write_text('01\n')
    (ca_dir / 'serial').write_text('10\n')
    cnf = ca_dir / 'openssl.cnf'
    cnf.write_text(f'''[ca]
default_ca = CA_default
[CA_default]
dir = {ca_dir}
database = $dir/index.txt
new_certs_dir = $dir
certificate = $dir/ca.pem
serial = $dir/serial
crlnumber = $dir/crlnumber
private_key = $dir/ca.key
default_md = sha256
default_days = 10
default_crl_days = 10
policy = policy_any
unique_subject = no
[policy_any]
commonName = supplied
[req]
distinguished_name = dn
[dn]
[server_ext]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:localhost
[client_ok_ext]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:client-a.local
[client_b_ext]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:client-b.local
[client_bad_ext]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:client-bad.local
''')

    def gen_ca(name, cert_path, key_path):
        run_openssl(
            'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(key_path), '-out', str(cert_path),
            '-days', '30', '-subj', f'/CN={name}',
            '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-addext', 'subjectKeyIdentifier=hash',
            '-addext', 'authorityKeyIdentifier=keyid:always',
        )

    def sign(stem, cn, ext, expired=False):
        csr = ca_dir / f'{stem}.csr'
        key = ca_dir / f'{stem}.key'
        cert = ca_dir / f'{stem}.pem'
        run_openssl(
            'req', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(key), '-out', str(csr), '-subj', f'/CN={cn}',
        )
        args = [
            'ca', '-batch', '-config', str(cnf), '-extfile', str(cnf),
            '-extensions', ext, '-in', str(csr), '-out', str(cert),
        ]
        if expired:
            args += ['-startdate', '20200101000000Z', '-enddate', '20200102000000Z']
        run_openssl(*args)
        return cert, key

    ca_cert, ca_key = ca_dir / 'ca.pem', ca_dir / 'ca.key'
    gen_ca('prod-ca', ca_cert, ca_key)
    rogue_cert, rogue_key = ca_dir / 'rogue.pem', ca_dir / 'rogue.key'
    gen_ca('rogue-ca', rogue_cert, rogue_key)

    server_cert, server_key = sign('server', 'localhost', 'server_ext')
    client_a_cert, client_a_key = sign('client_a', 'client-a.local', 'client_ok_ext')
    client_b_cert, client_b_key = sign('client_b', 'client-b.local', 'client_b_ext')
    client_bad_cert, client_bad_key = sign('client_bad', 'client-bad.local', 'client_bad_ext')
    client_exp_cert, client_exp_key = sign('client_exp', 'client-a.local', 'client_ok_ext', expired=True)

    # Self-signed rogue client cert (untrusted CA).
    rogue_cli_cert = ca_dir / 'rogue_cli.pem'
    rogue_cli_key = ca_dir / 'rogue_cli.key'
    run_openssl(
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', str(rogue_cli_key), '-out', str(rogue_cli_cert),
        '-days', '10', '-subj', '/CN=client-a.local',
        '-addext', 'subjectAltName=DNS:client-a.local',
    )

    crl_path = ca_dir / 'crl.pem'
    run_openssl('ca', '-config', str(cnf), '-gencrl', '-out', str(crl_path))

    return {
        'cnf': cnf,
        'ca': ca_cert,
        'crl': crl_path,
        'server': (server_cert, server_key),
        'client_a': (client_a_cert, client_a_key),
        'client_b': (client_b_cert, client_b_key),
        'client_bad': (client_bad_cert, client_bad_key),
        'client_exp': (client_exp_cert, client_exp_key),
        'client_rogue': (rogue_cli_cert, rogue_cli_key),
    }


def try_tls_handshake(port, ca, client_pair=None):
    ctx = ssl.create_default_context(cafile=str(ca))
    if client_pair is not None:
        ctx.load_cert_chain(certfile=str(client_pair[0]), keyfile=str(client_pair[1]))
    raw = socket.create_connection(('127.0.0.1', port), timeout=3)
    try:
        tls = ctx.wrap_socket(raw, server_hostname='localhost')
        try:
                # Verify TLS 1.3 post-handshake client cert rejection by reading briefly.
                tls.settimeout(0.3)
                try:
                    data = tls.recv(1)
                    if data == b'':
                        return False
                except socket.timeout:
                    pass
                return True
        finally:
            tls.close()
    except (ssl.SSLError, OSError):
        raw.close()
        return False


def try_dtls_handshake(port, ca, client_pair=None):
    cmd = [
        OPENSSL, 's_client', '-dtls1_2', '-connect', f'127.0.0.1:{port}',
        '-CAfile', str(ca), '-verify_hostname', 'localhost', '-verify_return_error',
        '-brief',
    ]
    if client_pair is not None:
        cmd += ['-cert', str(client_pair[0]), '-key', str(client_pair[1])]
    res = subprocess.run(
        cmd, input=b'', stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
    )
    return res.returncode == 0 and b'Verification: OK' in (res.stdout + res.stderr)


def wait_tls(port, ca, client_pair, expect_ok):
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if try_tls_handshake(port, ca, client_pair) == expect_ok:
            return
        time.sleep(0.05)
    raise AssertionError(f'TLS handshake did not reach expect_ok={expect_ok}')


def wait_dtls(port, ca, client_pair, expect_ok):
    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        if try_dtls_handshake(port, ca, client_pair) == expect_ok:
            return
        time.sleep(0.05)
    raise AssertionError(f'DTLS handshake did not reach expect_ok={expect_ok}')


def main():
    daemon = str(ROOT / 'target/debug/someipxd')
    ctl = str(ROOT / 'target/debug/someipxctl')
    interface = 'lo0' if os.uname().sysname == 'Darwin' else 'lo'
    with tempfile.TemporaryDirectory(prefix='sx-sec-prod-') as temp:
        tmp = pathlib.Path(temp)
        pki = build_pki(tmp)
        tls_port = pick_port(socket.SOCK_STREAM)
        dtls_port = pick_port(socket.SOCK_DGRAM)
        sock = str(tmp / 'd.sock')
        cfg = tmp / 'daemon.toml'
        # Exercise private_key_uri = "file:..." through OpenSSL OSSL_STORE.
        cfg.write_text(f'''schema_version = 1
[[domains]]
name = "sec"
interface = "{interface}"
address = "127.0.0.1"
[[security_profiles]]
name = "mtls"
trust_file = "{pki['ca']}"
crl_file = "{pki['crl']}"
certificate_file = "{pki['server'][0]}"
private_key_uri = "file:{pki['server'][1]}"
require_client_auth = true
allowed_client_names = ["client-a.local", "client-b.local"]
handshake_timeout_ms = 2000
[[services]]
domain = "sec"
service_id = 0x1400
instance_id = 1
major = 1
security = "mtls"
tcp_port = {tls_port}
udp_port = {dtls_port}
[[services.methods]]
id = 1
transport = "tls"
[[services.methods]]
id = 2
transport = "dtls"
''')
        # Verify sanitized `config check` never leaks private_key_uri.
        check = subprocess.run([ctl, 'config', 'check', str(cfg)], capture_output=True, text=True, check=True)
        assert str(pki['server'][1]) not in check.stdout
        report = json.loads(check.stdout)
        assert report['security_profiles'][0]['private_key_source'] == 'uri'
        assert report['security_profiles'][0]['require_client_auth'] is True

        log_path = tmp / 'daemon.log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen(
                [daemon, '--socket', sock, '--config', str(cfg), '--workers', '2', '--log-console'],
                stdout=log, stderr=log,
            )
            app = None
            try:
                wait_socket(sock, proc)
                app = connect(sock, proc)
                sess = request(app, None, 1, {'Attach': {'name': 'prov', 'config': cfg.read_text()}})['Attached']['session']
                key = dict(domain='sec', service_id=0x1400, instance_id=1, major=1)
                request(app, sess, 2, {'RegisterMethod': {'service': key, 'method': 1}})
                request(app, sess, 3, {'RegisterMethod': {'service': key, 'method': 2}})
                request(app, sess, 4, {'Provide': {'service': key}})

                # Wait for TLS + DTLS listeners to come up before running the mTLS matrix.
                wait_tls(tls_port, pki['ca'], pki['client_a'], True)
                wait_dtls(dtls_port, pki['ca'], pki['client_a'], True)
                # Initial mTLS matrix over TLS and DTLS.
                for label, client_pair, ok in [
                    ('valid_a', pki['client_a'], True),
                    ('valid_b', pki['client_b'], True),
                    ('missing_cert', None, False),
                    ('untrusted_ca', pki['client_rogue'], False),
                    ('expired', pki['client_exp'], False),
                    ('wrong_name', pki['client_bad'], False),
                ]:
                    assert try_tls_handshake(tls_port, pki['ca'], client_pair) == ok, f'TLS {label}'
                    assert try_dtls_handshake(dtls_port, pki['ca'], client_pair) == ok, f'DTLS {label}'
                print('PASS TLS + DTLS mTLS initial matrix with OSSL_STORE file: URI')

                # Revoke client_a and reload via `someipxctl security reload`.
                run_openssl('ca', '-config', str(pki['cnf']), '-revoke', str(pki['client_a'][0]))
                run_openssl('ca', '-config', str(pki['cnf']), '-gencrl', '-out', str(pki['crl']))
                res = subprocess.run([ctl, '--socket', sock, 'security', 'reload'], capture_output=True, text=True, check=True)
                assert json.loads(res.stdout)['status'] == 'ok'
                wait_tls(tls_port, pki['ca'], pki['client_a'], False)
                wait_dtls(dtls_port, pki['ca'], pki['client_a'], False)
                assert try_tls_handshake(tls_port, pki['ca'], pki['client_b']) is True
                assert try_dtls_handshake(dtls_port, pki['ca'], pki['client_b']) is True
                print('PASS someipxctl security reload revoked client_a online while keeping client_b')

                # Corrupt CRL file -> reload must fail and keep client_b working (atomic rollback).
                good_crl = pki['crl'].read_bytes()
                pki['crl'].write_bytes(b'corrupted crl bytes')
                bad = subprocess.run([ctl, '--socket', sock, 'security', 'reload'], capture_output=True, text=True)
                assert bad.returncode != 0, bad.stdout
                assert str(pki['server'][1]) not in bad.stderr
                assert try_tls_handshake(tls_port, pki['ca'], pki['client_b']) is True
                assert try_dtls_handshake(dtls_port, pki['ca'], pki['client_b']) is True
                print('PASS corrupted CRL reload rejected atomically without disrupting client_b')

                # Restore valid CRL revoking client_b too and trigger reload via SIGHUP.
                pki['crl'].write_bytes(good_crl)
                run_openssl('ca', '-config', str(pki['cnf']), '-revoke', str(pki['client_b'][0]))
                run_openssl('ca', '-config', str(pki['cnf']), '-gencrl', '-out', str(pki['crl']))
                proc.send_signal(signal.SIGHUP)
                wait_tls(tls_port, pki['ca'], pki['client_b'], False)
                wait_dtls(dtls_port, pki['ca'], pki['client_b'], False)
                print('PASS SIGHUP hot-reload picked up newly revoked client_b')
            except Exception:
                log.flush()
                log.seek(0)
                print(log.read())
                raise
            finally:
                if app:
                    app.close()
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=8)
                assert proc.returncode == 0


if __name__ == '__main__':
    main()
