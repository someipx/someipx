#!/usr/bin/env python3
"""Automated SoftHSMv2 + OpenSSL 3 pkcs11-provider integration test for `private_key_uri`.

Always runs offline `someipxctl config check` verification of PKCS#11 URI and
OpenSSL provider configuration. When `softhsm2-util`, `libsofthsm2`, and the
OpenSSL 3 `pkcs11` provider are installed, initializes an isolated temporary
SoftHSMv2 token, imports a CA-signed server identity, and verifies live TLS and
DTLS mutual-authentication handshakes plus `someipxctl security reload` against
`someipxd`. Pass `--require-softhsm` to fail when SoftHSMv2 is absent.
"""
import argparse
import json
import os
import pathlib
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
DAEMON = ROOT / 'target/debug/someipxd'
CTL = ROOT / 'target/debug/someipxctl'
OPENSSL = os.environ.get('OPENSSL_CLI', 'openssl')


def find_library(candidates):
    for candidate in candidates:
        p = pathlib.Path(candidate)
        if p.is_file():
            return str(p)
    return None


def find_softhsm_module():
    return find_library([
        os.environ.get('SOFTHSM2_MODULE', ''),
        '/usr/lib/softhsm/libsofthsm2.so',
        '/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so',
        '/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so',
        '/usr/lib64/pkcs11/libsofthsm2.so',
        '/opt/homebrew/lib/softhsm/libsofthsm2.so',
        '/opt/homebrew/lib/softhsm/libsofthsm2.dylib',
        '/usr/local/lib/softhsm/libsofthsm2.so',
    ])


def has_pkcs11_provider():
    probe = subprocess.run(
        [OPENSSL, 'list', '-providers', '-provider', 'pkcs11'],
        capture_output=True,
        text=True,
    )
    return probe.returncode == 0 and 'pkcs11' in probe.stdout.lower()


def pick_port(sock_type):
    with socket.socket(socket.AF_INET, sock_type) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def verify_offline_config(work):
    iface = 'lo0' if platform.system() == 'Darwin' else 'lo'
    cfg = work / 'pkcs11-offline.toml'
    cfg.write_text(f"""schema_version = 1
[[domains]]
name = "hsm"
interface = "{iface}"
address = "127.0.0.1"

[[security_profiles]]
name = "ecu-hsm"
trust_file = "/etc/someipx/ca.pem"
certificate_file = "/etc/someipx/ecu.pem"
private_key_uri = "pkcs11:token=someipx-ecu;object=ecu-key;type=private?pin-value=1234"
openssl_providers = ["default", "pkcs11"]
openssl_property_query = "?provider=pkcs11"
require_client_auth = true
allowed_client_names = ["peer.ecu.local"]

[[services]]
domain = "hsm"
service_id = 4660
instance_id = 1
major = 1
tcp_port = 30510
udp_port = 30511
security = "ecu-hsm"
[[services.methods]]
id = 1
transport = "tls"
[[services.methods]]
id = 2
transport = "dtls"
""")
    res = subprocess.run([str(CTL), 'config', 'check', str(cfg)], check=True, capture_output=True, text=True)
    report = json.loads(res.stdout)
    assert any(p['name'] == 'ecu-hsm' for p in report['security_profiles']), report
    print('PASS PKCS#11 offline configuration check: URI, providers, property query, and mTLS policy validated')


def run_openssl(args, env=None):
    subprocess.run([OPENSSL, *args], check=True, capture_output=True, text=True, env=env)


def run_live_softhsm(work, softhsm_util, module_path):
    token_dir = work / 'tokens'
    token_dir.mkdir()
    conf = work / 'softhsm2.conf'
    conf.write_text(f'directories.tokendir = {token_dir}\nobjectstore.backend = file\nlog.level = ERROR\n')
    env = {
        **os.environ,
        'SOFTHSM2_CONF': str(conf),
        'PKCS11_PROVIDER_MODULE': module_path,
        'PKCS11_MODULE_PATH': module_path,
    }
    subprocess.run(
        [
            softhsm_util,
            '--init-token',
            '--free',
            '--label',
            'someipx-test',
            '--so-pin',
            '9999',
            '--pin',
            '1234',
        ],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    ca_key = work / 'ca.key'
    ca_cert = work / 'ca.pem'
    srv_key = work / 'srv.key'
    srv_csr = work / 'srv.csr'
    srv_cert = work / 'srv.pem'
    srv_ext = work / 'srv.ext'
    cli_key = work / 'cli.key'
    cli_csr = work / 'cli.csr'
    cli_cert = work / 'cli.pem'
    cli_ext = work / 'cli.ext'
    srv_ext.write_text('subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
    cli_ext.write_text('subjectAltName=DNS:client.ecu.local\nextendedKeyUsage=clientAuth\n')

    run_openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(ca_key), '-out', str(ca_cert), '-days', '1', '-subj', '/CN=someipx-ca'], env)
    run_openssl(['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', str(srv_key)], env)
    run_openssl(['req', '-new', '-key', str(srv_key), '-out', str(srv_csr), '-subj', '/CN=localhost'], env)
    run_openssl(['x509', '-req', '-in', str(srv_csr), '-CA', str(ca_cert), '-CAkey', str(ca_key), '-CAcreateserial', '-out', str(srv_cert), '-days', '1', '-extfile', str(srv_ext)], env)
    run_openssl(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(cli_key), '-out', str(cli_csr), '-subj', '/CN=client.ecu.local'], env)
    run_openssl(['x509', '-req', '-in', str(cli_csr), '-CA', str(ca_cert), '-CAkey', str(ca_key), '-CAcreateserial', '-out', str(cli_cert), '-days', '1', '-extfile', str(cli_ext)], env)

    subprocess.run(
        [
            softhsm_util,
            '--import',
            str(srv_key),
            '--token',
            'someipx-test',
            '--label',
            'srv-key',
            '--id',
            '01',
            '--pin',
            '1234',
        ],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    # Remove plaintext server key so only the SoftHSMv2 PKCS#11 object exists.
    srv_key.unlink()

    iface = 'lo0' if platform.system() == 'Darwin' else 'lo'
    tls_port = pick_port(socket.SOCK_STREAM)
    dtls_port = pick_port(socket.SOCK_DGRAM)
    sock_path = str(work / 'hsm.sock')
    cfg = work / 'live.toml'
    cfg.write_text(f"""schema_version = 1
[[domains]]
name = "hsm"
interface = "{iface}"
address = "127.0.0.1"

[[security_profiles]]
name = "ecu-hsm"
trust_file = "{ca_cert}"
certificate_file = "{srv_cert}"
private_key_uri = "pkcs11:token=someipx-test;object=srv-key;type=private?pin-value=1234"
openssl_providers = ["default", "pkcs11"]
openssl_property_query = "?provider=pkcs11"
require_client_auth = true
allowed_client_names = ["client.ecu.local"]

[[services]]
domain = "hsm"
service_id = 4660
instance_id = 1
major = 1
tcp_port = {tls_port}
udp_port = {dtls_port}
security = "ecu-hsm"
[[services.methods]]
id = 1
transport = "tls"
[[services.methods]]
id = 2
transport = "dtls"
""")
    daemon = subprocess.Popen(
        [str(DAEMON), '--socket', sock_path, '--config', str(cfg)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 5
        while not os.path.exists(sock_path) and time.monotonic() < deadline:
            if daemon.poll() is not None:
                _, err = daemon.communicate()
                raise RuntimeError(f'someipxd exited early: {err}')
            time.sleep(0.05)
        for flag, port in [('-tls1_2', tls_port), ('-dtls1_2', dtls_port)]:
            ok = False
            for _ in range(30):
                res = subprocess.run(
                    [
                        OPENSSL,
                        's_client',
                        flag,
                        '-connect',
                        f'127.0.0.1:{port}',
                        '-CAfile',
                        str(ca_cert),
                        '-cert',
                        str(cli_cert),
                        '-key',
                        str(cli_key),
                        '-verify_return_error',
                    ],
                    input='',
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if res.returncode == 0 and 'Verify return code: 0 (ok)' in res.stdout:
                    ok = True
                    break
                time.sleep(0.1)
            assert ok, f'SoftHSMv2 PKCS#11 handshake failed for {flag} on port {port}'
        subprocess.run([str(CTL), '--socket', sock_path, 'security', 'reload'], check=True, env=env, capture_output=True)
        print('PASS SoftHSMv2 PKCS#11 live mTLS (TLS + DTLS) and online security reload')
    finally:
        daemon.terminate()
        daemon.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--require-softhsm', action='store_true', help='fail instead of skipping when SoftHSMv2 or pkcs11-provider is unavailable')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='sx-pkcs11-') as tmp:
        work = pathlib.Path(tmp)
        verify_offline_config(work)
        softhsm_util = shutil.which('softhsm2-util')
        module_path = find_softhsm_module()
        provider_ok = has_pkcs11_provider()
        if not (softhsm_util and module_path and provider_ok):
            missing = []
            if not softhsm_util:
                missing.append('softhsm2-util')
            if not module_path:
                missing.append('libsofthsm2')
            if not provider_ok:
                missing.append('OpenSSL pkcs11 provider')
            msg = f'SoftHSMv2 live PKCS#11 test skipped (missing: {", ".join(missing)})'
            if args.require_softhsm:
                raise SystemExit(f'FAIL: {msg}')
            print(f'SKIP: {msg}')
            return 0
        run_live_softhsm(work, softhsm_util, module_path)
    return 0


if __name__ == '__main__':
    sys.exit(main())
