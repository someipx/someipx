"""Real multicast observers and explicit unicast SD peer endpoints."""
import ipaddress
import os
from pathlib import Path
import sys
import socket
import struct


def ipv6_test_network():
    """Give both daemons distinct IPv6 addresses on one multicast-capable link."""
    if sys.platform.startswith('linux'):
        if 'SOMEIPX_TEST_IPV6_INTERFACE' not in os.environ:
            fixture = Path(__file__).resolve().parents[2] / 'scripts/with-ipv6-test-network.sh'
            os.execvp('sh', ['sh', str(fixture), sys.executable, *sys.argv])
        return os.environ['SOMEIPX_TEST_IPV6_INTERFACE'], 'fd42::1'
    return 'lo0', '::1'


def _interface(interface):
    return socket.if_nametoindex(interface or ('lo0' if os.uname().sysname == 'Darwin' else 'lo'))


def multicast_peer(ip='127.0.0.1', group=None, port=0, interface=None):
    """Observe a group without stealing unicast addressed to a daemon on SD_PORT.

    getsockname() remains the real group-bound address. Send protocol replies
    from a separate concrete unicast endpoint, advertised with sd_endpoint().
    """
    ipv6 = ipaddress.ip_address(ip).version == 6
    group = group or ('ff02::114' if ipv6 else '239.255.43.78')
    assert ipaddress.ip_address(group).is_multicast
    assert ipaddress.ip_address(group).version == (6 if ipv6 else 4)
    peer = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM)
    try:
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        if ipv6:
            index = _interface(interface)
            if sys.platform == 'darwin':
                # IPV6_BOUND_IF in Darwin's netinet6/in6.h. A group zone
                # selects its link, but does not bind the observing socket to it.
                peer.setsockopt(socket.IPPROTO_IPV6, 125, index)
            peer.bind((group, port, 0, index))
            peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
                            socket.inet_pton(socket.AF_INET6, group) + struct.pack('@I', index))
            peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
            peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
        else:
            peer.bind((group, port))
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            socket.inet_aton(group) + socket.inet_aton(ip))
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        peer.settimeout(3)
        return peer
    except BaseException:
        peer.close()
        raise


def unicast_peer(ip='127.0.0.1', port=0, interface=None, exclude_ports=()):
    """Bind a real reply endpoint distinct from the shared multicast port."""
    ipv6 = ipaddress.ip_address(ip).version == 6
    for _ in range(128):
        peer = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM)
        try:
            scope = _interface(interface) if ipv6 and ipaddress.ip_address(ip).is_link_local else 0
            peer.bind((ip, port, 0, scope) if ipv6 else (ip, port))
            if peer.getsockname()[1] in exclude_ports:
                peer.close()
                assert port == 0, 'explicit unicast port conflicts with multicast port'
                continue
            if ipv6:
                peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, _interface(interface))
                peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
            else:
                peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
                peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            peer.settimeout(3)
            return peer
        except BaseException:
            peer.close()
            raise
    raise OSError('cannot allocate a distinct unicast SD reply port')


def sd_endpoint(peer):
    """Encode the socket's actual reply IP/port as an SD Endpoint Option."""
    address = peer.getsockname()
    ip = ipaddress.ip_address(address[0].split('%')[0])
    assert not ip.is_unspecified and not ip.is_multicast
    body = bytes([0]) + ip.packed + bytes([0, 17]) + struct.pack('!H', address[1])
    return struct.pack('!HB', len(body), 0x26 if ip.version == 6 else 0x24) + body
