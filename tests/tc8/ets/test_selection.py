from contextlib import ExitStack
from pathlib import Path
import socket
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import wire
from discovery import Discovery, GROUP, HOST, SERVICE
from ets_tester import cases


class Selection(unittest.TestCase):
    def test_subsets_are_exact_and_follow_specification_order(self):
        ids = ['SOMEIP_ETS_168', 'SOMEIP_ETS_086']
        selected = cases([','.join(ids), ids[0]])
        self.assertEqual([row['id'] for row in selected], sorted(ids))
        self.assertEqual(cases([ids[0]]), [selected[1]])

    def test_unknown_id_is_an_error_even_in_a_valid_subset(self):
        with self.assertRaisesRegex(ValueError, 'SOMEIP_ETS_000'):
            cases(['SOMEIP_ETS_086,SOMEIP_ETS_000'])

    def test_catalog_includes_complete_session_wrap(self):
        rows = cases([])
        self.assertEqual(len(rows), 137)
        for row in rows:
            self.assertTrue(row['expected'])
            self.assertTrue(row['input'])
        [wrap] = cases(['SOMEIP_ETS_152'])
        self.assertEqual((wrap['action'], wrap['input']['find_count']), ('session_wrap', 65537))
        self.assertNotIn('unavailable', {r['action'] for r in rows})

    def test_session_wrap_handles_half_cycle_multicast_without_advancing_unicast_counter(self):
        udp_port, tcp_port = 40001, 40002
        offer_entry = wire.entry(1, SERVICE, 1, 1, ttl=3, minor=0, count1=2)
        offer_options = [wire.ipv4_option(HOST, udp_port, 17), wire.ipv4_option(HOST, tcp_port, 6)]
        with ExitStack() as stack:
            server = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            server.bind((HOST, 0))
            server.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(HOST))
            server.settimeout(2.0)
            sd_port = server.getsockname()[1]

            class SessionDiscovery(Discovery):
                def offer(self, sock, udp, tcp):
                    # session_wrap drains stale multicast before waiting for a fresh Offer.
                    # A one-shot announcement from the responder thread can race that drain.
                    server.sendto(
                        wire.discovery([offer_entry], offer_options, session=1, flags=0xc0),
                        (GROUP, sd_port),
                    )
                    return super().offer(sock, udp, tcp)

            disc = SessionDiscovery(stack, sd_port, [])
            disc.start(152)

            seen_find_sessions = []

            def responder():
                unicast_session = 0
                multicast_session = 1
                sent_half_cycle_multicast = False
                while unicast_session < 3:
                    raw, addr = server.recvfrom(65535)
                    msg = wire.decode(raw)
                    if msg.entries[0]['service'] != SERVICE:
                        continue
                    seen_find_sessions.append((msg.request, bool(msg.flags & 0x80)))
                    if unicast_session == 1 and not sent_half_cycle_multicast:
                        sent_half_cycle_multicast = True
                        multicast_session += 1
                        server.sendto(
                            wire.discovery([offer_entry], offer_options, session=multicast_session, flags=0xc0),
                            (GROUP, sd_port),
                        )
                        continue
                    unicast_session += 1
                    server.sendto(
                        wire.discovery([offer_entry], offer_options, session=unicast_session, flags=0xc0),
                        addr,
                    )

            thread = threading.Thread(target=responder, daemon=True)
            thread.start()
            disc.session_wrap(3, udp_port, tcp_port)
            thread.join(timeout=2.0)
            self.assertFalse(thread.is_alive())
            self.assertEqual(disc.record['checked_unicast_offers'], 3)
            self.assertEqual(disc.record['multicast_find_responses'], 1)
            self.assertEqual(seen_find_sessions, [(2, True), (3, True), (4, True), (5, True)])
