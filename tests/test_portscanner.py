import socket
import unittest

from portscanner.cli import expand_targets, parse_ports
from portscanner.scanner import scan


class ParsePortsTests(unittest.TestCase):
    def test_single_port(self):
        self.assertEqual(parse_ports("80"), [80])

    def test_list_and_range(self):
        self.assertEqual(parse_ports("22,80,1000-1002"), [22, 80, 1000, 1001, 1002])

    def test_duplicates_are_removed(self):
        self.assertEqual(parse_ports("80,80,79-80"), [79, 80])

    def test_range_with_spaces(self):
        self.assertEqual(parse_ports(" 20 - 22 "), [20, 21, 22])

    def test_invalid_range(self):
        with self.assertRaises(ValueError):
            parse_ports("100-50")

    def test_out_of_bounds(self):
        with self.assertRaises(ValueError):
            parse_ports("70000")

    def test_empty(self):
        with self.assertRaises(ValueError):
            parse_ports(" , ")

    def test_named_port(self):
        try:
            socket.getservbyname("http", "tcp")
        except OSError:
            self.skipTest("tabla de servicios no disponible")
        self.assertEqual(parse_ports("http"), [80])

    def test_top(self):
        ports = parse_ports("top")
        self.assertIn(22, ports)
        self.assertIn(443, ports)


class ExpandTargetsTests(unittest.TestCase):
    def test_single_ip(self):
        self.assertEqual(expand_targets("127.0.0.1"), ["127.0.0.1"])

    def test_cidr(self):
        self.assertEqual(
            expand_targets("192.168.1.0/30"), ["192.168.1.1", "192.168.1.2"]
        )

    def test_unresolvable(self):
        with self.assertRaises(ValueError):
            expand_targets("host.invalid")


class ScanTests(unittest.TestCase):
    def _listening_socket(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        self.addCleanup(server.close)
        return server, server.getsockname()[1]

    def test_open_port_is_detected(self):
        _, port = self._listening_socket()
        results = scan(["127.0.0.1"], [port], timeout=0.2, workers=1)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].state, "open")

    def test_closed_port_is_detected(self):
        server, port = self._listening_socket()
        server.close()
        results = scan(["127.0.0.1"], [port], timeout=0.2, workers=1)
        self.assertEqual(results[0].state, "closed")


if __name__ == "__main__":
    unittest.main()
