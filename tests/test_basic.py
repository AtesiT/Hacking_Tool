"""Базовые тесты Sentinel. Запуск: python3 -m unittest discover -s tests -v"""
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from sentinel.core.profiles import PROFILES
from sentinel.core.report import Report
from sentinel.core.targets import MAX_HOSTS, parse_target
from sentinel.modules import passlab, portscan, vulncheck


class TestProfiles(unittest.TestCase):
    def test_three_profiles(self):
        self.assertEqual(set(PROFILES), {"stealth", "normal", "loud"})

    def test_stealth_quieter_than_loud(self):
        s, n, l = PROFILES["stealth"], PROFILES["normal"], PROFILES["loud"]
        self.assertLess(s.threads, n.threads)
        self.assertLess(n.threads, l.threads)
        self.assertGreater(s.delay_max, l.delay_max)


class TestTargets(unittest.TestCase):
    def test_single_ip(self):
        t = parse_target("192.168.1.1")
        self.assertEqual(t.ips, ["192.168.1.1"])
        self.assertFalse(t.public)

    def test_loopback_private(self):
        self.assertFalse(parse_target("127.0.0.1").public)

    def test_public_flag(self):
        self.assertTrue(parse_target("8.8.8.8").public)

    def test_cidr_30(self):
        t = parse_target("192.168.1.0/30")
        self.assertEqual(len(t.ips), 2)  # хосты без сети/бродкаста

    def test_cidr_too_big(self):
        with self.assertRaises(ValueError):
            parse_target(f"10.0.0.0/{32 - (MAX_HOSTS.bit_length())}")  # /23 = 510... ок
        with self.assertRaises(ValueError):
            parse_target("10.0.0.0/16")

    def test_range(self):
        t = parse_target("192.168.1.1-5")
        self.assertEqual(t.ips, [f"192.168.1.{i}" for i in range(1, 6)])

    def test_garbage(self):
        with self.assertRaises(ValueError):
            parse_target("не пойми что !!!")


class TestPortscanLocal(unittest.TestCase):
    def test_open_and_closed(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = srv.getsockname()[1]
        stop = threading.Event()

        def serve():
            srv.settimeout(0.5)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                    conn.sendall(b"TEST-BANNER 1.0\r\n")
                    conn.close()
                except socket.timeout:
                    pass

        th = threading.Thread(target=serve, daemon=True)
        th.start()
        try:
            prof = PROFILES["normal"]
            r_open = portscan.scan_one("127.0.0.1", open_port, prof)
            self.assertTrue(r_open.is_open)
            self.assertIn("TEST-BANNER", r_open.banner)
            # заведомо закрытый порт
            tmp = socket.socket()
            tmp.bind(("127.0.0.1", 0))
            closed = tmp.getsockname()[1]
            tmp.close()
            r_closed = portscan.scan_one("127.0.0.1", closed, prof)
            self.assertFalse(r_closed.is_open)
        finally:
            stop.set()
            th.join(timeout=3)
            srv.close()


class TestVulncheck(unittest.TestCase):
    def test_telnet_high(self):
        res = [portscan.PortResult(port=23, is_open=True, service="Telnet", banner="")]
        found = vulncheck.assess("10.0.0.1", res)
        self.assertTrue(any(f["severity"] == "high" and "Telnet" in f["title"] for f in found))

    def test_old_ssh(self):
        res = [portscan.PortResult(port=22, is_open=True, service="SSH",
                                   banner="SSH-2.0-OpenSSH_6.6 Debian")]
        found = vulncheck.assess("10.0.0.1", res)
        self.assertTrue(any("OpenSSH 6.6" in f["title"] for f in found))

    def test_docker_critical(self):
        res = [portscan.PortResult(port=2375, is_open=True, service="Docker API", banner="")]
        found = vulncheck.assess("10.0.0.1", res)
        self.assertTrue(any(f["severity"] == "critical" for f in found))


class TestPasslab(unittest.TestCase):
    def test_weak_in_dict(self):
        weak = passlab.load_weak_passwords()
        self.assertGreater(len(weak), 50)
        res = passlab.audit_password("123456", weak)
        self.assertIsNotNone(res["rank"])
        self.assertLessEqual(res["score"], 1)

    def test_strong_password(self):
        weak = passlab.load_weak_passwords()
        res = passlab.audit_password("xK9#mQ2$vL8@nR4!tP7%", weak)
        self.assertGreaterEqual(res["score"], 4)
        self.assertIsNone(res["rank"])

    def test_pin_demo(self):
        stat = passlab.demo_bruteforce_pin(2)
        self.assertEqual(stat["found"], stat["target"])
        self.assertLessEqual(stat["attempts"], 100)


class TestReport(unittest.TestCase):
    def test_save_all_formats(self):
        rep = Report(profile="test")
        rep.note_target("127.0.0.1")
        rep.add("portscan", "127.0.0.1", "high", "Тестовая находка",
                detail="детали", recommendation="совет")
        with tempfile.TemporaryDirectory() as d:
            saved = rep.save(Path(d) / "r")
            self.assertEqual(len(saved), 3)
            md = (Path(d) / "r.md").read_text(encoding="utf-8")
            self.assertIn("Тестовая находка", md)


if __name__ == "__main__":
    unittest.main()
