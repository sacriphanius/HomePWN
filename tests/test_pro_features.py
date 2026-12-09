import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import homePwn
from utils.playbook import PlaybookRunner
from utils.reporter import ReportExporter
from utils.workspace import WorkspaceManager


def _load_module(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestWorkspaceAndReporter(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "workspace.db")
        self.ws = WorkspaceManager(self.db_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_workspace_crud(self) -> None:
        dev_id = self.ws.add_device(ip="192.168.1.50", mac="AA:BB:CC:DD:EE:FF", vendor="Espressif", protocol="WiFi")
        self.assertGreater(dev_id, 0)
        devices = self.ws.list_devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["ip"], "192.168.1.50")

        self.ws.add_finding(
            module="discovery/tls-audit",
            target="192.168.1.50:443",
            title="Weak TLSv1.0 enabled",
            severity="high",
            device_id=dev_id,
        )
        self.assertEqual(len(self.ws.list_findings()), 1)
        self.assertEqual(len(self.ws.list_findings(severity="high")), 1)
        self.assertEqual(len(self.ws.list_findings(severity="low")), 0)

        self.ws.clear()
        self.assertEqual(self.ws.list_devices(), [])
        self.assertEqual(self.ws.list_findings(), [])

    def test_report_exports(self) -> None:
        self.ws.add_device(ip="10.0.0.5", protocol="RTSP")
        self.ws.add_finding(module="camera/rtsp-probe", target="10.0.0.5:554", title="RTSP exposed", severity="medium")
        exporter = ReportExporter(self.ws)

        json_path = exporter.export_json(str(Path(self.tmp.name) / "report.json"))
        csv_path = exporter.export_csv(str(Path(self.tmp.name) / "report.csv"))
        md_path = exporter.export_markdown(str(Path(self.tmp.name) / "report.md"))
        html_path = exporter.export_html(str(Path(self.tmp.name) / "report.html"))

        data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(len(data["devices"]), 1)
        self.assertEqual(len(data["findings"]), 1)
        self.assertIn("RTSP exposed", csv_path.read_text(encoding="utf-8"))
        self.assertIn("# HomePWN Security Audit Report", md_path.read_text(encoding="utf-8"))
        self.assertIn("<title>HomePWN Audit Report</title>", html_path.read_text(encoding="utf-8"))


class TestPlaybookAndCLI(unittest.TestCase):
    def test_playbook_runner_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pb_path = Path(tmp) / "audit.json"
            pb_path.write_text(
                json.dumps({"steps": [{"module": "discovery/tls-audit", "options": {"host": "127.0.0.1"}}]}),
                encoding="utf-8",
            )
            calls = []
            runner = PlaybookRunner(lambda m, o: calls.append((m, o)) or {"ok": True})
            results = runner.run(str(pb_path))
            self.assertEqual(len(results), 1)
            self.assertEqual(calls[0][0], "discovery/tls-audit")

    def test_cli_discover_and_export(self) -> None:
        mods = homePwn.discover_modules("modules")
        self.assertIn("discovery/tls-audit", mods)
        self.assertIn("camera/rtsp-probe", mods)
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "ws.db")
            out = str(Path(tmp) / "out.json")
            rc = homePwn.main(["--db", db, "--export", f"json:{out}"])
            self.assertEqual(rc, 0)
            self.assertTrue(Path(out).exists())


class TestModernModules(unittest.TestCase):
    def test_tls_audit_mocked(self) -> None:
        tls_mod = _load_module("modules/discovery/tls-audit.py", "tls_audit")
        mock_ssock = MagicMock()
        mock_ssock.version.return_value = "TLSv1.3"
        mock_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_ssock.getpeercert.return_value = {"notAfter": "Dec 31 23:59:59 2027 GMT"}
        mock_ssock.__enter__.return_value = mock_ssock

        mock_sock = MagicMock()
        mock_sock.__enter__.return_value = mock_sock

        with patch("socket.create_connection", return_value=mock_sock), patch(
            "ssl.SSLContext.wrap_socket", return_value=mock_ssock
        ):
            res = tls_mod.run_headless({"host": "192.168.1.1", "port": 443})
            self.assertEqual(res["tls_version"], "TLSv1.3")
            self.assertFalse(res["weak_protocol"])

    def test_rtsp_probe_mocked(self) -> None:
        rtsp_mod = _load_module("modules/camera/rtsp-probe.py", "rtsp_probe")
        mock_sock = MagicMock()
        mock_sock.recv.return_value = b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n\r\n"
        mock_sock.__enter__.return_value = mock_sock

        with patch("socket.create_connection", return_value=mock_sock):
            res = rtsp_mod.run_headless({"host": "192.168.1.20", "port": 554})
            self.assertTrue(res["rtsp_exposed"])
            self.assertTrue(res["requires_auth"])


if __name__ == "__main__":
    unittest.main()
