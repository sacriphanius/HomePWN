import importlib.util
import unittest
from unittest.mock import MagicMock, patch


def _load(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestIoTAuditModules(unittest.TestCase):
    def test_tracker_audit(self) -> None:
        mod = _load("modules/ble/tracker-audit.py", "tracker_audit")
        obs = [
            {"mac": "AA:BB:CC:11:22:33", "brand": "Apple"},
            {"mac": "AA:BB:CC:11:22:33", "brand": "Apple"},
            {"mac": "AA:BB:CC:11:22:33", "brand": "Apple"},
        ]
        res = mod.run_headless({"observations": obs, "min_sightings": 3})
        self.assertEqual(len(res["alerts"]), 1)
        self.assertEqual(res["alerts"][0]["risk"], "potential_unwanted_tracking")

    def test_meshtastic_audit(self) -> None:
        mod = _load("modules/ble/meshtastic-audit.py", "meshtastic_audit")
        res = mod.run_headless({"node_name": "Meshtastic_1234", "ble_pin": "123456", "psk": "AQ=="})
        self.assertFalse(res["secure"])
        self.assertIn("weak_default_ble_pin", res["findings"])
        self.assertIn("default_or_unencrypted_channel", res["findings"])

    def test_drone_audit(self) -> None:
        mod = _load("modules/wifi/drone-audit.py", "drone_audit")
        res = mod.run_headless({"ssid": "TELLO-123456", "encryption": "OPEN"})
        self.assertIn("weak_wifi_encryption:OPEN", res["issues"])

    def test_smart_glasses_audit(self) -> None:
        mod = _load("modules/ble/smart-glasses-audit.py", "smart_glasses_audit")
        res = mod.run_headless({"device_name": "Ray-Ban Meta", "wifi_transfer_ap_open": "true"})
        self.assertEqual(res["privacy_risk"], "high")
        self.assertIn("unencrypted_wifi_transfer_ap", res["findings"])

    def test_iot_default_audit_mocked(self) -> None:
        mod = _load("modules/discovery/iot-default-audit.py", "iot_default_audit")
        mock_sock = MagicMock()
        mock_sock.__enter__.return_value = mock_sock
        with patch("socket.create_connection", return_value=mock_sock):
            res = mod.run_headless({"host": "192.168.1.10"})
            self.assertIn("mqtt_unencrypted", res["unencrypted_services"])

    def test_ble_pairing_audit(self) -> None:
        mod = _load("modules/ble/ble-pairing-audit.py", "ble_pairing_audit")
        res = mod.run_headless(
            {
                "device_name": "OBDII",
                "category": "Automotive / EV",
                "pairing_mode": "just_works",
                "writable_gatt_without_auth": "true",
            }
        )
        self.assertEqual(res["risk"], "high")
        self.assertIn("mitm_vulnerable_pairing", res["issues"])
        self.assertIn("unauthenticated_gatt_write", res["issues"])


if __name__ == "__main__":
    unittest.main()
