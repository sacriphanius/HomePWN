import unittest

from utils.fingerprint import DeviceFingerprinter, estimate_distance, format_device_entry


class TestDeviceFingerprinter(unittest.TestCase):
    def setUp(self) -> None:
        self.fp = DeviceFingerprinter("utildata/signatures.json")

    def test_ble_trackers(self) -> None:
        airtag = self.fp.match_ble(company_id="0x004C")
        self.assertIsNotNone(airtag)
        self.assertEqual(airtag.category, "Tracker")
        self.assertEqual(airtag.brand, "Apple")

        tile = self.fp.match_ble(service_uuids=["0xFEED"])
        self.assertIsNotNone(tile)
        self.assertEqual(tile.brand, "Tile")

    def test_ble_mesh_and_glasses(self) -> None:
        meshtastic = self.fp.match_ble(service_uuids=["6ba1b218-15a8-461f-9fa8-5dcae273eafd"])
        self.assertIsNotNone(meshtastic)
        self.assertEqual(meshtastic.brand, "Meshtastic")

        meshcore = self.fp.match_ble(name="MeshCore-AB12")
        self.assertIsNotNone(meshcore)
        self.assertEqual(meshcore.brand, "MeshCore")

        meta_glasses = self.fp.match_ble(name="Ray-Ban Meta 0042", company_id="0x01AB")
        self.assertIsNotNone(meta_glasses)
        self.assertEqual(meta_glasses.category, "Smart Glasses & XR")
        self.assertEqual(meta_glasses.brand, "Meta")

    def test_ble_pentest_medical_automotive(self) -> None:
        flipper = self.fp.match_ble(name="Flipper Zero")
        self.assertIsNotNone(flipper)
        self.assertEqual(flipper.category, "Pentest Tool")

        dexcom = self.fp.match_ble(name="DexcomG7")
        self.assertIsNotNone(dexcom)
        self.assertEqual(dexcom.category, "Medical / IoMT")

        tesla = self.fp.match_ble(name="S1234567890abcdefC")
        self.assertIsNotNone(tesla)
        self.assertEqual(tesla.brand, "Tesla")

    def test_wifi_drones_and_iot(self) -> None:
        dji = self.fp.match_wifi(ssid="DJI-Mavic3-9912")
        self.assertIsNotNone(dji)
        self.assertEqual(dji.category, "Drone")
        self.assertEqual(dji.brand, "DJI")

        teltonika = self.fp.match_wifi(mac="00:1E:42:11:22:33")
        self.assertIsNotNone(teltonika)
        self.assertEqual(teltonika.brand, "Teltonika")

        pwnagotchi = self.fp.match_wifi(ssid="pwnagotchi")
        self.assertIsNotNone(pwnagotchi)
        self.assertEqual(pwnagotchi.category, "Pentest Tool")

    def test_distance_estimation_and_formatting(self) -> None:
        self.assertEqual(estimate_distance(-59, tx_power=-59), 1.0)
        self.assertGreater(estimate_distance(-79, tx_power=-59), 5.0)

        airtag = self.fp.match_ble(company_id="0x004C")
        formatted = format_device_entry(airtag, "AA:BB:CC:DD:EE:FF", rssi=-59)
        self.assertIn("[Tracker] Apple - AirTag / Find My Accessory", formatted)
        self.assertIn("(~1.0 m)", formatted)

        unknown = format_device_entry(None, "11:22:33:44:55:66", rssi=-79)
        self.assertTrue(unknown.startswith("11:22:33:44:55:66 (~"))

    def test_smart_vacuums(self) -> None:
        roborock = self.fp.match_wifi(ssid="roborock-vacuum-s7_miap1234")
        self.assertIsNotNone(roborock)
        self.assertEqual(roborock.category, "Smart Vacuum")

        roomba = self.fp.match_ble(name="Roomba-1234")
        self.assertIsNotNone(roomba)
        self.assertEqual(roomba.category, "Smart Vacuum")

    def test_byd_windows_and_oui_lookup(self) -> None:
        byd = self.fp.match_ble(name="BYD BLE3")
        self.assertIsNotNone(byd)
        self.assertEqual(byd.brand, "BYD")

        win = self.fp.match_ble(name="LAPTOP-SV6711F")
        self.assertIsNotNone(win)
        self.assertEqual(win.category, "Computer")

        self.assertEqual(self.fp.lookup_oui("60:60:1F:11:22:33"), "DJI")


if __name__ == "__main__":
    unittest.main()
