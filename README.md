![Supported Python versions](https://img.shields.io/badge/python-3.8+-blue.svg?style=flat-square&logo=python)
![License](https://img.shields.io/badge/license-GNU-green.svg?style=flat-square&logo=gnu)

# **HomePwn - Swiss Army Knife for Pentesting of IoT Devices**

```
.__                         __________                
|  |__   ____   _____   ____\______   \__  _  ______  
|  |  \ /  _ \ /     \_/ __ \|     ___/\ \/ \/ /    \ 
|   Y  (  <_> )  Y Y  \  ___/|    |     \     /   |  \
|___|  /\____/|__|_|  /\___  >____|      \/\_/|___|  /
     \/             \/     \/                      \/ 


       ☠ HomePwn - IoT Pentesting & Ethical Hacking ☠                 

      Created with ♥  by: 'Ideas Locas (CDO Telefonica)'
                          'Sacriphanius DEV'
```

**HomePwn** is a modular IoT security auditing and penetration testing framework designed to discover devices in home, office, and industrial environments, fingerprint them by brand/model, estimate proximity, and assess their security posture across wireless and IP-based protocols.

---

## Key Features

### 1. Device Fingerprinting & RSSI Distance Estimation
* **BLE & Wi-Fi Fingerprinting (`utils/fingerprint.py`, `utildata/signatures.json`):** Identifies devices by Manufacturer Company ID, Service UUID, MAC OUI, and device name/SSID patterns.
* **Supported Device Categories:**
  * **Trackers:** Apple AirTag / Find My, Samsung SmartTag, Tile, Google / Chipolo
  * **Mesh / LoRa:** Meshtastic, MeshCore
  * **Drones & Action Cameras:** DJI, Parrot, GoPro, Insta360, Dashcams (70mai / VIOFO)
  * **Smart Glasses & XR:** Meta Ray-Ban, Meta Quest, Snap Spectacles
  * **Smart Vacuums:** Roborock, Dreame, Xiaomi Mi Robot, iRobot Roomba, Ecovacs, Eufy
  * **Smart Home & IIoT:** Shelly, Tuya / Espressif, Teltonika, MikroTik
  * **POS, Medical (IoMT) & Automotive (EV):** Square, PAX/Verifone/Ingenico, Dexcom, FreeStyle Libre, Tesla, BYD, OBD-II
  * **Pentest Tools:** Flipper Zero, Pwnagotchi, WiFi Pineapple
* **Proximity Estimation:** Displays estimated distance in meters next to RSSI values in BLE scan tables (e.g., `[-59 dB (~1.0 m)]`).

### 2. Modern IoT Audit Modules
* `discovery/tls-audit` — Audits TLS/SSL versions, cipher suites, weak protocols, and certificate metadata.
* `discovery/iot-default-audit` — Probes common Smart Home, IIoT, and EV OCPP ports (`80`, `443`, `1883`, `8883`, `554`, `9000`).
* `camera/rtsp-probe` — Checks IP cameras for exposed RTSP streams and authentication enforcement.
* `ble/tracker-audit` — Analyzes repeated BLE tracker sightings for potential unwanted tracking.
* `ble/meshtastic-audit` — Detects weak default BLE PINs and default/unencrypted channel configurations.
* `ble/smart-glasses-audit` — Evaluates BLE identifier leakage and unencrypted Wi-Fi transfer AP risks.
* `ble/ble-pairing-audit` — Audits BLE pairing modes (`just_works`) and unauthenticated writable GATT characteristics.
* `wifi/drone-audit` — Checks drone/camera Wi-Fi AP encryption and exposed service ports.

### 3. Headless CLI, Playbooks & Reporting
* **Headless Execution:** Run individual modules or automated YAML/JSON playbooks directly from the command line.
* **SQLite Workspace (`utils/workspace.py`):** Persists discovered devices and audit findings in `utildata/workspace.db`.
* **Multi-Format Export (`utils/reporter.py`):** Export audit reports to **JSON**, **CSV**, **Markdown**, and **HTML**.

---

## Installation

### Local Setup (Linux / Python 3.8+)
```bash
sudo apt-get update
sudo apt-get install -y libglib2.0-dev nmap arp-scan tcpdump
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Docker Setup
```bash
docker compose up --build
```

---

## Usage

### Interactive Shell
```bash
sudo .venv/bin/python3 homePwn.py
```
Inside the console:
```text
homePwn >> load discovery/ble
homePwn >> show
homePwn >> set interface hci0
homePwn >> run
```

### Headless CLI
```bash
# List all available modules
python3 homePwn.py --list-modules

# Run a module directly
python3 homePwn.py --module discovery/tls-audit --set host=192.168.1.1 --set port=443

# Run an automated playbook and export an HTML report
python3 homePwn.py --playbook audit.json --export html:reports/audit.html
```

---

## Running Tests
```bash
python3 -m unittest discover -s tests -v
```

---

## Authors & Contributors
* **Ideas Locas (CDO - Telefónica)** — Original creators (`ideaslocas@telefonica.com`)
* **Sacriphanius DEV** — Fingerprinting engine, modern IoT audit modules, headless CLI, workspace/reporting, and Docker support

## License
This project is licensed under the GNU General Public License — see [LICENSE.md](LICENSE.md) for details.
