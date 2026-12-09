import socket
from typing import Any, Dict, List
COMMON_DRONE_PORTS = [21, 23, 80, 443, 554, 8080]

def audit_drone_ap(ssid: str, encryption: str='WPA2', host: str='', timeout: float=1.0) -> Dict[str, Any]:
    issues: List[str] = []
    enc_upper = encryption.strip().upper()
    if enc_upper in {'OPEN', 'NONE', 'WEP'}:
        issues.append(f'weak_wifi_encryption:{enc_upper}')
    open_ports: List[int] = []
    if host:
        for port in COMMON_DRONE_PORTS:
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    open_ports.append(port)
            except OSError:
                continue
    return {'ssid': ssid, 'encryption': enc_upper, 'open_ports': open_ports, 'issues': issues}

def run_headless(options: Dict[str, Any]) -> Dict[str, Any]:
    ssid = str(options.get('ssid', ''))
    if not ssid:
        raise ValueError("Option 'ssid' is required.")
    encryption = str(options.get('encryption', 'WPA2'))
    host = str(options.get('host', ''))
    timeout = float(options.get('timeout', 1.0))
    return audit_drone_ap(ssid, encryption=encryption, host=host, timeout=timeout)
