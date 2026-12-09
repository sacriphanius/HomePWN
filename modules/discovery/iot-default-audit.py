import socket
from typing import Any, Dict, List
IOT_AUDIT_PORTS = {80: 'http_admin', 443: 'https_admin', 1883: 'mqtt_unencrypted', 8883: 'mqtt_tls', 554: 'rtsp_stream', 9000: 'ocpp_ws'}

def audit_iot_ports(host: str, timeout: float=1.0) -> Dict[str, Any]:
    exposed: List[Dict[str, Any]] = []
    for port, service in IOT_AUDIT_PORTS.items():
        try:
            with socket.create_connection((host, port), timeout=timeout):
                exposed.append({'port': port, 'service': service})
        except OSError:
            continue
    return {'host': host, 'exposed_services': exposed, 'unencrypted_services': [s['service'] for s in exposed if s['port'] in {80, 1883, 554, 9000}]}

def run_headless(options: Dict[str, Any]) -> Dict[str, Any]:
    host = str(options.get('host', ''))
    if not host:
        raise ValueError("Option 'host' is required.")
    timeout = float(options.get('timeout', 1.0))
    return audit_iot_ports(host, timeout=timeout)
