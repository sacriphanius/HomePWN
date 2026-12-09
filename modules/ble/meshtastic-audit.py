from typing import Any, Dict, List
DEFAULT_MESHTASTIC_PINS = {'123456', '000000', '111111'}
DEFAULT_MESHTASTIC_PSK = 'AQ=='

def audit_meshtastic_node(node_name: str, ble_pin: str='', psk: str='', encrypted: bool=True) -> Dict[str, Any]:
    findings: List[str] = []
    if ble_pin in DEFAULT_MESHTASTIC_PINS:
        findings.append('weak_default_ble_pin')
    if not encrypted or psk == DEFAULT_MESHTASTIC_PSK:
        findings.append('default_or_unencrypted_channel')
    return {'node_name': node_name, 'findings': findings, 'secure': len(findings) == 0}

def run_headless(options: Dict[str, Any]) -> Dict[str, Any]:
    node_name = str(options.get('node_name', 'Meshtastic-Node'))
    ble_pin = str(options.get('ble_pin', ''))
    psk = str(options.get('psk', ''))
    encrypted = str(options.get('encrypted', 'true')).lower() != 'false'
    return audit_meshtastic_node(node_name, ble_pin=ble_pin, psk=psk, encrypted=encrypted)
