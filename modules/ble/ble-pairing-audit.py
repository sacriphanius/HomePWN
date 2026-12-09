from typing import Any, Dict, List

def audit_ble_pairing(device_name: str, category: str, pairing_mode: str='just_works', writable_gatt_without_auth: bool=False) -> Dict[str, Any]:
    issues: List[str] = []
    if pairing_mode.lower() in {'just_works', 'none'}:
        issues.append('mitm_vulnerable_pairing')
    if writable_gatt_without_auth:
        issues.append('unauthenticated_gatt_write')
    return {'device_name': device_name, 'category': category, 'pairing_mode': pairing_mode, 'issues': issues, 'risk': 'high' if issues else 'low'}

def run_headless(options: Dict[str, Any]) -> Dict[str, Any]:
    device_name = str(options.get('device_name', 'Unknown'))
    category = str(options.get('category', 'Generic'))
    pairing_mode = str(options.get('pairing_mode', 'just_works'))
    writable = str(options.get('writable_gatt_without_auth', 'false')).lower() == 'true'
    return audit_ble_pairing(device_name, category=category, pairing_mode=pairing_mode, writable_gatt_without_auth=writable)
