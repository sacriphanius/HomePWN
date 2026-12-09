import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

def estimate_distance(rssi: int, tx_power: int=-59, n: float=2.0) -> float:
    if rssi == 0:
        return -1.0
    distance = 10 ** ((tx_power - rssi) / (10.0 * n))
    return round(distance, 2)

def format_device_entry(match: Optional['DeviceMatch'], fallback_label: str, rssi: Optional[int]=None, tx_power: int=-59) -> str:
    base = f'[{match.category}] {match.brand} - {match.model}' if match else fallback_label
    if rssi is not None:
        dist = estimate_distance(rssi, tx_power=tx_power)
        if dist >= 0:
            return f'{base} (~{dist:.1f} m)'
    return base

@dataclass
class DeviceMatch:
    category: str
    brand: str
    model: str
    matched_by: str
    confidence: str = 'high'

class DeviceFingerprinter:

    def __init__(self, signatures_path: str='utildata/signatures.json') -> None:
        path = Path(signatures_path)
        data: Dict[str, Any] = json.loads(path.read_text(encoding='utf-8'))
        self.ble_signatures: List[Dict[str, Any]] = data.get('ble_signatures', [])
        self.wifi_signatures: List[Dict[str, Any]] = data.get('wifi_signatures', [])

    @staticmethod
    def _norm_hex(value: str) -> str:
        return value.strip().lower()

    @staticmethod
    def _norm_oui(mac: str) -> str:
        cleaned = mac.strip().upper().replace('-', ':')
        return cleaned[:8]

    def match_ble(self, name: Optional[str]=None, company_id: Optional[str]=None, service_uuids: Optional[List[str]]=None, mac: Optional[str]=None) -> Optional[DeviceMatch]:
        norm_company = self._norm_hex(company_id) if company_id else None
        norm_uuids = {self._norm_hex(u) for u in service_uuids or []}
        norm_oui = self._norm_oui(mac) if mac else None
        for sig in self.ble_signatures:
            if name:
                for pattern in sig.get('name_patterns', []):
                    if re.search(pattern, name, re.IGNORECASE):
                        return DeviceMatch(category=sig['category'], brand=sig['brand'], model=sig['model'], matched_by=f'name:{name}', confidence='high')
            sig_uuids = {self._norm_hex(u) for u in sig.get('service_uuids', [])}
            if norm_uuids and sig_uuids & norm_uuids:
                matched_uuid = sorted(sig_uuids & norm_uuids)[0]
                return DeviceMatch(category=sig['category'], brand=sig['brand'], model=sig['model'], matched_by=f'uuid:{matched_uuid}', confidence='high')
            sig_companies = {self._norm_hex(c) for c in sig.get('company_ids', [])}
            if norm_company and norm_company in sig_companies:
                return DeviceMatch(category=sig['category'], brand=sig['brand'], model=sig['model'], matched_by=f'company_id:{norm_company}', confidence='medium')
            sig_ouis = {o.upper() for o in sig.get('ouis', [])}
            if norm_oui and norm_oui in sig_ouis:
                return DeviceMatch(category=sig['category'], brand=sig['brand'], model=sig['model'], matched_by=f'oui:{norm_oui}', confidence='medium')
        return None

    def lookup_oui(self, mac: Optional[str]) -> Optional[str]:
        if not mac:
            return None
        norm_oui = self._norm_oui(mac)
        for sig in self.ble_signatures + self.wifi_signatures:
            if norm_oui in {o.upper() for o in sig.get('ouis', [])}:
                return sig['brand']
        oui_file = Path('utildata/oui.txt')
        if oui_file.exists():
            prefix = norm_oui.replace(':', '-')
            for line in oui_file.read_text(encoding='utf-8', errors='ignore').splitlines():
                if line.upper().startswith(prefix):
                    parts = line.split('\t')
                    if len(parts) >= 2:
                        return parts[-1].strip()
        return None

    def match_wifi(self, ssid: Optional[str]=None, mac: Optional[str]=None) -> Optional[DeviceMatch]:
        norm_oui = self._norm_oui(mac) if mac else None
        for sig in self.wifi_signatures:
            if ssid:
                for pattern in sig.get('ssid_patterns', []):
                    if re.search(pattern, ssid, re.IGNORECASE):
                        return DeviceMatch(category=sig['category'], brand=sig['brand'], model=sig['model'], matched_by=f'ssid:{ssid}', confidence='high')
            sig_ouis = {o.upper() for o in sig.get('ouis', [])}
            if norm_oui and norm_oui in sig_ouis:
                return DeviceMatch(category=sig['category'], brand=sig['brand'], model=sig['model'], matched_by=f'oui:{norm_oui}', confidence='medium')
        return None

    def lookup_oui(self, mac: Optional[str]) -> Optional[str]:
        if not mac:
            return None
        norm_oui = self._norm_oui(mac)
        for sig in self.ble_signatures + self.wifi_signatures:
            if norm_oui in {o.upper() for o in sig.get('ouis', [])}:
                return sig['brand']
        oui_file = Path('utildata/oui.txt')
        if oui_file.exists():
            prefix = norm_oui.replace(':', '-')
            for line in oui_file.read_text(encoding='utf-8', errors='ignore').splitlines():
                if line.upper().startswith(prefix):
                    parts = line.split('\t')
                    if len(parts) >= 2:
                        return parts[-1].strip()
        return None
