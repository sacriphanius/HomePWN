from typing import Any, Dict, List

def analyze_tracker_observations(observations: List[Dict[str, Any]], min_sightings: int=3) -> Dict[str, Any]:
    by_mac: Dict[str, List[Dict[str, Any]]] = {}
    for obs in observations:
        mac = str(obs.get('mac', '')).upper()
        if mac:
            by_mac.setdefault(mac, []).append(obs)
    alerts: List[Dict[str, Any]] = []
    for mac, sightings in by_mac.items():
        if len(sightings) >= min_sightings:
            alerts.append({'mac': mac, 'brand': sightings[0].get('brand', 'Unknown'), 'sightings': len(sightings), 'risk': 'potential_unwanted_tracking'})
    return {'total_observations': len(observations), 'unique_trackers': len(by_mac), 'alerts': alerts}

def run_headless(options: Dict[str, Any]) -> Dict[str, Any]:
    observations = options.get('observations', [])
    min_sightings = int(options.get('min_sightings', 3))
    return analyze_tracker_observations(observations, min_sightings=min_sightings)
