import socket
from typing import Any, Dict

def probe_rtsp(host: str, port: int=554, path: str='/', timeout: float=5.0) -> Dict[str, Any]:
    request = f'OPTIONS rtsp://{host}:{port}{path} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: HomePWN-RTSP-Probe\r\n\r\n'.encode('ascii')
    with socket.create_connection((host, int(port)), timeout=timeout) as sock:
        sock.sendall(request)
        response = sock.recv(4096).decode('utf-8', errors='replace')
    status_line = response.splitlines()[0] if response else ''
    requires_auth = '401' in status_line
    return {'host': host, 'port': int(port), 'path': path, 'rtsp_exposed': bool(status_line.startswith('RTSP/')), 'status_line': status_line, 'requires_auth': requires_auth}

def run_headless(options: Dict[str, Any]) -> Dict[str, Any]:
    host = options.get('host')
    if not host:
        raise ValueError("Option 'host' is required.")
    port = int(options.get('port', 554))
    path = str(options.get('path', '/'))
    timeout = float(options.get('timeout', 5.0))
    return probe_rtsp(host, port=port, path=path, timeout=timeout)
