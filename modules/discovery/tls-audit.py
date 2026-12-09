import socket
import ssl
from typing import Any, Dict

def audit_tls_endpoint(host: str, port: int=443, timeout: float=5.0) -> Dict[str, Any]:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, int(port)), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert(binary_form=False) or {}
            version = ssock.version()
            cipher = ssock.cipher()
            weak_protocol = version in {'SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1'}
            return {'host': host, 'port': int(port), 'tls_version': version, 'cipher': cipher[0] if cipher else None, 'weak_protocol': weak_protocol, 'subject': cert.get('subject'), 'issuer': cert.get('issuer'), 'notAfter': cert.get('notAfter')}

def run_headless(options: Dict[str, Any]) -> Dict[str, Any]:
    host = options.get('host')
    if not host:
        raise ValueError("Option 'host' is required.")
    port = int(options.get('port', 443))
    timeout = float(options.get('timeout', 5.0))
    return audit_tls_endpoint(host, port=port, timeout=timeout)
