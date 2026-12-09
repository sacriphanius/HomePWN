import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

class WorkspaceManager:

    def __init__(self, db_path: str='utildata/workspace.db') -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript("\n                CREATE TABLE IF NOT EXISTS devices (\n                    id INTEGER PRIMARY KEY AUTOINCREMENT,\n                    ip TEXT,\n                    mac TEXT,\n                    vendor TEXT,\n                    hostname TEXT,\n                    protocol TEXT,\n                    os_guess TEXT,\n                    notes TEXT,\n                    discovered_at TEXT NOT NULL\n                );\n                CREATE TABLE IF NOT EXISTS findings (\n                    id INTEGER PRIMARY KEY AUTOINCREMENT,\n                    device_id INTEGER,\n                    module TEXT NOT NULL,\n                    target TEXT NOT NULL,\n                    severity TEXT NOT NULL DEFAULT 'info',\n                    title TEXT NOT NULL,\n                    details TEXT,\n                    created_at TEXT NOT NULL,\n                    FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE SET NULL\n                );\n                ")

    def add_device(self, ip: Optional[str]=None, mac: Optional[str]=None, vendor: Optional[str]=None, hostname: Optional[str]=None, protocol: Optional[str]=None, os_guess: Optional[str]=None, notes: Optional[str]=None) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute('\n                INSERT INTO devices (ip, mac, vendor, hostname, protocol, os_guess, notes, discovered_at)\n                VALUES (?, ?, ?, ?, ?, ?, ?, ?)\n                ', (ip, mac, vendor, hostname, protocol, os_guess, notes, now))
            return int(cur.lastrowid)

    def list_devices(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute('SELECT * FROM devices ORDER BY id DESC').fetchall()
            return [dict(r) for r in rows]

    def add_finding(self, module: str, target: str, title: str, severity: str='info', details: Optional[str]=None, device_id: Optional[int]=None) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute('\n                INSERT INTO findings (device_id, module, target, severity, title, details, created_at)\n                VALUES (?, ?, ?, ?, ?, ?, ?)\n                ', (device_id, module, target, severity.lower(), title, details, now))
            return int(cur.lastrowid)

    def list_findings(self, severity: Optional[str]=None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if severity:
                rows = conn.execute('SELECT * FROM findings WHERE severity = ? ORDER BY id DESC', (severity.lower(),)).fetchall()
            else:
                rows = conn.execute('SELECT * FROM findings ORDER BY id DESC').fetchall()
            return [dict(r) for r in rows]

    def clear(self) -> None:
        with self._connect() as conn:
            conn.execute('DELETE FROM findings')
            conn.execute('DELETE FROM devices')
