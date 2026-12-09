import csv
import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
from utils.workspace import WorkspaceManager

class ReportExporter:

    def __init__(self, workspace: WorkspaceManager) -> None:
        self.workspace = workspace

    def _collect_data(self) -> Dict[str, Any]:
        return {'generated_at': datetime.now(timezone.utc).isoformat(), 'devices': self.workspace.list_devices(), 'findings': self.workspace.list_findings()}

    def export_json(self, output_path: str) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = self._collect_data()
        path.write_text(json.dumps(data, indent=2), encoding='utf-8')
        return path

    def export_csv(self, output_path: str) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        findings: List[Dict[str, Any]] = self.workspace.list_findings()
        fieldnames = ['id', 'device_id', 'module', 'target', 'severity', 'title', 'details', 'created_at']
        with path.open('w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for row in findings:
                writer.writerow({k: row.get(k, '') for k in fieldnames})
        return path

    def export_markdown(self, output_path: str) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = self._collect_data()
        lines = ['# HomePWN Security Audit Report', '', f"Generated at: `{data['generated_at']}`", '', f"## Discovered Devices ({len(data['devices'])})", '', '| ID | IP | MAC | Vendor | Hostname | Protocol |', '| --- | --- | --- | --- | --- | --- |']
        for d in data['devices']:
            lines.append(f"| {d.get('id', '')} | {d.get('ip') or '-'} | {d.get('mac') or '-'} | {d.get('vendor') or '-'} | {d.get('hostname') or '-'} | {d.get('protocol') or '-'} |")
        lines.extend(['', f"## Findings ({len(data['findings'])})", ''])
        for f in data['findings']:
            lines.append(f"### [{str(f.get('severity', 'info')).upper()}] {f.get('title', '')}")
            lines.append(f"- **Module:** `{f.get('module', '')}`")
            lines.append(f"- **Target:** `{f.get('target', '')}`")
            if f.get('details'):
                lines.append(f"- **Details:** {f['details']}")
            lines.append('')
        path.write_text('\n'.join(lines), encoding='utf-8')
        return path

    def export_html(self, output_path: str) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = self._collect_data()
        device_rows = '\n'.join((f"<tr><td>{d.get('id', '')}</td><td>{html.escape(str(d.get('ip') or '-'))}</td><td>{html.escape(str(d.get('mac') or '-'))}</td><td>{html.escape(str(d.get('vendor') or '-'))}</td><td>{html.escape(str(d.get('protocol') or '-'))}</td></tr>" for d in data['devices']))
        finding_rows = '\n'.join((f"<tr><td>{f.get('id', '')}</td><td>{html.escape(str(f.get('severity', 'info')).upper())}</td><td>{html.escape(str(f.get('module', '')))}</td><td>{html.escape(str(f.get('target', '')))}</td><td>{html.escape(str(f.get('title', '')))}</td></tr>" for f in data['findings']))
        content = f"""<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>HomePWN Audit Report</title>\n<style>\n  body {{ font-family: system-ui, sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }}\n  h1, h2 {{ color: #38bdf8; }}\n  table {{ width: 100%; border-collapse: collapse; margin-bottom: 2rem; }}\n  th, td {{ border: 1px solid #334155; padding: 0.5rem 0.75rem; text-align: left; }}\n  th {{ background: #1e293b; }}\n</style>\n</head>\n<body>\n  <h1>HomePWN Security Audit Report</h1>\n  <p>Generated at: {html.escape(data['generated_at'])}</p>\n  <h2>Discovered Devices ({len(data['devices'])})</h2>\n  <table>\n    <thead><tr><th>ID</th><th>IP</th><th>MAC</th><th>Vendor</th><th>Protocol</th></tr></thead>\n    <tbody>{device_rows}</tbody>\n  </table>\n  <h2>Findings ({len(data['findings'])})</h2>\n  <table>\n    <thead><tr><th>ID</th><th>Severity</th><th>Module</th><th>Target</th><th>Title</th></tr></thead>\n    <tbody>{finding_rows}</tbody>\n  </table>\n</body>\n</html>"""
        path.write_text(content, encoding='utf-8')
        return path
