from __future__ import annotations

import html
from pathlib import Path

from network_sentinel import APP_NAME, APP_TAGLINE
from network_sentinel.storage.models import ScanResult


def _badge(severity: str) -> str:
    cls = severity.lower()
    return f'<span class="badge {cls}">{html.escape(severity)}</span>'


def _rows(items: list[dict], columns: list[str]) -> str:
    body = []
    for item in items:
        body.append("<tr>" + "".join(f"<td>{html.escape(str(item.get(column, '')))}</td>" for column in columns) + "</tr>")
    if not body:
        return f"<tr><td colspan='{len(columns)}' class='empty'>No records</td></tr>"
    return "\n".join(body)


def export_html(scan: ScanResult, output_path: str | Path) -> str:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    findings = [item.to_dict() for item in scan.findings]
    connections = [item.to_dict() for item in scan.connections]
    listeners = [item.to_dict() for item in scan.listeners]
    suspicious = sum(1 for item in scan.findings if item.severity in {"Critical", "High", "Medium"})
    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{APP_NAME} Report</title>
  <style>
    body {{ margin: 0; background: #101419; color: #e7edf3; font: 14px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
    header {{ padding: 32px 40px; background: #151b22; border-bottom: 1px solid #26313d; }}
    h1 {{ margin: 0 0 6px; font-size: 28px; }}
    h2 {{ margin-top: 30px; color: #f5f7fa; }}
    main {{ padding: 24px 40px 48px; }}
    .subtitle {{ color: #9fb0c0; }}
    .grid {{ display: grid; grid-template-columns: repeat(4, minmax(150px, 1fr)); gap: 12px; }}
    .card {{ background: #171e26; border: 1px solid #2a3542; border-radius: 8px; padding: 16px; }}
    .metric {{ font-size: 26px; font-weight: 700; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 10px; background: #151b22; }}
    th, td {{ border-bottom: 1px solid #283440; padding: 9px 10px; text-align: left; vertical-align: top; }}
    th {{ color: #9fb0c0; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }}
    .badge {{ border-radius: 999px; padding: 3px 8px; font-size: 12px; font-weight: 700; }}
    .critical {{ color: #fff; background: #b42318; }}
    .high {{ color: #fff; background: #c2410c; }}
    .medium {{ color: #111827; background: #facc15; }}
    .low {{ color: #071b12; background: #22c55e; }}
    .informational {{ color: #dbeafe; background: #2563eb; }}
    .empty {{ color: #8ca0b3; text-align: center; }}
  </style>
</head>
<body>
  <header>
    <h1>{APP_NAME}</h1>
    <div class="subtitle">{APP_TAGLINE}</div>
  </header>
  <main>
    <div class="grid">
      <div class="card"><div>Risk Score</div><div class="metric">{scan.risk_score}</div></div>
      <div class="card"><div>Findings</div><div class="metric">{len(scan.findings)}</div></div>
      <div class="card"><div>Suspicious Findings</div><div class="metric">{suspicious}</div></div>
      <div class="card"><div>Active Connections</div><div class="metric">{len(scan.connections)}</div></div>
      <div class="card"><div>Listening Services</div><div class="metric">{len(scan.listeners)}</div></div>
      <div class="card"><div>DNS Entries</div><div class="metric">{len(scan.dns_entries)}</div></div>
      <div class="card"><div>Interfaces</div><div class="metric">{len(scan.interfaces)}</div></div>
      <div class="card"><div>Firewall</div><div class="metric">{html.escape(scan.firewall.get("global_state", "Unknown"))}</div></div>
    </div>
    <h2>Executive Summary</h2>
    <p>Host {html.escape(scan.hostname)} running macOS {html.escape(scan.macos_version)} was scanned at {html.escape(scan.timestamp)} using {html.escape(scan.mode)}. Evidence remains local to this report.</p>
    <h2>Suspicious Findings</h2>
    <table><thead><tr><th>Severity</th><th>Title</th><th>Process</th><th>Reason</th><th>Recommendation</th></tr></thead><tbody>
      {"".join("<tr><td>" + _badge(f["severity"]) + "</td><td>" + html.escape(f["title"]) + "</td><td>" + html.escape(str(f.get("process", ""))) + "</td><td>" + html.escape(f["reason"]) + "</td><td>" + html.escape(f["recommendation"]) + "</td></tr>" for f in findings) or "<tr><td colspan='5' class='empty'>No suspicious findings</td></tr>"}
    </tbody></table>
    <h2>Active Connections</h2>
    <table><thead><tr><th>Severity</th><th>Process</th><th>PID</th><th>Remote</th><th>State</th><th>Reason</th></tr></thead><tbody>
      {_rows(connections, ["severity", "process", "pid", "remote_address", "state", "reason"])}
    </tbody></table>
    <h2>Listening Services</h2>
    <table><thead><tr><th>Severity</th><th>Process</th><th>PID</th><th>Address</th><th>Port</th><th>Exposure</th><th>Reason</th></tr></thead><tbody>
      {_rows(listeners, ["severity", "process", "pid", "local_address", "port", "exposure", "reason"])}
    </tbody></table>
    <h2>DNS / Network Configuration</h2>
    <pre>{html.escape(str(scan.dns_entries))}</pre>
    <pre>{html.escape(str(scan.routes))}</pre>
    <h2>Baseline Comparison</h2>
    <pre>{html.escape(str(scan.baseline_comparison or "No baseline comparison requested."))}</pre>
    <h2>Recommendations</h2>
    <p>Review critical and high findings first, validate exposed listeners, preserve hashes and reports for incident response, and update the baseline only after confirming the host is in a trusted state.</p>
  </main>
</body>
</html>
"""
    path.write_text(document, encoding="utf-8")
    return str(path)
