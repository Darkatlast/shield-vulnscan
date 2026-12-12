import logging
import json
import subprocess
import socket
from urllib.parse import urlparse
from .nmap import split_address, validate_host
log = logging.getLogger("vulnscan")

VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def build_url(address: str) -> str:
    """Rebuild a clean URL from validated parts."""
    scheme = "https" if address.lower().startswith("https://") else "http"
    host, port = split_address(address)
    host = validate_host(host)
    return f"{scheme}://{host}" + (f":{port}" if port else "")

def check_reachable(url: str):
    parsed = urlparse(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        socket.create_connection((parsed.hostname, port), timeout=5).close()
    except OSError:
        raise RuntimeError(f"Target {parsed.hostname}:{port} is not reachable")

def run_nuclei(address: str) -> list[dict]:
    url = build_url(address)
    check_reachable(url)

    # Arguments are passed as a list and shell=True is never used.
    # Denial-of-service templates are excluded and requests are rate limited.
    cmd = [
        "nuclei", "-u", url,
        "-jsonl", "-silent", "-no-color",
        "-rate-limit", "50",
        "-exclude-tags", "dos",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    if result.returncode != 0 and not result.stdout.strip():
        raise RuntimeError(result.stderr.strip() or "nuclei failed")

    findings = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue

        info = item.get("info", {})
        cls = info.get("classification") or {}
        severity = str(info.get("severity", "info")).lower()
        if severity not in VALID_SEVERITIES:
            severity = "info"

        extracted = item.get("extracted-results") or []
        findings.append({
            "source": "nuclei",
            "title": info.get("name") or item.get("template-id", "Nuclei finding"),
            "description": info.get("description", "") or "",
            "severity": severity,
            "location": item.get("matched-at", url),
            "evidence": ", ".join(map(str, extracted))[:1000],
            "remediation": info.get("remediation", "") or "",
            "cwe": ",".join(map(str, cls.get("cwe-id") or [])),
            "tags": info.get("tags") or [],
        })
        if not findings:
            log.warning("nuclei returned 0 findings. stderr: %s", result.stderr[-1500:])
    return findings
