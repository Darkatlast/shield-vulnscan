import ipaddress
import re
import subprocess
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

# Services that are risky to expose; everything else is reported as "info"
RISKY = {
    "telnet": "high",
    "ftp": "medium",
    "microsoft-ds": "medium",
    "ms-wbt-server": "medium",
    "vnc": "medium",
    "mysql": "medium",
    "postgresql": "medium",
    "redis": "medium",
    "mongodb": "medium",
}


def split_address(address: str):
    """'localhost:3000' or 'http://example.com' -> (host, port or None)"""
    if "://" not in address:
        address = "//" + address
    parsed = urlparse(address)
    try:
        return parsed.hostname, parsed.port
    except ValueError:
        return None, None


def validate_host(host: str | None) -> str:
    if not host:
        raise ValueError("Invalid target address")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not HOST_RE.match(host):
        raise ValueError("Invalid target address")
    return host


def run_nmap(address: str) -> list[dict]:
    host, port = split_address(address)
    host = validate_host(host)

    ports = "1-1024"
    if port:
        ports += f",{port}"

    # Arguments are passed as a list and shell=True is never used
    cmd = ["nmap", "-sV", "-T4", "-Pn", "-p", ports, "-oX", "-", host]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "nmap failed")

    root = ET.fromstring(result.stdout)
    findings = []
    for h in root.findall("host"):
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            name = svc.get("name", "unknown") if svc is not None else "unknown"
            product = ""
            if svc is not None:
                product = " ".join(filter(None, [svc.get("product"), svc.get("version")]))
            portid = p.get("portid")
            proto = p.get("protocol")
            findings.append({
                "source": "nmap",
                "title": f"Open port {portid}/{proto} ({name})",
                "description": f"Service detected: {name} {product}".strip(),
                "severity": RISKY.get(name, "info"),
                "location": f"{host}:{portid}",
                "evidence": product,
                "remediation": "Close the port or restrict access with a firewall if it is not needed.",
            })
    return findings
