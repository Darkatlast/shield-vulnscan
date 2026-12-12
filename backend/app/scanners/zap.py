import os
import time

import requests

from .nuclei import build_url, check_reachable

ZAP_URL = os.getenv("ZAP_URL", "http://127.0.0.1:8090")
ZAP_API_KEY = os.getenv("ZAP_API_KEY", "vulnscan-key")

SPIDER_TIMEOUT = 300   # seconds
ASCAN_TIMEOUT = 600    # seconds

RISK_MAP = {
    "informational": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
}


def zap_api(path: str, **params) -> dict:
    """Call the ZAP JSON API directly, with no proxy involved."""
    params["apikey"] = ZAP_API_KEY
    try:
        r = requests.get(f"{ZAP_URL}/JSON/{path}/", params=params, timeout=60)
        r.raise_for_status()
    except requests.RequestException as e:
        raise RuntimeError(f"ZAP is not available: {e}")
    return r.json()

def _wait(kind: str, scan_id: str, timeout: int):
    start = time.time()
    while int(zap_api(f"{kind}/view/status", scanId=scan_id)["status"]) < 100:
        if time.time() - start > timeout:
            zap_api(f"{kind}/action/stop", scanId=scan_id)  # keep partial results
            break
        time.sleep(3)


def run_zap(address: str) -> list[dict]:
    url = build_url(address)
    check_reachable(url)

    # Crawl first so ZAP knows the site, then run the active scan
    spider_id = zap_api("spider/action/scan", url=url)["scan"]
    _wait("spider", spider_id, SPIDER_TIMEOUT)

    ascan_id = zap_api("ascan/action/scan", url=url)["scan"]
    _wait("ascan", ascan_id, ASCAN_TIMEOUT)

    findings = []
    start = 0
    while True:
        alerts = zap_api("core/view/alerts", baseurl=url,
                         start=start, count=500)["alerts"]
        if not alerts:
            break
        for a in alerts:
            risk = str(a.get("risk", "Informational")).split(" ")[0].lower()
            findings.append({
                "source": "zap",
                "title": a.get("alert", "ZAP alert")[:255],
                "cwe": str(a.get("cweid", "")),
                "description": a.get("description", ""),
                "severity": RISK_MAP.get(risk, "info"),
                "location": a.get("url", url)[:255],
                "evidence": (a.get("evidence") or a.get("param") or "")[:1000],
                "remediation": a.get("solution", ""),
            })
        start += 500
    return findings
