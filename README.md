# Shield VulnScan

Automated vulnerability scanner for websites and servers. Targets are registered, scanned by Nmap, Nuclei and OWASP ZAP, results are normalised into one format, scored by severity, and exported as a PDF report. **Use only on targets you are authorised to scan.**

## Architecture

React dashboard -> FastAPI -> scan orchestrator -> Nmap / Nuclei / ZAP -> PostgreSQL

| Part | Location |
|---|---|
| API and routes | `backend/app/main.py` |
| Database models | `backend/app/models.py` |
| Scanners (one file per tool) | `backend/app/scanners/` |
| Orchestration, scoring, scheduler, PDF | `backend/app/services/` |
| Report template | `backend/app/templates/report.html` |
| Dashboard | `frontend/src/` |

Every scanner returns findings in one format (title, severity, location, evidence, remediation), so adding a tool means adding one file and one line in `SCANNERS` in `orchestrator.py`.

## Requirements

Linux (developed on Kali), Python 3.11+, Node 20+, Docker, Nmap, Nuclei, ZAP.

```bash
sudo apt install -y nmap nuclei zaproxy docker.io docker-compose-v2
nuclei -update-templates
```

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
cd frontend && npm install && cd ..
```

## Run

1. Start ZAP in its own terminal and leave it running:
   ```bash
   zaproxy -daemon -host 127.0.0.1 -port 8090 \
     -config api.key=vulnscan-key \
     -config api.addrs.addr.name=127.0.0.1 \
     -config api.addrs.addr.regex=false
   ```
2. Start the database, test target and API: `./start.sh`
3. Start the dashboard: `cd frontend && npm run dev`, then open http://localhost:5173

The compose file also starts OWASP Juice Shop on port 3000 as a safe practice target.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | local PostgreSQL | database connection |
| `ZAP_URL` | `http://127.0.0.1:8090` | ZAP API address |
| `ZAP_API_KEY` | `vulnscan-key` | ZAP API key. **Change it outside a lab.** |

## Usage

1. Add a target and tick the authorisation box (the API refuses unauthorised targets).
2. Run Nmap, Nuclei or ZAP from the dashboard, or create a schedule.
3. Review the summary and download the PDF report.

## Security notes

- Scans are refused for targets not marked authorised, including scheduled ones (re-checked on every run).
- Targets are validated and tools are launched with argument lists, never through a shell.
- ZAP runs an **active scan**, which sends attack payloads. Use it only on systems you own or have written permission to test.

## Known limitations

- Automated scanners miss things, especially access control and business logic flaws. Findings need manual verification.
- Scan jobs run inside the API process. Restarting the API during a scan ends it (the scan is marked `failed` on next start). A job queue such as Celery would fix this.
- No login or user accounts yet, so the API should stay on localhost.
- Nmap scans ports 1-1024 only.
- Severity scores are a simple weighted scheme, not full CVSS.

## Ideas for next steps

Authentication, Celery and Redis for jobs, Alembic migrations, CVSS-based scoring, scan history comparison, authenticated ZAP scans.
