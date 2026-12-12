# Shield VulnScan

Automated website and server vulnerability scanner for **authorised targets only**.

Shield VulnScan combines **Nmap**, **Nuclei** and **OWASP ZAP** behind one FastAPI backend and a React dashboard. It runs scans on demand or on a schedule, scores and de-duplicates the findings, maps them to the **OWASP Top 10**, and produces a downloadable PDF report.

> **Legal notice.** Only scan systems you own or have **explicit written permission** to test. Scanning without authorisation is illegal in most countries. This project enforces an allow-list of target hosts and requires an authorisation tick-box for every target, but you remain responsible for how you use it.

---

## Features

- **Three scanners in one place:** Nmap (ports and services), Nuclei (known vulnerabilities and misconfigurations), OWASP ZAP (web application scanning via its REST API).
- **Authorisation controls:** host allow-list (`ALLOWED_TARGET_HOSTS`), an "I am authorised" confirmation for every target, strict input validation and a reachability check before each scan.
- **Scoring and de-duplication:** each finding gets a severity and score, and repeated issues are grouped ("Top issues").
- **OWASP Top 10 mapping:** findings are tagged with a Top 10 category using CWE IDs and Nuclei tags.
- **Scheduled scans** with APScheduler.
- **PDF reports** generated with Jinja2 and WeasyPrint.
- **Resilient by design:** scans interrupted by a restart are marked `failed` on startup, and a failed scan never leaves half-saved findings.
- **One-command deployment** with Docker Compose, protected by HTTP basic auth.

## Architecture

```
Browser ──► Caddy (:8080, basic auth) ──┬──► React dashboard (static files)
                                        └──► /api ──► FastAPI backend ──┬──► PostgreSQL
                                                                        ├──► Nmap
                                                                        ├──► Nuclei
                                                                        └──► OWASP ZAP (REST API, optional)
                                                                                 │
                                                                        Authorised target(s)
```

## Tech stack

| Layer | Technology |
|-------|------------|
| Backend | Python, FastAPI, SQLAlchemy |
| Database | PostgreSQL 16 |
| Frontend | React (Vite) |
| Scanners | Nmap, Nuclei, OWASP ZAP (REST API via `requests`) |
| Reports | Jinja2 + WeasyPrint |
| Scheduling | APScheduler |
| Deployment | Docker Compose, Caddy |

## Project structure

```
shield-vulnscan/
├── backend/
│   ├── Dockerfile
│   └── app/
│       ├── main.py            # FastAPI app and routes
│       ├── models.py          # Target, Scan, Finding, Schedule
│       ├── db.py              # Database engine (reads DATABASE_URL)
│       ├── scanners/          # nmap.py, nuclei.py, zap.py
│       ├── services/          # orchestrator, scoring, report, scheduler, owasp
│       └── templates/         # report.html (PDF template)
├── frontend/
│   ├── Dockerfile
│   └── Caddyfile              # Static files, /api proxy, basic auth
├── docker-compose.prod.yml    # Production-style stack
├── start.sh                   # Local development launcher
└── .env                       # Secrets (never commit this file)
```

---

## Quick start (Docker)

**Requirements:** Docker and Docker Compose. Tested on Kali Linux (x86_64).

1. Clone the repository:

   ```bash
   git clone <your-repo-url> shield-vulnscan
   cd shield-vulnscan
   ```

2. Create a `.env` file in the project root:

   ```env
   DB_PASSWORD=choose-a-strong-password
   ZAP_API_KEY=choose-a-random-key
   ```

3. Build and start the stack:

   ```bash
   docker compose -f docker-compose.prod.yml up -d --build
   ```

4. Check that everything is running:

   ```bash
   docker compose -f docker-compose.prod.yml ps
   ```

   `db`, `juice-shop`, `api` and `web` should all be `Up`.

5. Open the dashboard at `http://localhost:8080`, or from another device on the same network at `http://<host-ip>:8080`. Log in with the basic-auth credentials (see [Security notes](#security-notes)).

To stop the stack: `docker compose -f docker-compose.prod.yml down`.

## Using the dashboard

1. **Add a target.** Enter a name and an address (`host`, `host:port` or URL), tick the authorisation box and click **Add**.
2. **Run a scan.** Choose Nmap, Nuclei or ZAP for that target.
3. **Review results.** The summary shows counts by severity, top issues and OWASP Top 10 categories.
4. **Schedule scans** for recurring checks.
5. **Download the PDF report** for a completed scan.

---

## Authorised targets: demo mode and real targets

By default the project runs in **demo mode**. The API only accepts scans of the bundled, intentionally vulnerable **OWASP Juice Shop** container. This is controlled by one setting, `ALLOWED_TARGET_HOSTS`, so the scanner cannot be pointed at arbitrary hosts by accident.

**In demo mode, add this target in the dashboard:**

| Field | Value |
|-------|-------|
| Name | `Juice Shop` |
| Address | `juice-shop:3000` |

Use `juice-shop:3000` and not `localhost:3000`, because the scanners run inside the `api` container where `juice-shop` is the target's hostname.

### Scanning a real, authorised website

You can disable the demo restriction and scan your own site. **Only do this with written authorisation from the owner of the target.**

1. Open `docker-compose.prod.yml` and find this line in the `api` service:

   ```yaml
   ALLOWED_TARGET_HOSTS: juice-shop
   ```

2. Replace it with the hostname (without scheme or port) of the site you are authorised to test:

   ```yaml
   ALLOWED_TARGET_HOSTS: app.example.com
   ```

   For several hosts, separate them with commas:

   ```yaml
   ALLOWED_TARGET_HOSTS: app.example.com,staging.example.com
   ```

3. *(Optional)* Remove the `juice-shop` service from the compose file, and its entry under `depends_on` in `api`, if you no longer need the demo target.

4. Recreate the API container so the new value is loaded:

   ```bash
   docker compose -f docker-compose.prod.yml up -d --force-recreate api
   ```

5. In the dashboard, add the target using its normal address (for example `https://app.example.com`), tick the authorisation box and scan.

**Before scanning a real target:**

- Get written permission that defines scope, dates and allowed test types.
- Scan outside business hours where possible. Nuclei and especially ZAP active scans send many requests and can degrade fragile systems or create test data.
- The Docker host must be able to reach the target (DNS and routing). Internal targets need the host to be on the same network or VPN.
- Never leave `ALLOWED_TARGET_HOSTS` open to arbitrary domains on a shared or public deployment.

---

## OWASP ZAP (optional)

ZAP runs under a Compose profile so the default stack stays light.

```bash
docker pull --platform linux/amd64 ghcr.io/zaproxy/zaproxy:stable
docker compose -f docker-compose.prod.yml --profile zap up -d
```

The backend talks to ZAP at `http://zap:8090` using `ZAP_API_KEY` from `.env`. ZAP scans are slower than Nmap or Nuclei, so give them time to complete.

## OWASP Top 10 mapping

Each finding is classified into an OWASP Top 10 (2021) category by `backend/app/services/owasp.py`:

1. If the finding carries a CWE ID (ZAP `cweid`, Nuclei `classification.cwe-id`), it is mapped through the `OWASP_BY_CWE` table.
2. Otherwise Nuclei template tags (such as `xss`, `sqli`, `exposure`) are checked through `OWASP_BY_TAG`.
3. Nmap results are labelled as network exposure, and anything else is `Uncategorised`.

The mapping grows with use. To improve coverage, add CWE IDs or tags to the two dictionaries in `owasp.py`. Automated scanners cannot cover every Top 10 category (for example business-logic flaws and many access-control issues), so results must be reviewed by a person.

## Configuration

| Setting | Where | Purpose |
|---------|-------|---------|
| `DB_PASSWORD` | `.env` | PostgreSQL password, used by `db` and `api` |
| `ZAP_API_KEY` | `.env` | API key shared with the ZAP container |
| `DATABASE_URL` | `docker-compose.prod.yml` (`api`) | Database connection string (host must be `db`) |
| `ALLOWED_TARGET_HOSTS` | `docker-compose.prod.yml` (`api`) | Allow-list of scannable hosts (see above) |
| `ZAP_URL` | `docker-compose.prod.yml` (`api`) | ZAP address, `http://zap:8090` |

## Local development

Run the backend and frontend without Docker:

```bash
./start.sh
```

The Vite dev server runs on `http://localhost:5173`. When `DATABASE_URL` is not set, the backend falls back to a local PostgreSQL on `localhost`. Nmap and Nuclei must be installed on the host (both are included in Kali).

## Security notes

- **Change the default login.** The demo uses basic auth with `admin` / `admin`. Generate a new password hash and replace the one in `frontend/Caddyfile`:

  ```bash
  docker run --rm caddy caddy hash-password --plaintext 'your-new-password'
  ```

  Then rebuild the web image: `docker compose -f docker-compose.prod.yml up -d --build web`.
- Keep `.env` out of version control. Before every push, run `git ls-files | grep -E '\.env$|\.venv|\.log$'` and confirm it prints nothing.
- Use a strong `DB_PASSWORD`. PostgreSQL is not exposed outside the Compose network.
- The dashboard is served over plain HTTP. Do not expose it to the internet without HTTPS.

## Troubleshooting

| Symptom | What to check |
|---------|---------------|
| Dashboard shows `Request failed (502)` | The API is down. Run `docker compose -f docker-compose.prod.yml logs --tail=50 api`. |
| API restarts in a loop with `connection refused` | `DATABASE_URL` must use host `db`, not `localhost`. |
| Target rejected when adding | The host is not in `ALLOWED_TARGET_HOSTS`, or the target is unreachable from the `api` container. |
| Nuclei returns zero findings | Templates may not have downloaded. Check the `api` logs for template errors. |
| PDF download fails | WeasyPrint needs Pango and Cairo in the backend image. See `backend/Dockerfile`. |
| Dashboard unreachable from another device | Use the host's current IP, set the VM network to Bridged, and check the firewall for port 8080. |
| Changed database credentials have no effect | PostgreSQL only reads them on first start. Reset with `docker compose -f docker-compose.prod.yml down -v` (this deletes stored data). |

## Limitations and roadmap

**Current limitations**

- Basic authentication only, with no user accounts or roles.
- No HTTPS.
- Scans run inside the API process, with no job queue or horizontal scaling.
- ZAP coverage depends on the target and on scan time.
- Automated scanning produces false positives and cannot replace a manual penetration test.

**Possible next steps**

- Login page with user accounts
- HTTPS with automatic certificates
- Background job queue (for example Celery or RQ) for long scans
- Trend charts and comparison between scans
- Export to JSON and CSV

## Disclaimer

This tool is provided for educational and authorised security testing only. The authors accept no liability for misuse or damage.
