# OWASP Top 10 (2021) WordPress Security Lab

An intentionally vulnerable WordPress lab environment (`owasp-lab`) for authorized local cybersecurity training only (`127.0.0.1:8080`).

> **Rules of Engagement:** Never deploy `owasp-lab` to a public or production server. The plugin includes a built-in localhost guard and will refuse to run on any host other than `127.0.0.1` or `localhost`.

---

## Setup Instructions

### 1. Start the Lab Containers
```bash
docker compose up -d
```
This starts three services on an isolated Docker network:
- `db` (`mysql:8`)
- `wordpress` (`wordpress:latest`, bound strictly to `127.0.0.1:8080`)
- `internal-meta` (`nginx:alpine`, no published ports; holds the A10 flag)

### 2. Install WordPress & Activate `owasp-lab` via WP-CLI
Wait a few seconds for MySQL to initialize, then run:
```bash
docker compose run --rm --entrypoint wp wordpress:cli core install \
  --url=http://127.0.0.1:8080 \
  --title="OWASP Lab" \
  --admin_user=admin \
  --admin_password=Lab!pass \
  --admin_email=a@lab.test

docker compose run --rm --entrypoint wp wordpress:cli plugin activate owasp-lab
```

Activating `owasp-lab` automatically seeds:
- **Core Lab Users:** `admin` (Administrator / `Lab!pass`), `alice` (Editor / `Alice!lab1`), `bob` (Subscriber / `Bob!lab1`)
- **Posts & Tables:** 5 sample posts, `{prefix}lab_items` (10 fake items), and `{prefix}lab_secrets` (3 fake rows)

### Nordwind Outdoor Gear Fake User Accounts (Part 1)

| Username | Role | Password | Display Name |
|---|---|---|---|
| `jordan.ferris` | Administrator | `Nordwind!Admin2026` | Jordan Ferris |
| `maya.chen` | Editor | `Nordwind!Editor2026` | Maya Chen |
| `eli.ramirez` | Author | `Nordwind!Author2026` | Eli Ramirez |
| `lab-subscriber-1` | Subscriber | `Nordwind!Sub1` | Samira Patel |
| `lab-subscriber-2` | Subscriber | `Nordwind!Sub2` | Devon Brooks |
| `lab-subscriber-3` | Subscriber | `Nordwind!Sub3` | Hannah Lindqvist |

### 3. (Optional) Pin an Outdated Plugin for A06
```bash
./lab-a06.sh <slug> <version>
```

### 4. Toggle Secure Mode & Reset Lab Data
- In WP Admin, open **OWASP Lab** to toggle **Secure mode** (`lab_secure_mode`) or click **Reset lab data** to restore seeded users, posts, and tables.
- To reset the entire Docker environment:
  ```bash
  docker compose down -v
  docker compose up -d
  ```

---

## Modules, Flags & Documentation

| ID | Category | Module / Script | Entry Point / Shortcode | Flag | Docs |
|----|----------|-----------------|-------------------------|------|------|
| **A01** | Broken Access Control | [a01-access.php](owasp-lab/modules/a01-access.php) | `admin-ajax.php?action=lab_delete_post` | `FLAG{a01_idor_delete}` | [docs/a01.md](docs/a01.md) |
| **A02** | Cryptographic Failures | [a02-crypto.php](owasp-lab/modules/a02-crypto.php) | `[lab_pin_form]`, `[lab_crypto_debug]`, Admin → Crypto & PINs | `FLAG{a02_cracked_md5}` | [docs/a02.md](docs/a02.md) |
| **A03** | Injection (SQLi & XSS) | [a03-injection.php](owasp-lab/modules/a03-injection.php) | `[lab_search]` (`?q=`) | `FLAG{a03_union_secret}` | [docs/a03.md](docs/a03.md) |
| **A04** | Insecure Design | [a04-design.php](owasp-lab/modules/a04-design.php) | `[lab_checkout]` + OTP confirm | `FLAG{a04_free_checkout}` | [docs/a04.md](docs/a04.md) |
| **A05** | Security Misconfiguration | [a05-config.php](owasp-lab/modules/a05-config.php) | `/wp-json/wp/v2/users`, `[lab_config_demo]`, `/lab-backup.sql.bak` | `FLAG{a05_config_leak}` | [docs/a05.md](docs/a05.md) |
| **A06** | Vulnerable & Outdated Components | [lab-a06.sh](lab-a06.sh) | `wp-content/plugins/<slug>/readme.txt` | `FLAG{a06_known_cve}` | [docs/a06.md](docs/a06.md) |
| **A07** | Identification & Auth Failures | [a07-auth.php](owasp-lab/modules/a07-auth.php) | `admin-ajax.php?action=lab_login` | `FLAG{a07_weak_creds}` | [docs/a07.md](docs/a07.md) |
| **A08** | Software & Data Integrity Failures | [a08-integrity.php](owasp-lab/modules/a08-integrity.php) | `[lab_prefs]` (`lab_prefs` cookie) | `FLAG{a08_object_injection}` | [docs/a08.md](docs/a08.md) |
| **A09** | Security Logging & Monitoring Failures | [a09-logging.php](owasp-lab/modules/a09-logging.php) | `[lab_log_demo]`, Admin → Audit Log | `FLAG{a09_blind_spot}` | [docs/a09.md](docs/a09.md) |
| **A10** | Server-Side Request Forgery (SSRF) | [a10-ssrf.php](owasp-lab/modules/a10-ssrf.php) | `[lab_preview]` (`?url=`) | `FLAG{a10_internal_meta}` | [docs/a10.md](docs/a10.md) |
