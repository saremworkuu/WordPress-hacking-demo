# What Did We Build? (Simple Guide)

Think of this project as a **safe, fake practice range** (like a flight simulator, but for WordPress security).

Normally, WordPress websites get hacked because plugin developers make small coding mistakes. Here, we built a fake WordPress website on your own computer (`127.0.0.1:8080`) with a custom plugin called **`owasp-lab`** that has **10 famous security mistakes built in on purpose**, plus a **"Secure mode" switch** that turns on the fixes.

Students can:
1. **Break it** (with Secure mode OFF) to see how an attack works and capture a `FLAG{...}` string.
2. **Flip the switch** (turn Secure mode ON) and try the exact same attack again to see it fail.
3. **Read the code** to compare the broken version (`// VULNERABLE`) side-by-side with the fixed version (`// FIX`).

---

## 1. The 3 Containers (`docker-compose.yml`)

When you run `docker compose up -d`, Docker starts 3 isolated mini-computers on your machine:

| Container | What it is | Plain-English job |
|---|---|---|
| **`db`** | MySQL 8 database | Stores the fake users, fake posts, and fake shop items. |
| **`wordpress`** | WordPress web server | Runs the website at `http://127.0.0.1:8080` with our `owasp-lab` plugin. |
| **`internal-meta`** | Hidden mini web server | Has **no** public port. You cannot open it from your browser—only the `wordpress` container can reach it (used to demonstrate SSRF in A10). |

---

## 2. The `owasp-lab` Plugin (`owasp-lab/`)

This is the WordPress plugin we built. It has three main parts:

1. **The Safety Lock (`owasp-lab.php`)**
   - Checks if the site is running on `localhost` or `127.0.0.1`. If someone tries to upload it to a real website, it refuses to run.
   - Adds the **OWASP Lab** menu in WordPress Admin with the **Secure mode** checkbox and a **Reset lab data** button.

2. **The Fake Data Seeder (`includes/seed.php` & `includes/helpers.php`)**
   - Automatically creates 3 fake users (`admin`, `alice`, `bob`), 5 fake blog posts, 10 fake shop items (`lab_items`), and 3 fake secrets (`lab_secrets`).
   - Stores all 10 `FLAG{...}` strings in one place.

3. **The 10 Lesson Modules (`modules/a01-*.php` to `a10-*.php`)**
   - Every module has an `if ( lab_secure() )` check:
     - **Secure mode OFF** → runs the **broken** code.
     - **Secure mode ON** → runs the **fixed** WordPress code.

---

## 3. The 10 Security Lessons in Plain English

| Lesson | Topic | What is broken? | How is it fixed? |
|---|---|---|---|
| **A01** | Broken Access Control | Any logged-in user (even `bob`, a basic subscriber) can delete `admin`'s posts because the code never checks *who* is asking. | Check a security token (nonce) and ask WordPress: `current_user_can('delete_post', $id)`. |
| **A02** | Weak Crypto & Secrets | 4-digit PINs are saved with old `md5()` (easy to crack in seconds), and a fake API key is hardcoded in the PHP file. | Use `wp_hash_password()` and load keys from environment variables. |
| **A03** | SQL Injection & XSS | User search input (`?q=`) is glued straight into a database query and printed straight onto the webpage. | Clean input (`sanitize_text_field`), use `$wpdb->prepare()`, and escape output (`esc_html`). |
| **A04** | Insecure Design | The mini-shop trusts the price and quantity sent by the browser (so you can order `-1` items for free) and lets you guess a 4-digit OTP forever. | Look up prices on the server, require quantity `>= 1`, and lock out after 5 wrong OTP guesses. |
| **A05** | Security Misconfiguration | A fake database backup file (`lab-backup.sql.bak`) is left in a public folder, user lists are public, and errors leak server paths. | Delete the backup file, require admin login to list users, and show generic error messages. |
| **A06** | Outdated Plugins | A helper script (`lab-a06.sh`) installs an old plugin version with a known public bug so students learn how to check `readme.txt` and CVE databases. | Update plugins (`wp plugin update`) and remove unused ones. |
| **A07** | Weak Login Security | The login endpoint tells attackers `"No such user"` vs `"Wrong password"`, never locks out brute-force guesses, and sets weak cookies. | Return one generic `"Invalid credentials"` message, lock out after 5 failures, and set `Secure` + `HttpOnly` + `SameSite` cookie flags. |
| **A08** | Untrusted Cookies | Preferences are saved as a PHP serialized object in a cookie. Changing the cookie tricks PHP into running `Lab_Logger::__destruct()`. | Save data as JSON instead, and sign it with an HMAC signature so tampering is rejected. |
| **A09** | Missing Logs | Failed logins and role changes are not logged at all, and a demo form logs raw input (allowing fake log lines). | Sanitize usernames and record structured `[time] event user ip` lines in **OWASP Lab → Audit Log**. |
| **A10** | SSRF (Server-Side Request Forgery) | A "link preview" box fetches *any* URL the user types—including `http://internal-meta/`, stealing internal data. | Only allow approved hostnames (`LAB_ALLOWED_HOSTS`) and use `wp_safe_remote_get()`. |

---

## 4. Why Is It Safe?

- **Localhost only**: Bound to `127.0.0.1:8080` in Docker, plus a PHP check blocking non-local hosts.
- **Fake data only**: No real passwords, no real credit cards, no real external websites.
- **Harmless effects**: No module can run terminal/shell commands or delete files outside the plugin's own temporary files.
- **1-command reset**: Run `docker compose down -v && docker compose up -d` (or click **Reset lab data** in WP Admin) anytime to start fresh.
