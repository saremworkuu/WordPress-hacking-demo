# WP OWASP Lab (Nordwind Outdoor Gear)

Intentionally vulnerable WordPress training plugin covering **OWASP Top 10 (2021)** with independent per-module **Vulnerable / Fixed** toggles under **Settings → OWASP Lab** (`lab_owasp_mode['A01'..'A10']`).

> **Localhost Only:** This plugin refuses to run on any host other than `127.0.0.1` or `localhost`.

## Module Reference

| ID | Vulnerability (1-Line) | Test Request / Payload (`127.0.0.1/wordpress`) | What `"fixed"` Mode Changes |
|---|---|---|---|
| **A01** | `nordwind_delete_post` AJAX handler deletes any post without nonce or capability checks. | Log in as `lab-subscriber-1`, `POST /wordpress/wp-admin/admin-ajax.php` with `action=nordwind_delete_post&id=<post_id>` | Adds `check_ajax_referer('nordwind_del')`, `absint()`, and `current_user_can('delete_post', $id)`. |
| **A02** | `[nordwind_pin]` stores 4-digit PINs with unsalted `md5()` and exposes hardcoded `NORDWIND_API_KEY`. | Log in, visit a page with `[nordwind_pin]`, save `1337` to see raw MD5 hash & `sk_live_fake_nordwind_1234`. | Verifies nonce, validates `/^\d{4}$/`, hashes with `wp_hash_password()`, and reads `getenv('NORDWIND_API_KEY')` redacted. |
| **A03** | `[nordwind_search]` concatenates `?q=` into `$wpdb` SQL (SQLi) and echoes it raw (XSS). | SQLi: `?q=' UNION SELECT id,label,value FROM wp_lab_secrets -- -` \| XSS: `?q=<script>alert(1)</script>` | Sanitizes with `sanitize_text_field()`, parameterizes with `$wpdb->prepare(%s)`, and escapes with `esc_html()`. |
| **A04** | `[nordwind_checkout]` trusts client `price`/`qty` (allows negative totals) and has unlimited 4-digit OTP attempts. | Intercept POST on `[nordwind_checkout]` with `price=0&qty=-1`, then brute-force the 4-digit OTP. | Looks up item price server-side, requires `qty >= 1`, and enforces 5-minute OTP expiry + 5-attempt lockout. |
| **A05** | Writes `nordwind-backup.sql.bak` to public dir, leaves `/wp-json/wp/v2/users` open, and leaks paths on `[nordwind_config_demo]`. | `GET /wordpress/wp-json/wp/v2/users`, `GET /wordpress/wp-content/plugins/wp-owasp-lab/nordwind-backup.sql.bak`, `?nw_err=1`. | Deletes backup file, restricts `/wp/v2/users` to `list_users`, and suppresses verbose PHP errors. |
| **A06** | Placeholder module for a separately installed outdated plugin with a known CVE (`[nordwind_a06_status]`). | Install an old plugin via WP-CLI, check `/wp-content/plugins/<slug>/readme.txt` `Stable tag`, and look up CVEs. | Displays update-monitoring policy (`wp plugin update --all` and removing unused plugins). |
| **A07** | `nordwind_login` AJAX leaks `"No such user"` vs `"Wrong password"`, has no lockout, and sets weak cookies. | `POST /wordpress/wp-admin/admin-ajax.php` with `action=nordwind_login&username=lab-subscriber-1&password=x`. | Enforces 5-attempt transient lockout (`429`), returns `"Invalid credentials"`, and sets `Secure; HttpOnly; SameSite=Strict`. |
| **A08** | `[nordwind_prefs]` runs `unserialize()` on base64 `nordwind_prefs` cookie, allowing `Nordwind_Logger::__destruct()`. | Set `nordwind_prefs` cookie to base64 of `O:15:"Nordwind_Logger":1:{s:7:"message";s:3:"lab";}` and load `[nordwind_prefs]`. | Encodes prefs as JSON signed with HMAC-SHA256 (`hash_hmac` + `hash_equals`), never calling `unserialize()`. |
| **A09** | `wp_login_failed` and `set_user_role` log nothing; `[nordwind_log_demo]` passes raw input to `error_log()`. | Trigger failed login or submit CRLF input on `[nordwind_log_demo]`, then check **Tools → Nordwind Audit Log**. | Logs structured, sanitized lines (`[time] event=... user=... ip=...`) to `nordwind-audit.log` and displays last 50 entries. |
| **A10** | `[nordwind_preview]` calls `wp_remote_get()` on raw `?url=`, reaching a second local service (e.g. `127.0.0.1:8081`). | Start a local listener on `127.0.0.1:8081` (`php -S 127.0.0.1:8081`), then request `?url=http://127.0.0.1:8081/`. | Validates `http`/`https` scheme, enforces `NORDWIND_ALLOWED_HOSTS` allow-list, and uses `wp_safe_remote_get()`. |
