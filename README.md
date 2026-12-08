# Migrating a staging server to a PQC domain

A step-by-step guide to putting a staging server (Grafana behind nginx, Let's Encrypt certificate) behind a `.pqc` domain, so its traffic is no longer a target for **harvest-now, decrypt-later** (HNDL) attacks.

The guide describes the real setup `grafana.petrugiurca.net` → `harvestnowdecryptlater.pqc`, **migrated and verified on 8 December 2026**. Steps marked ✅ were done and tested. Steps marked ⬜ are optional and not done yet.

---

## Contents

1. [Current status](#1-current-status)
2. [What the migration solves](#2-what-the-migration-solves)
3. [Variables](#3-variables)
4. [Requirements and backup](#4-requirements-and-backup)
5. [Stage 1: connecting the origin to the PQC domain](#stage-1-connecting-the-origin-to-the-pqc-domain)
6. [Stage 2: verifying ML-KEM (client → gateway and origin)](#stage-2-verifying-ml-kem)
7. [Stage 3: hardening, so the origin is no longer public](#stage-3-hardening)
8. [Stage 4: Grafana on the PQC domain ("origin not allowed" fix)](#stage-4-grafana-on-the-pqc-domain)
9. [Stage 5: remaining optional steps](#stage-5-remaining-optional-steps)
10. [Final verification](#final-verification)
11. [Rollback](#rollback)
12. [Troubleshooting](#troubleshooting)

---

## 1. Current status

| Item | Status |
|---|---|
| `https://harvestnowdecryptlater.pqc` | ✅ **Quantum-safe**, certificate issued by **PQC ML-DSA Root CA** (valid 7 Dec 2026 → 7 Mar 2027) |
| Dashboard | ✅ "Your site is connected", check with no problems |
| Client → gateway | ✅ `X25519MLKEM768` key exchange (tested with OpenSSL 3.5+) |
| Origin (`157.245.66.182`) | ✅ nginx accepts `X25519MLKEM768` (Let's Encrypt certificate) |
| Gateway → origin | ⬜ not yet confirmed which group the gateway uses (see [2.4](#24-optional-which-group-the-gateway-uses-towards-the-origin)) |
| Direct access to `https://grafana.petrugiurca.net` | ✅ blocked (nginx 403 + ufw, connection times out from the internet) |
| Grafana on `.pqc` | ✅ login and saving dashboards work |

---

## 2. What the migration solves

An HNDL attacker records TLS traffic today and decrypts it later, once a large enough quantum computer exists. For HNDL, what matters is the **key exchange**:

- **ML-KEM** (NIST FIPS 203) protects the key exchange. In TLS it is used in hybrid mode: `X25519MLKEM768` (group code `4588` / `0x11EC`). Classic `X25519` has code `29`.
- **ML-DSA** (NIST FIPS 204) is the post-quantum signature in the `.pqc` domain's certificate. It protects server authentication.

Architecture:

```
Browser ──(TLS 1.3, X25519MLKEM768, ML-DSA cert)──> PQC gateway 2.24.59.4 ──(TLS, Let's Encrypt cert)──> Origin 157.245.66.182 (nginx → Grafana)
```

What stays outside the protection:
- traffic recorded **before** the migration (which is why changing passwords is recommended, see [Stage 5](#stage-5-remaining-optional-steps));
- the gateway → origin leg, if the gateway only uses `X25519` (the origin accepts ML-KEM, but the gateway decides too).

---

## 3. Variables

**Never publish the real token** (not here, not in git).

| Variable | Value in our example | Meaning |
|---|---|---|
| `<PQC_DOMAIN>` | `harvestnowdecryptlater.pqc` | The `.pqc` domain |
| `<ORIGIN>` | `grafana.petrugiurca.net` | The server's classic hostname |
| `<ORIGIN_IP>` | `157.245.66.182` | The server's public IP |
| `<GATEWAY_IP>` | `2.24.59.4` | The PQC gateway's IP |
| `<TOKEN>` | *(from the dashboard)* | Ownership verification token |

Environment used: Ubuntu, nginx 1.28.3, system OpenSSL 3.0.13, Grafana as the `grafana-server` service, macOS client.

---

## 4. Requirements and backup

- sudo access on the server. **Keep a second SSH session open** while you change the firewall.
- nginx on 443 with a valid certificate for `<ORIGIN>`.
- Back up before changing anything:

```bash
sudo cp -a /etc/nginx /root/backup-nginx-$(date +%F)
sudo cp -a /etc/grafana/grafana.ini /root/backup-grafana.ini-$(date +%F)
sudo ufw status verbose > /root/backup-ufw-$(date +%F).txt
```

---

## Stage 1: connecting the origin to the PQC domain

### 1.1 ✅ Server address in the dashboard

1. Open `<PQC_DOMAIN>` in the dashboard.
2. Choose "connect your own HTTPS server", enter `https://<ORIGIN>` and press **Save**.
3. Copy the verification token (`<TOKEN>`).

### 1.2 ✅ Proof of ownership: `/.well-known/pqc-origin.txt`

In the nginx server block on **443** for `<ORIGIN>`, add this block **before** `location /`:

```nginx
location = /.well-known/pqc-origin.txt {
    default_type text/plain;
    return 200 "pqc-origin=<PQC_DOMAIN> <TOKEN>\n";
}
```

```bash
sudo nginx -t && sudo systemctl reload nginx
curl -s https://<ORIGIN>/.well-known/pqc-origin.txt
# expected: pqc-origin=<PQC_DOMAIN> <TOKEN>
```

Leave the block in place permanently, because the platform re-checks it periodically. After Stage 3, the `curl` test only works from the server itself or through the gateway.

### 1.3 ✅ Gateway access on 443

The gateway `<GATEWAY_IP>` must be able to reach port 443 on the origin. The final firewall rule is in [Stage 3](#stage-3-hardening). If your cloud provider has its own firewall, allow TCP 443 from `<GATEWAY_IP>/32` there as well.

### 1.4 ✅ Grafana: `enforce_domain = false`

To avoid redirect loops when requests arrive through another hostname, in `/etc/grafana/grafana.ini`:

```ini
[server]
enforce_domain = false
```

```bash
sudo systemctl restart grafana-server
```

### 1.5 ✅ Check now

In the dashboard press **Check now**. Expected result: "Your site is connected" and "Last check: … · no problems".

### 1.6 ✅ Browser check

Open `https://<PQC_DOMAIN>/login`. The indicator must be **Quantum-safe**, and the certificate: CN `<PQC_DOMAIN>`, **Issued By: PQC ML-DSA Root CA** (O = PQC Certificate Authority).

`https://<ORIGIN>` still shows **Not quantum-safe**. That is expected, and Stage 3 makes it unreachable from the internet.

---

## Stage 2: verifying ML-KEM

### 2.1 ✅ On macOS you need OpenSSL 3.5+

The macOS `openssl` is **LibreSSL 3.3.6**, which does not know ML-KEM. With `-groups X25519MLKEM768` it fails with `Failed to set groups`. Install OpenSSL from Homebrew:

```bash
brew install openssl@3
OSSL="$(brew --prefix openssl@3)/bin/openssl"
"$OSSL" version          # must be 3.5.x or newer
```

### 2.2 ✅ Client → gateway

`.pqc` does not resolve in the terminal (only the browser knows about it), so connect directly to the gateway IP and send the name via SNI:

```bash
"$OSSL" s_client -connect 2.24.59.4:443 \
  -servername harvestnowdecryptlater.pqc \
  -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -Ei 'group|Protocol|verify'
```

Result:

```
Negotiated TLS1.3 group: X25519MLKEM768
```

- `verify error:num=19:self-signed certificate in certificate chain` is **expected**: **PQC ML-DSA Root CA** is not in OpenSSL's trust store. If you have the root certificate, validate with `-CAfile pqc-root.pem`.
- macOS `curl` fails against the gateway with `handshake failure`, because it also uses LibreSSL. That is expected: test in the browser or with `$OSSL`.

### 2.3 ✅ The origin accepts ML-KEM

```bash
"$OSSL" s_client -connect 157.245.66.182:443 \
  -servername grafana.petrugiurca.net \
  -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -Ei 'group|issuer'
```

Result: `Negotiated TLS1.3 group: X25519MLKEM768`, with the Let's Encrypt certificate.

This worked even though the system OpenSSL is 3.0.13, which has no ML-KEM. What matters is the OpenSSL nginx was built with:

```bash
nginx -V 2>&1 | grep -i openssl     # "built with OpenSSL 3.5.x ..."
```

If `nginx -V` shows OpenSSL 3.5+, ML-KEM is enabled by default and nothing needs to be added to the config. If you want to pin the order explicitly:

```nginx
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

Run the test above from the server or from the gateway IP. After Stage 3, the connection times out from the internet.

### 2.4 ⬜ (Optional) Which group the gateway uses towards the origin

Test 2.3 only shows that the origin **accepts** ML-KEM. To see what the gateway actually picks, you have two options.

**Option A: tshark on the server**

```bash
sudo apt install -y tshark
sudo tshark -i any -f "host 2.24.59.4 and tcp port 443" \
  -Y "tls.handshake.type == 2" \
  -T fields -e ip.src -e tls.handshake.extensions_key_share_group
```

Then reload `https://harvestnowdecryptlater.pqc` in the browser or press Check now. On the ServerHello you will see:
- `4588` → `X25519MLKEM768` (hybrid post-quantum) ✅
- `29` → `X25519` (classic)

**Option B: nginx log with `$ssl_curve`**

```nginx
# inside http { }
log_format pqc '$remote_addr $host $ssl_protocol $ssl_curve "$request" $status';
# inside the 443 server block
access_log /var/log/nginx/pqc.log pqc;
```

```bash
sudo nginx -t && sudo systemctl reload nginx
sudo tail -f /var/log/nginx/pqc.log | grep 2.24.59.4
```

Depending on the OpenSSL version, `$ssl_curve` may show the group name or its code (`0x11ec` = X25519MLKEM768).

If you see `X25519`, the gateway does not offer ML-KEM towards the origin. Ask the provider to enable it or confirm how to do so.

---

## Stage 3: hardening

The goal is that the classic origin can no longer be reached directly from the internet, only through the gateway.

### 3.1 ✅ nginx: only the gateway has access

In the **443** server block for `<ORIGIN>`, right after `server_name`:

```nginx
server {
    listen 443 ssl;
    server_name grafana.petrugiurca.net;

    allow 2.24.59.4;
    deny all;

    # ssl_certificate ... (unchanged)
    location = /.well-known/pqc-origin.txt { ... }
    location / { ... }
}
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

Result: direct access to `https://grafana.petrugiurca.net` returns **403 Forbidden**, while `.pqc` keeps working.

> If you use the `real_ip` module (`set_real_ip_from` / `real_ip_header`), `allow/deny` applies to the rewritten IP, not the gateway's. In that case remove `real_ip` from this server block.

### 3.2 ✅ ufw: firewall on the server

On the server, **ufw was inactive**, so nginx was the only protection. Configuration applied:

```bash
# keep a second SSH session open!
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow from 2.24.59.4 to any port 443 proto tcp comment 'PQC gateway'
sudo ufw enable
sudo ufw status verbose
```

Result: `curl https://grafana.petrugiurca.net` from the internet **times out** (it no longer reaches nginx), while `https://harvestnowdecryptlater.pqc` works and is Quantum-safe.

Why port 80 stays open: certbot renews the Let's Encrypt certificate via HTTP-01, and the gateway needs the origin's certificate to stay valid. No sensitive data travels on port 80 (only the redirect and the ACME challenge), so it is not an HNDL target. Check renewal:

```bash
sudo certbot renew --dry-run
```

If you want to close port 80 too, switch certbot to DNS-01 and then run `sudo ufw delete allow 80/tcp`. **Do not delete** the DNS record for `<ORIGIN>`, because the gateway connects to that name.

**Watch out:**
- If Grafana runs in Docker with `-p 3000:3000`, Docker bypasses ufw. Publish the port as `-p 127.0.0.1:3000:3000`.
- ⬜ Optionally, add the same rules to your cloud provider's firewall (inbound 22, 80, and 443 only from `2.24.59.4/32`) as an extra layer.

---

## Stage 4: Grafana on the PQC domain

### 4.1 ✅ Fixing "origin not allowed" on save

Symptom: login on `.pqc` works, but saving a dashboard or a setting shows **"origin not allowed"**. The cause is Grafana's CSRF protection: the browser sends `Origin: https://harvestnowdecryptlater.pqc`, while Grafana expected a different domain.

In `/etc/grafana/grafana.ini` (remove the leading `;` from commented lines):

```ini
[server]
domain = harvestnowdecryptlater.pqc
root_url = https://harvestnowdecryptlater.pqc/
enforce_domain = false

[security]
csrf_trusted_origins = harvestnowdecryptlater.pqc
cookie_secure = true
```

```bash
sudo systemctl restart grafana-server
```

Then **log out and log in again** on `https://harvestnowdecryptlater.pqc`, to get a new cookie marked `Secure`. After that, saving works.

What else to update after changing `root_url`:
- OAuth/SSO redirect URIs, if you use them: `https://harvestnowdecryptlater.pqc/login/<provider>`;
- saved links, bookmarks, webhooks and links in alert notifications.

---

## Stage 5: remaining optional steps

### 5.1 ⬜ Change the Grafana admin password (and exposed secrets)

Anything that went over classic TLS before the migration may already have been recorded.

```bash
sudo grafana cli admin reset-admin-password '<NEW_PASSWORD>'
# on older versions: sudo grafana-cli admin reset-admin-password '<NEW_PASSWORD>'
```

It is also a good idea to:
- change the passwords of other users who logged in on `<ORIGIN>`;
- revoke and regenerate service account tokens / API keys;
- rotate data source passwords entered through the UI;
- revoke old sessions (Administration → Users → Sessions).

**Do not change** `secret_key` in `grafana.ini` without a dedicated procedure, because Grafana uses it to encrypt data source secrets.

### 5.2 ⬜ Make Grafana listen locally only

```ini
[server]
http_addr = 127.0.0.1
http_port = 3000
```

```bash
sudo systemctl restart grafana-server
ss -tlnp | grep 3000      # expected: 127.0.0.1:3000
```

ufw already blocks port 3000 from outside, but this keeps it closed even if the firewall is ever disabled.

### 5.3 ⬜ Confirm gateway → origin

See [2.4](#24-optional-which-group-the-gateway-uses-towards-the-origin) (tshark or `$ssl_curve`).

---

## Final verification

| Test | Where / command | Expected | Status |
|---|---|---|---|
| PQC site | Browser: `https://harvestnowdecryptlater.pqc/login` | Quantum-safe, PQC ML-DSA Root CA | ✅ |
| Dashboard | Check now | connected · no problems | ✅ |
| ML-KEM client → GW | `$OSSL s_client -connect 2.24.59.4:443 -servername <PQC_DOMAIN> -groups X25519MLKEM768` | `Negotiated TLS1.3 group: X25519MLKEM768` | ✅ |
| ML-KEM on origin | `$OSSL s_client -connect 127.0.0.1:443 -servername <ORIGIN> -groups X25519MLKEM768` (on the server) | `X25519MLKEM768` | ✅ |
| Origin blocked | `curl -m 10 -sv https://grafana.petrugiurca.net/ -o /dev/null` (from the internet) | timeout | ✅ |
| Firewall | `sudo ufw status verbose` | active; 22, 80 open; 443 only from 2.24.59.4 | ✅ |
| Saving in Grafana | edit and save a dashboard on `.pqc` | no "origin not allowed" | ✅ |
| Cookie | DevTools → Cookies → `grafana_session` | `Secure`, `HttpOnly` | ✅ |
| Origin certificate renewal | `sudo certbot renew --dry-run` | success | ⬜ to check |
| Gateway → origin | tshark / `$ssl_curve` | `4588` / X25519MLKEM768 | ⬜ |
| Grafana local only | `ss -tlnp \| grep 3000` | `127.0.0.1:3000` | ⬜ |

---

## Rollback

If `.pqc` stops working and you can't find the cause quickly:

1. **ufw**: `sudo ufw allow 443/tcp`. As a last resort, `sudo ufw disable` (ufw was inactive before the migration).
2. **nginx**: comment out `allow 2.24.59.4; deny all;` or restore the backup:
   ```bash
   sudo rsync -a /root/backup-nginx-<DATE>/ /etc/nginx/
   sudo nginx -t && sudo systemctl reload nginx
   ```
3. **Grafana**: restore the config:
   ```bash
   sudo cp /root/backup-grafana.ini-<DATE> /etc/grafana/grafana.ini
   sudo systemctl restart grafana-server
   ```
   If you want to use `https://<ORIGIN>` again, `root_url`, `domain` and `csrf_trusted_origins` must be set back to the origin's values.
4. **Full exit**: remove the server address from the dashboard, then delete the `pqc-origin.txt` block and the ufw rule for the gateway.

Rolling back makes the origin public and **Not quantum-safe** again. Use it only temporarily.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Failed to set groups` with `openssl s_client` | macOS uses LibreSSL 3.3.6 | `brew install openssl@3` and use `$(brew --prefix openssl@3)/bin/openssl` |
| macOS `curl` → `handshake failure` against the gateway | macOS curl uses LibreSSL, no ML-KEM | Expected. Test in the browser or with OpenSSL 3.5+ |
| `.pqc` does not resolve in the terminal | Only the browser knows `.pqc` domains | Connect to `2.24.59.4:443` with `-servername <PQC_DOMAIN>` |
| `verify error:num=19` | PQC ML-DSA Root CA is not in OpenSSL's store | Expected. Use `-CAfile` with the root certificate |
| Origin negotiates ML-KEM although the system has OpenSSL 3.0.13 | nginx is built against a different OpenSSL | `nginx -V` shows the version actually used |
| 403 Forbidden on `<ORIGIN>` | `allow 2.24.59.4; deny all;` | Intended behaviour |
| 403 on `.pqc` too | `$remote_addr` is not the gateway IP (e.g. `real_ip`) | Check the IP in `access.log`, remove `real_ip` |
| Dashboard: check times out | Gateway not allowed in ufw or the cloud firewall | `sudo ufw status`, `sudo tail -f /var/log/ufw.log` |
| Locked out of SSH | `ufw enable` without `allow OpenSSH` | Provider's web console → `ufw allow OpenSSH` |
| "origin not allowed" when saving in Grafana | CSRF: `domain`/`root_url` not set to `.pqc` | Stage 4.1 + restart + log in again |
| Redirect loop | `enforce_domain = true` | `enforce_domain = false` |
| Gateway stops connecting after ~3 months | The origin's Let's Encrypt certificate expired | Keep port 80 open for HTTP-01 or switch to DNS-01; `certbot renew --dry-run` |

---

*The verification token was intentionally replaced with `<TOKEN>`. Last updated: 8 December 2026.*
