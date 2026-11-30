# SmartiWay — Multi-Protocol Proxy, Tunnel & Censorship-Bypass Manager

A responsive, zero-leak web management panel and **3X-UI API compatible** controller for multi-protocol proxy & DPI-bypass servers:

* **Sing-box (Port 443 TLS & Port 8448 HTTPS & Port 8388 SS):** VLESS-WS-TLS, Trojan-WS-TLS, VMess-WS-TLS, Authenticated HTTPS CONNECT Proxy (TLS), and Shadowsocks (AES-128-GCM).
* **Mieru / Mita (Ports 9000–9010 TCP & UDP):** High-performance obfuscated proxy.
* **WhatsApp Censorship-Bypass Proxy (Ports 8443 TLS, 5222 TCP, 8199 Media):** Official WhatsApp proxy architecture with 1-click `wa.me/proxy` deep links and QR codes.
* **SMTP Covert DPI-Bypass Tunnel (Port 587 STARTTLS):** Disguises arbitrary SOCKS5 traffic as Postfix SMTP/TLS email handshakes.
* **SSH Tunnel & sshuttle VPN (Ports 22 & 2222):** Compatible with HTTP Injector, NPV Tunnel, and `sshuttle --dns`.
* **Anti-DNS-Leak & Client IP Shield:** Encrypted DNS-over-HTTPS (DoH), DNS-over-TLS (DoT), Clash Fake-IP (`198.18.0.0/16`), and zero client IP header forwarding.

---

## 🔒 Security & Access Architecture

* **Root Domain (`https://<YOUR_DOMAIN>/`):** Serves an Nginx Web Server & Gateway Login page so the Proxy Manager Dashboard is hidden from root scanners.
* **Custom Secret Dashboard Path (`https://<YOUR_DOMAIN>/portal`):** Configurable via `panel_path` in **Settings**.
* **Subscription Portal (`https://<YOUR_DOMAIN>/sub/<token>`)** provides a private, revocable URL for Mihomo subscriptions and structured configuration downloads.
* **Internal Nginx & Certbot Manager:** Public Nginx UI port (`8090`) is bound strictly to `127.0.0.1` and managed from inside the authenticated Proxy Manager Dashboard.

---

## 🤖 3X-UI Compatible REST API

Use the panel's integration token in the `Authorization: Bearer <API_TOKEN>` header. It grants access only to 3X-UI inbound management. Client IDs in API paths are opaque IDs returned by the inbound list.

* `GET /panel/api/inbounds/list` — List all active inbounds with client stats and `notes` / `comment` metadata.
* `POST /panel/api/inbounds/addClient` — Provision a client across all protocols with `email` (username), `password`/`id`, and `notes`/`comment`.
* `POST /panel/api/inbounds/updateClient/<clientId>` — Update the `password`, `notes`, or `comment` fields for an existing client.
* `POST /panel/api/inbounds/<id>/delClient/<clientId>` — Delete a client from all protocols.
* `GET /panel/api/openapi.json` — Full OpenAPI 3.0 specification.

## Local setup and credential migration

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp config.example.json config.json
.venv/bin/python app.py init-admin
.venv/bin/python app.py
```

Open `http://localhost:8088`. For a new instance, `init-admin` prompts for a password and creates the credential key. The default key path is `~/.config/smartiway/credentials.key` for the panel's operating-system account. Set `SMARTIWAY_CREDENTIAL_KEY` to use another private path. Keep a protected backup of the key separately from the encrypted data.

For an existing instance, stop the panel, retain its `config.json`, and run `.venv/bin/python app.py migrate-credentials` as the panel account before restarting. Migration verifies the encrypted records and saves an encrypted backup in `data/users_meta.json.migration.enc`. A legacy administrator password is upgraded after a successful sign-in. Installations using the old default password and administrators who lose their password must use `.venv/bin/python app.py reset-admin` offline and then restart. This also rotates the integration token.

Migrated users need new subscription links. For deployments with proxy services, run **Retry service synchronization** for migrated users before distributing the links. VLESS and VMess client IDs are regenerated during migration. Client apps that expect a raw or Base64 list of credential-bearing links need a structured configuration or a compatible client. The subscription URL itself grants access to the user's configuration and should be shared privately.

The panel stores administrator passwords as Argon2id hashes. Mieru, Shadowsocks, and SMTP Tunnel still need their operational secrets in private, service-owned configuration files. SMTP clients verify the server certificate using system trust or the configured CA file. Enable `manage_ssh` only when this instance provisions SSH accounts. For legacy SSH records, verify each operating-system account before adopting it. SmartiWay recognizes an existing managed account by its GECOS marker `SmartiWay <user-id>`, using the user's opaque panel ID.

## HTTPS reverse proxy

Set `public_origin` to the external HTTPS origin and keep the panel backend on a private listener. Add only the reverse proxy's address or network to `trusted_proxies`. The proxy should replace `X-Real-IP` with the peer address.

Set `server_host_override` when clients connect to a different host from the panel. When it is blank, the app uses the hostname from `public_origin` or the configured listener. Set `tls_certificate` and `tls_key` to enable the sing-box HTTPS listener. Pass the corresponding paths to the standalone WhatsApp relay as `SMARTIWAY_TLS_CERTIFICATE` and `SMARTIWAY_TLS_KEY` if it serves TLS. These settings are instance-specific. For installations using older certificate paths, set them explicitly before restarting those services.

Define the following in the Nginx `http` context.

```nginx
map $uri $smartiway_route {
    default /page;
    / /;
    ~^/sub/ /sub/:token;
    ~^/api/sub/ /sub/:token;
    ~^/panel/api/ /panel/api/:route;
    ~^/api/ /api/:route;
}
log_format smartiway '$request_method $smartiway_route $status';
```

Apply this to the location that proxies requests to the panel.

```nginx
location / {
    access_log /var/log/nginx/smartiway-access.log smartiway;
    error_log /dev/null crit;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_pass http://127.0.0.1:8088;
}
```

Use the same format for any additional panel locations, including legacy subscription paths. Check the effective configuration with `nginx -t` before reloading. The app also records route templates and status codes. Regenerate the local stylesheet with `npx tailwindcss@3.4.19 --content "static/index.html,static/app.js,app.py" --output static/panel.css --minify`.
