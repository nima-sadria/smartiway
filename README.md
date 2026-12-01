# SmartiWay — Multi-Protocol Proxy, Tunnel & Censorship-Bypass Manager

<img src="static/brand/wordmark-light.png" alt="SmartiWay logo" width="420">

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
* **Subscription Portal (`https://<YOUR_DOMAIN>/sub/<token>`)** provides a private, revocable URL for mobile proxy clients, Mihomo subscriptions and structured configuration downloads.
* **Nginx controls:** SmartiWay reports its Nginx service status in the authenticated dashboard. The separate Nginx UI project is available for Linux and macOS. Its default port is `9000`, which overlaps the Mieru port in this installer. SmartiWay's installer sets up Nginx on `443`.

---

## 🤖 3X-UI Compatible REST API

In SmartiWay, open **Settings** and copy the **3X-UI Compatible API Token**. **Renew** replaces the token and invalidates the previous one.

In 3x-ui, open **Nodes → Add Node**. Enter the SmartiWay panel's hostname and its HTTPS port (usually `443`), use `/` as **Base Path**, paste the token, and leave **TLS verification** enabled. Click **Test Connection**, then save the node and select its VLESS, VMess, Trojan, or Shadowsocks inbounds in **Clients**. If the panels share a trusted private network, **Allow private address** permits 3x-ui to reach SmartiWay on that network. A SmartiWay installation in `--local` mode listens on loopback and cannot be reached from another server.

The integration token is sent in the `Authorization: Bearer <API_TOKEN>` header. The node API can inspect status and manage client assignments on SmartiWay's four fixed 3x-ui inbounds. Create or edit listeners, manage the panel, and configure Mieru, SSH, or SMTP from SmartiWay. Protect this token as a management credential because the inbound API returns client configuration secrets.

To let 3x-ui's Stable node update action update sing-box, run `sudo smartiway enable-node-core-update` on the SmartiWay host. Its integration token can then queue a stable core update. The updater verifies the official SagerNet asset's SHA-256, checks the existing configuration, and restores the previous binary if the service fails to restart. Check the installed version on the next heartbeat, or view the job outcome with `sudo journalctl -u smartiway-stack-core-update.service -n 30`. Use `sudo smartiway disable-node-core-update` to revoke this permission.

* `GET /panel/api/inbounds/list` — List all active inbounds with client stats and `notes` / `comment` metadata.
* `POST /panel/api/inbounds/addClient` — Create a client with `email` (username), `password`/`id`, `notes`/`comment`, and an optional `inbounds` array per client or request.
* `POST /panel/api/inbounds/updateClient/<clientId>` — Update the `password`, `notes`, or `comment` fields for an existing client.
* `POST /panel/api/inbounds/<id>/delClient/<clientId>` — Delete a client from all protocols.
* `GET /panel/api/openapi.json` — Full OpenAPI 3.0 specification.

## One-command installation

The installer supports Ubuntu 22.04, 24.04 and 26.04 and Debian 12 and 13 on amd64 and arm64 with systemd. Point a DNS hostname at the server and run this from a terminal. Replace the hostname and email before running it.

```sh
git clone https://github.com/nima-sadria/smartiway.git && sudo bash smartiway/install.sh --domain proxy.example.com --email admin@example.com
```

The installer asks for an administrator password and starts the panel, Mita, sing-box, SMTP Tunnel and the Nginx TLS front end. It uses Let's Encrypt with port 80 available for certificate issuance and renewal. For an existing certificate, pass `--certificate /path/fullchain.pem --key /path/privkey.pem` in place of `--email`. The default public ports are 443, 587 and 8448 over TCP, and 8388 and 9000 over TCP/UDP. Optional flags `--with-ssh` and `--with-whatsapp` enable the SSH tunnel on port 2222 and the shared WhatsApp relay. Enable SSH only for users you trust with an operating-system account.

For a loopback-only WSL installation with systemd, replace the domain and email flags with `--local` and open `http://localhost:18088/`. This mode creates a local TLS certificate at `/opt/smartiway-stack/state/tls/cert.pem`. Trust that certificate explicitly in test clients. The integrated instance is managed by `smartiway-stack.target`. A first unattended installation can pass a mode-0600 password file with `--admin-password-file`.

The installer starts SmartiWay and enables it at system boot. Run `sudo smartiway` over SSH to open the maintenance menu, or run a command directly.

```sh
sudo smartiway update
sudo smartiway reset-password
sudo smartiway uninstall
```

Updates enable SSH and the WhatsApp relay and retain users and configuration under `/opt/smartiway-stack`. If the `smartiway` command is missing on an older installation, run `git -C smartiway pull --ff-only && sudo bash smartiway/install.sh` once with the original domain and TLS options. Password reset restarts the panel and rotates its management API token.

SSH listens on TCP 2222. Select **SSH / sshuttle** when creating a user or editing their inbounds. The WhatsApp relay listens on TCP 8443 (TLS chat), 5222 (chat), and 8199 (media). Allow the relevant ports through the firewall for connections from outside.

### Uninstall

```sh
sudo smartiway uninstall --dry-run
sudo smartiway uninstall
```

Uninstall permanently removes the stack's services, application files, configuration, databases, keys, managed SSH accounts and their installer-owned home directories. It also removes the dedicated certificate renewal hook and any dedicated Let's Encrypt certificate issued by the installer. Shared system packages and accounts, externally supplied certificates, and SSH home directories from older releases outside the installer's directory are retained. The older `--purge` flag still runs the same full uninstall.

### Per-user inbounds

Choose one or more available inbounds in **Add User**. The panel applies the selection to authentication in each service and publishes connection settings only for selected private inbounds. The API accepts `inbounds` with IDs `vless`, `trojan`, `vmess`, `shadowsocks`, `mieru`, `https-proxy`, `ssh` and `smtp`. Existing records and older API clients that omit the field keep the previous assignment behavior. The WhatsApp relay uses its own shared endpoint.

Open the subscription link in a browser to see the download page for the account. You can also select the page explicitly with `?format=web`. If the account has SMTP Tunnel, download and extract its client package, then use the page's copyable start and stop commands for Windows, Linux, or macOS. Run them from the extracted folder. The package contains the account details in `config.yaml`.

Shadowrocket receives Clash-compatible YAML with separate assigned Mieru transports and SSH ports. The INCY response includes extended Mieru and SSH share links alongside the standard nodes. Use `?format=shadowrocket` or `?format=extended` to select these formats explicitly. SSH exports include managed listeners, with TCP 22 added when available and TCP 2222 used by default. The native YAML and sing-box JSON exports carry the pinned public SSH host key.

The selected proxies use the server's outbound connection. Internet reachability depends on the deployment network and the destinations reachable from that server.

## Manual panel setup and credential migration

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp config.example.json config.json
.venv/bin/python app.py init-admin
.venv/bin/python app.py
```

Open `http://localhost:8088`. For a new instance, `init-admin` prompts for a password and creates the credential key. The default key path is `~/.config/smartiway/credentials.key` for the panel's operating-system account. Set `SMARTIWAY_CREDENTIAL_KEY` to use another private path. Keep a protected backup of the key separately from the encrypted data.

For an existing instance, stop the panel, retain its `config.json`, and run `.venv/bin/python app.py migrate-credentials` as the panel account before restarting. Migration verifies the encrypted records and saves an encrypted backup in `data/users_meta.json.migration.enc`. A legacy administrator password is upgraded after a successful sign-in. Installations using the old default password and administrators who lose their password must use `.venv/bin/python app.py reset-admin` offline and then restart. This also rotates the integration token.

Migrated users need new subscription links. For deployments with proxy services, run **Retry service synchronization** for migrated users before distributing the links. VLESS and VMess client IDs are regenerated during migration. The subscription URL serves a Base64 feed of assigned VLESS, VMess, Trojan and Shadowsocks links by default, including for clients that do not identify themselves. It serves YAML to Clash, Mihomo and Stash and JSON to sing-box based on client identification. Use `?format=base64`, `?format=raw`, `?format=clash`, or `?format=sing-box` to select the format explicitly. Use `?format=web` for the download page. The subscription URL grants access to the user's configuration. Share it privately.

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
