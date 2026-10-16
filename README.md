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
* **Universal Subscription Portal (`https://<YOUR_DOMAIN>/sub/<username>`):** Single subscription URL & QR code that auto-adapts to proxy apps (Shadowrocket, Clash/Mihomo, v2box, Streisand, Karing, NekoBox) and browsers.
* **Internal Nginx & Certbot Manager:** Public Nginx UI port (`8090`) is bound strictly to `127.0.0.1` and managed from inside the authenticated Proxy Manager Dashboard.

---

## 🤖 3X-UI Compatible REST API

Supports standard 3X-UI endpoints with Bearer Token or Session Cookie authentication (`Authorization: Bearer <API_TOKEN>`):

* `GET /panel/api/inbounds/list` — List all active inbounds with client stats and `notes` / `comment` metadata.
* `POST /panel/api/inbounds/addClient` — Provision a client across all protocols with `email` (username), `password`/`id`, and `notes`/`comment`.
* `POST /panel/api/inbounds/updateClient/<id>` — Update client credentials and `notes`/`comment`.
* `POST /panel/api/inbounds/<id>/delClient/<clientId>` — Delete a client from all protocols.
* `GET /panel/api/openapi.json` — Full OpenAPI 3.0 specification.
