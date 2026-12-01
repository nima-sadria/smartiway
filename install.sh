#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() { printf 'SmartiWay: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
Usage:
  sudo bash install.sh --domain proxy.example.com --email admin@example.com
  sudo bash install.sh --domain proxy.example.com --certificate /path/fullchain.pem --key /path/privkey.pem
  sudo bash install.sh --local [--panel-port 18088]
Options: --with-ssh --with-whatsapp --admin-password-file /path/to/private-file
Updates to an installed stack enable both SSH and WhatsApp.
Ubuntu 22.04, 24.04 or 26.04, or Debian 12 or 13, with systemd (amd64 or arm64).
Re-run the same command to update in place.
HELP
}
if [[ $# -eq 0 || "$1" == --help ]]; then usage; exit 0; fi

domain= email= certificate= key= password_file= local_mode=0 with_ssh=0 with_whatsapp=0 panel_port=18088
tls_args=()
while (( $# )); do
    case "$1" in
        --local) local_mode=1; shift ;;
        --with-ssh) with_ssh=1; shift ;;
        --with-whatsapp) with_whatsapp=1; shift ;;
        --domain|--email|--certificate|--key|--admin-password-file|--panel-port)
            [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || fail "Missing argument for $1"
            case "$1" in
                --domain) domain=$2 ;;
                --email) email=$2 ;;
                --certificate) certificate=$2 ;;
                --key) key=$2 ;;
                --admin-password-file) password_file=$2 ;;
                --panel-port) panel_port=$2 ;;
            esac
            shift 2 ;;
        *) fail "Unknown option $1" ;;
    esac
done

[[ "$EUID" == 0 ]] || fail "Run the installer with sudo."
[[ "$(cat /proc/1/comm)" == systemd ]] || fail "Enable systemd, then start the distribution again."
source /etc/os-release
nginx_package=nginx
nginx_pcre=libpcre2-8-0
case "$ID:${VERSION_ID:-}" in
    ubuntu:22.04)
        nginx_package=nginx-core
        nginx_pcre=libpcre3
        nginx_ssl=libssl3
        ;;
    debian:12) nginx_ssl=libssl3 ;;
    ubuntu:24.04|ubuntu:26.04|debian:13) nginx_ssl=libssl3t64 ;;
    *) fail "Detected ${PRETTY_NAME:-$ID}. Supported systems: Ubuntu 22.04, 24.04, 26.04 and Debian 12, 13." ;;
esac
arch=$(dpkg --print-architecture)
case "$arch" in
    amd64)
        mita_digest=4de66f6e8617a92fe5a873bb29ef792cb43a0bc729ecec179b955d135645dabb
        sing_box_digest=2e1c5c0f1e5d9323ea7cdecd41cd2f1cb68685e4161c4cb24068abd5248f0f31
        ;;
    arm64)
        mita_digest=07838f0e89049343eb9ab8f30d882be0ba240c696342036b52f140d3c5fa059e
        sing_box_digest=33fd6b3e2f2bce8cff52f81d71d43877fcd56871196c76754a56977f4c01163d
        ;;
    *) fail "Detected architecture $arch. Supported architectures: amd64 and arm64." ;;
esac
[[ "$panel_port" =~ ^[1-9][0-9]{0,4}$ && "$panel_port" -ge 1024 && "$panel_port" -le 65535 ]] ||
    fail "Choose a panel port between 1024 and 65535."
for reserved in 2222 5222 587 8199 8388 8443 8448 9000 10001 10002 10003; do
    [[ "$panel_port" != "$reserved" ]] || fail "The panel port conflicts with a service port."
done
if (( local_mode )); then
    [[ -z "$domain$certificate$key$email" ]] || fail "Local mode manages its own TLS certificate."
    host=localhost
    listen=127.0.0.1
    origin="http://localhost:$panel_port"
else
    [[ "$domain" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] ||
        fail "Pass the public DNS hostname with --domain."
    if [[ -n "$certificate$key" ]]; then
        [[ -s "$certificate" && -s "$key" ]] || fail "Pass readable --certificate and --key files."
        tls_args=(--certificate "$(realpath -s -- "$certificate")" --key "$(realpath -s -- "$key")")
        certificate=$(realpath "$certificate")
        key=$(realpath "$key")
    else
        [[ "$email" == *@* ]] || fail "Pass --email for Let's Encrypt or provide a certificate and key."
        tls_args=(--email "$email")
    fi
    host=$domain
    listen=0.0.0.0
    origin="https://$domain"
fi
if [[ -n "$password_file" ]]; then
    [[ -f "$password_file" ]] || fail "The password file must be a regular file."
    password_file=$(realpath "$password_file")
    [[ "$(stat -c %a "$password_file")" == 600 ]] || fail "The password file must have mode 0600."
fi

source_dir=$(cd -- "$(dirname -- "$0")" && pwd)
[[ -f "$source_dir/app.py" && -f "$source_dir/requirements.txt" && -f "$source_dir/smartiway.sh" ]] ||
    fail "Run install.sh from the SmartiWay checkout."
root=/opt/smartiway-stack
app="$root/app"
state="$root/state"
bin="$root/bin"
unit=smartiway-stack
launcher=/usr/local/bin/smartiway
exec 9>/run/smartiway-stack.lock
flock -n 9 || fail "Another installation is running."
if [[ -e "$launcher" || -L "$launcher" ]]; then
    [[ -L "$launcher" && "$(readlink "$launcher")" == "$bin/smartiway" ]] ||
        fail "$launcher is already owned by another installation."
fi
for directory in "$root" "$app" "$state"; do
    [[ ! -L "$directory" ]] || fail "Expected a real directory at $directory."
done
[[ ! -L "$state/installer-owned" ]] || fail "The installer ownership marker must be a regular file."
if [[ -d "$root" && ! -f "$state/installer-owned" && ! -f "$state/install-profile" ]]; then
    fail "Could not identify $root as a SmartiWay installation."
fi
install -d "$root" "$app" "$state" "$bin" "$state/tls" "$state/mita" "$state/sing-box" "$state/smtp"
printf '%s\n' smartiway-stack > "$state/installer-owned"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

if [[ ! -e "$app/config.json" && -z "$password_file" ]]; then
    ( : </dev/tty ) 2>/dev/null || fail "Use a terminal or provide --admin-password-file."
fi
enable_ssh=0
enable_whatsapp=0
if [[ -f "$state/install-profile" ]]; then
    read -r installed_host installed_port installed_ssh installed_whatsapp extra < "$state/install-profile"
    [[ "$installed_host" == "$host" && "$installed_port" == "$panel_port" && -z "$extra" &&
       "$installed_ssh" =~ ^[01]$ && "$installed_whatsapp" =~ ^[01]$ ]] ||
        fail "Repeat the original hostname and panel port."
    with_ssh=1
    with_whatsapp=1
    enable_ssh=$((with_ssh - installed_ssh))
    enable_whatsapp=$((with_whatsapp - installed_whatsapp))
fi
profile="$host $panel_port $with_ssh $with_whatsapp"

packages=(ca-certificates curl git python3-venv openssl "$nginx_pcre" "$nginx_ssl" zlib1g libcrypt1)
if (( with_ssh )) && [[ ! -x /usr/sbin/sshd ]]; then packages+=(openssh-server); fi
if (( ! local_mode )) && [[ -z "$certificate" ]]; then packages+=(certbot); fi
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -qy --no-install-recommends "${packages[@]}"

# Check newly requested listeners without disturbing services already installed.
probe_optional_service() {
    local service=$1 exec_start=$2
    local unit_file="/etc/systemd/system/$service.service"
    if [[ -e "$unit_file" || -L "$unit_file" ]]; then
        [[ ! -L "$unit_file" ]] && grep -Fxq "ExecStart=$exec_start" "$unit_file" ||
            fail "The $service unit is already owned by another installation."
        if systemctl is-active --quiet "$service.service"; then return 1; fi
    fi
    return 0
}

first_install=0
probe_ssh=0
probe_whatsapp=0
if [[ ! -f "$app/config.json" ]]; then
    first_install=1
    probe_ssh=$with_ssh
    probe_whatsapp=$with_whatsapp
else
    if (( enable_ssh )) && probe_optional_service "$unit-ssh" "/usr/sbin/sshd -D -e -f $state/sshd_config"; then
        probe_ssh=1
    fi
    if (( enable_whatsapp )) && probe_optional_service "$unit-whatsapp" "$root/venv/bin/python -u $app/whatsapp_proxy_server.py"; then
        probe_whatsapp=1
    fi
fi
if (( first_install || probe_ssh || probe_whatsapp )); then
    python3 - "$listen" "$panel_port" "$first_install" "$probe_ssh" "$probe_whatsapp" <<'PY'
import socket
import sys

listen, port, first_install, ssh, whatsapp = sys.argv[1:]
ports = []
if first_install == "1":
    ports += [(socket.SOCK_STREAM, "127.0.0.1", number) for number in (int(port), 10001, 10002, 10003)]
    ports += [(socket.SOCK_STREAM, listen, number) for number in (443, 587, 8388, 8448, 9000)]
    ports += [(socket.SOCK_DGRAM, listen, number) for number in (8388, 9000)]
if ssh == "1":
    ports.append((socket.SOCK_STREAM, listen, 2222))
if whatsapp == "1":
    ports += [(socket.SOCK_STREAM, listen, number) for number in (5222, 8199, 8443)]
for transport, address, number in ports:
    with socket.socket(socket.AF_INET, transport) as listener:
        try:
            listener.bind((address, number))
        except OSError:
            sys.exit(f"SmartiWay: port {number} on {address} is in use.")
PY
fi

ssh_ports=""
ssh_port_directives=""
if (( with_ssh )); then
    ssh_ports="2222"
    ssh_port_directives="Port 2222"
    if { [[ -f "$state/sshd_config" ]] && grep -Fxq 'Port 22' "$state/sshd_config" &&
        systemctl is-active --quiet "$unit-ssh.service"; } ||
        python3 -c 'import socket, sys
with socket.socket() as listener:
    try:
        listener.bind((sys.argv[1], 22))
    except OSError:
        sys.exit(1)' "$listen"; then
        ssh_ports+=" 22"
        ssh_port_directives+=$'\nPort 22'
    else
        printf 'SmartiWay: TCP port 22 is already in use. Managed SSH will use port 2222.\n' >&2
    fi
fi

chmod 755 "$work"
(
    cd "$work"
    apt-get download "$nginx_package"
    dpkg-deb -x "${nginx_package}"_*.deb nginx
)
install -m 755 "$work/nginx/usr/sbin/nginx" "$bin/nginx"

download_core() {
    local name=$1 url=$2 digest=$3
    curl --proto '=https' -fLsS --retry 2 --max-time 120 "$url" -o "$work/$name.deb"
    printf '%s  %s\n' "$digest" "$work/$name.deb" | sha256sum -c -
    dpkg-deb -x "$work/$name.deb" "$work/$name"
    install -m 755 "$work/$name/usr/bin/$name" "$bin/$name"
}
download_core mita \
    "https://github.com/enfein/mieru/releases/download/v3.40.0/mita_3.40.0_$arch.deb" \
    "$mita_digest"
sing_box_pin=1.14.6
installed_sing_box=""
if [[ -x "$bin/sing-box" ]]; then
    installed_sing_box=$("$bin/sing-box" version | awk '$1 == "sing-box" && $2 == "version" && $3 ~ /^[0-9]+[.][0-9]+[.][0-9]+$/ {print $3}') || installed_sing_box=""
fi
if [[ -z "$installed_sing_box" ]] || ! dpkg --compare-versions "$installed_sing_box" gt "$sing_box_pin"; then
    download_core sing-box \
        "https://github.com/SagerNet/sing-box/releases/download/v$sing_box_pin/sing-box_${sing_box_pin}_linux_$arch.deb" \
        "$sing_box_digest"
fi
if ! getent passwd mita >/dev/null; then
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin mita
fi

if (( local_mode )); then
    if [[ ! -s "$state/tls/cert.pem" || ! -s "$state/tls/key.pem" ]] ||
        ! openssl x509 -in "$state/tls/cert.pem" -checkend 86400 -noout >/dev/null; then
        openssl req -x509 -nodes -newkey rsa:2048 -days 90 -subj /CN=localhost \
            -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
            -keyout "$state/tls/key.pem" -out "$state/tls/cert.pem" 2>"$work/openssl.log" ||
            fail "Could not create the local TLS certificate."
    fi
else
    if [[ -z "$certificate" ]]; then
        cert_name="$unit-$domain"
        if [[ ! -f "$state/acme-lineage" && -L "$state/tls/cert.pem" ]] &&
            [[ "$(readlink "$state/tls/cert.pem")" == "/etc/letsencrypt/live/$domain/fullchain.pem" ]]; then
            cert_name=$domain
        fi
        owned_cert=0
        if [[ "$cert_name" == "$unit-$domain" && ! -e "/etc/letsencrypt/renewal/$cert_name.conf" ]]; then
            owned_cert=1
        fi
        certbot certonly --standalone --non-interactive --agree-tos --keep-until-expiring \
            --cert-name "$cert_name" --email "$email" -d "$domain"
        certificate="/etc/letsencrypt/live/$cert_name/fullchain.pem"
        key="/etc/letsencrypt/live/$cert_name/privkey.pem"
        if (( owned_cert )); then printf '%s\n' "$cert_name" > "$state/acme-lineage"; fi
        install -d /etc/letsencrypt/renewal-hooks/deploy
        cat > /etc/letsencrypt/renewal-hooks/deploy/smartiway-stack <<EOF
#!/bin/sh
set -eu
[ "\$RENEWED_LINEAGE" = "/etc/letsencrypt/live/$cert_name" ] || exit 0
systemctl try-reload-or-restart $unit-nginx.service
systemctl try-restart $unit-sing-box.service $unit-smtp.service
EOF
        chmod 755 /etc/letsencrypt/renewal-hooks/deploy/smartiway-stack
        if (( with_whatsapp )); then
            printf 'systemctl try-restart %s-whatsapp.service\n' "$unit" >> /etc/letsencrypt/renewal-hooks/deploy/smartiway-stack
        fi
    fi
    openssl x509 -in "$certificate" -checkend 0 -noout >/dev/null || fail "Certificate expired."
    openssl x509 -in "$certificate" -noout -checkhost "$domain" | grep -Fq 'does match' ||
        fail "Certificate does not match $domain."
    [[ "$(openssl x509 -in "$certificate" -pubkey -noout)" == "$(openssl pkey -in "$key" -pubout)" ]] ||
        fail "Certificate and private key do not match."
    ln -sfn "$certificate" "$state/tls/cert.pem"
    ln -sfn "$key" "$state/tls/key.pem"
fi

install -m 600 "$source_dir/app.py" "$source_dir/security_storage.py" "$source_dir/uninstall.py" "$source_dir/update_sing_box.py" \
    "$source_dir/whatsapp_proxy_server.py" "$source_dir/requirements.txt" "$app/"
cp -a "$source_dir/static" "$source_dir/smtp-tunnel" "$app/"
python3 -m venv "$root/venv"
python="$root/venv/bin/python"
"$python" -m pip install --disable-pip-version-check -r "$app/requirements.txt"

cat > "$state/panel.env" <<EOF
SMARTIWAY_CREDENTIAL_KEY=$state/credentials.key
SMARTIWAY_MITA_UNIT=$unit-mita
MITA_CONFIG_JSON_FILE=$state/mita/config.json
MITA_UDS_PATH=/run/$unit-mita/mita.sock
SMARTIWAY_SING_BOX_UNIT=$unit-sing-box
SMARTIWAY_SING_BOX_CONFIG=$state/sing-box/config.json
SMARTIWAY_SMTP_UNIT=$unit-smtp
SMARTIWAY_SMTP_CONFIG=$state/smtp/config.yaml
SMARTIWAY_SMTP_USERS=$state/smtp/users.yaml
SMARTIWAY_NGINX_UNIT=$unit-nginx
SMARTIWAY_NGINX_CONFIG=$state/nginx.conf
SMARTIWAY_NGINX_READONLY=1
SMARTIWAY_SSH_UNIT=$unit-ssh
SMARTIWAY_SSH_HOME_ROOT=/var/lib/smartiway-ssh-homes
SMARTIWAY_SSH_HOST_KEY_PUB=$state/ssh-key.pub
SMARTIWAY_SSH_PORTS="$ssh_ports"
SMARTIWAY_WHATSAPP_UNIT=$unit-whatsapp
EOF

"$python" - "$root" "$host" "$listen" "$origin" "$panel_port" "$with_ssh" <<'PY'
import json
import secrets
import sys
from pathlib import Path

import yaml

root, host, listen, origin, port, ssh = sys.argv[1:]
root = Path(root)
state = root / "state"
tls = state / "tls"
config = root / "app/config.json"

def initialize(path, content):
    if not path.exists():
        path.write_text(content)

initialize(config, json.dumps({
    "host": "127.0.0.1", "port": int(port), "public_origin": origin,
    "server_host_override": host, "proxy_listen": listen,
    "manage_ssh": ssh == "1", "ssh_ports": [2222],
    "tls_certificate": str(tls / "cert.pem"), "tls_key": str(tls / "key.pem"),
}, indent=2))

initialize(state / "mita/config.json", json.dumps({
    "listenIPAddress": listen,
    "portBindings": [{"port": 9000, "protocol": protocol} for protocol in ("TCP", "UDP")],
    "users": [{"name": "smartiway-internal-bootstrap", "password": secrets.token_urlsafe(48)}],
}))
initialize(state / "sing-box/config.json", json.dumps({"inbounds": [], "outbounds": [{"type": "direct"}]}))
initialize(state / "smtp/users.yaml", "users: {}\n")
initialize(state / "smtp/config.yaml", yaml.safe_dump({"server": {
    "host": listen, "port": 587, "hostname": host,
    "cert_file": str(tls / "cert.pem"), "key_file": str(tls / "key.pem"),
    "users_file": str(state / "smtp/users.yaml"),
}}))
PY

set -a
source "$state/panel.env"
set +a
if ! "$python" -c 'import json,sys; sys.exit(not json.load(open(sys.argv[1])).get("admin_password_hash"))' "$app/config.json"; then
    if [[ -n "$password_file" ]]; then
        "$python" "$app/app.py" init-admin --password-file "$password_file"
    else
        "$python" "$app/app.py" init-admin </dev/tty
    fi
fi
if systemctl is-active --quiet "$unit-panel.service"; then systemctl stop "$unit-panel.service"; fi
"$python" "$app/app.py" migrate-credentials

install -d -m 755 /var/lib/smartiway-nginx
panel_location="location / { proxy_pass http://127.0.0.1:$panel_port; }"
if (( local_mode )); then panel_location='location / { return 404; }'; fi
cat > "$state/nginx.conf" <<EOF
user www-data;
worker_processes auto;
pid /run/$unit-nginx.pid;
error_log /dev/null crit;
events { worker_connections 512; }
http {
    access_log off;
    client_body_temp_path /var/lib/smartiway-nginx/body;
    proxy_temp_path /var/lib/smartiway-nginx/proxy;
    fastcgi_temp_path /var/lib/smartiway-nginx/fastcgi;
    uwsgi_temp_path /var/lib/smartiway-nginx/uwsgi;
    scgi_temp_path /var/lib/smartiway-nginx/scgi;
    client_max_body_size 1m;
    map \$uri \$backend_port {
        /vless-ws 10001;
        /trojan-ws 10002;
        /vmess-ws 10003;
    }
    server {
        listen $listen:443 ssl;
        server_name $host;
        ssl_certificate $state/tls/cert.pem;
        ssl_certificate_key $state/tls/key.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        location ~ ^/(vless|trojan|vmess)-ws$ {
            proxy_pass http://127.0.0.1:\$backend_port;
            proxy_http_version 1.1;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_set_header Host \$host;
        }
        $panel_location
    }
}
EOF
"$bin/nginx" -t -c "$state/nginx.conf"
"$bin/sing-box" check -c "$state/sing-box/config.json"

write_unit() {
    local name=$1 command=$2 additional=$3
    cat > "/etc/systemd/system/$unit-$name.service" <<EOF
[Unit]
Description=SmartiWay $name
After=network.target
[Service]
Type=exec
UMask=0077
$additional
ExecStart=$command
Restart=on-failure
RestartSec=2
EOF
}

write_unit panel "$python -u $app/app.py" "WorkingDirectory=$app
EnvironmentFile=$state/panel.env
Environment=PATH=$bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
write_unit mita "$bin/mita run" "RuntimeDirectory=$unit-mita
Environment=MITA_CONFIG_JSON_FILE=$MITA_CONFIG_JSON_FILE
Environment=MITA_UDS_PATH=$MITA_UDS_PATH"
write_unit sing-box "$bin/sing-box run -c $SMARTIWAY_SING_BOX_CONFIG" ""
write_unit smtp "$python -u $app/smtp-tunnel/server.py -c $SMARTIWAY_SMTP_CONFIG" ""
write_unit nginx "$bin/nginx -c $state/nginx.conf -g 'daemon off;'" \
    'ExecReload=/bin/kill -s HUP $MAINPID'
services=("$unit-panel.service" "$unit-nginx.service" "$unit-mita.service" "$unit-sing-box.service" "$unit-smtp.service")
if (( with_ssh )); then
    groupadd -f sshuttle-users
    [[ ! -L /var/lib/smartiway-ssh-homes ]] || fail "Expected a real managed SSH home directory."
    install -d -m 0711 /var/lib/smartiway-ssh-homes
    if [[ ! -s "$state/ssh-key" ]]; then ssh-keygen -q -t ed25519 -N '' -f "$state/ssh-key"; fi
    cat > "$state/sshd_config" <<EOF
$ssh_port_directives
ListenAddress $listen
HostKey $state/ssh-key
PasswordAuthentication yes
PermitRootLogin no
KbdInteractiveAuthentication no
AllowGroups sshuttle-users
AllowTcpForwarding local
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
EOF
    write_unit ssh "/usr/sbin/sshd -D -e -f $state/sshd_config" 'ExecStartPre=/usr/bin/install -d -m 755 /run/sshd'
    services+=("$unit-ssh.service")
fi
if (( with_whatsapp )); then
    write_unit whatsapp "$python -u $app/whatsapp_proxy_server.py" "Type=notify
TimeoutStartSec=15s
Environment=SMARTIWAY_TLS_CERTIFICATE=$state/tls/cert.pem
Environment=SMARTIWAY_TLS_KEY=$state/tls/key.pem
Environment=SMARTIWAY_WHATSAPP_BIND=$listen"
    services+=("$unit-whatsapp.service")
fi

cat > "/etc/systemd/system/$unit.target" <<EOF
[Unit]
Description=SmartiWay proxy stack
Requires=${services[*]}
After=${services[*]}
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl restart "${services[@]}" ||
    fail "A service failed to start. For the WhatsApp relay, run: journalctl -u $unit-whatsapp.service -n 40 --no-pager"
systemctl enable --now "$unit.target"
ready=0
for attempt in $(seq 1 40); do
    if curl -fsS --max-time 2 -o /dev/null "http://127.0.0.1:$panel_port/" 2>/dev/null &&
        "$bin/mita" status 2>/dev/null | grep -q RUNNING; then
        ready=1
        break
    fi
    sleep .25
done
[[ "$ready" == 1 ]] || fail "Panel or Mita did not start. Check journalctl -u $unit-panel -u $unit-mita."
for service in "${services[@]}"; do
    systemctl is-active --quiet "$service" || fail "$service did not start. Check journalctl -u $service."
done
if (( with_ssh )); then
    (cd "$app" && "$python" -c 'from uninstall import restore_ssh; restore_ssh()')
fi
if (( ! local_mode )); then
    curl -fsS --max-time 5 --resolve "$host:443:127.0.0.1" -o /dev/null "$origin/" ||
        fail "Nginx HTTPS validation failed. For private CAs, use a locally trusted chain."
fi
if (( enable_ssh )); then
    systemctl stop "$unit-panel.service"
    status=0
    (cd "$app" && "$python" -c 'from app import load_config, save_config
config = load_config()
config.update(manage_ssh=True, ssh_ports=[2222])
save_config(config)') || status=$?
    systemctl start "$unit.target" "$unit-panel.service"
    (( status == 0 )) || fail "Could not enable SSH in the panel configuration."
    printf 'SmartiWay SSH enabled on TCP port 2222.\n'
fi
printf '%s\n' "$profile" > "$state/install-profile"
if (( ! local_mode )); then
    printf '%s\0' "${tls_args[@]}" > "$state/update-tls"
fi
install -m 755 "$source_dir/smartiway.sh" "$bin/smartiway"
if [[ ! -d "$(dirname -- "$launcher")" ]]; then
    install -d -m 755 "$(dirname -- "$launcher")"
fi
ln -sfn "$bin/smartiway" "$launcher"
printf 'SmartiWay is running at %s/\n' "$origin"
