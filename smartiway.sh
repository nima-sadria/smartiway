#!/usr/bin/env bash
set -euo pipefail
umask 077

root=/opt/smartiway-stack
unit=smartiway-stack

fail() { printf 'SmartiWay: %s\n' "$*" >&2; exit 1; }

usage() {
    printf '%s\n' 'smartiway                 Open the maintenance menu' \
        'smartiway update          Update SmartiWay and enable SSH and WhatsApp' \
        'smartiway enable-node-core-update   Allow the 3x-ui node token to update sing-box' \
        'smartiway disable-node-core-update  Disable that permission' \
        'smartiway reset-password  Reset the administrator password and start the panel' \
        'smartiway uninstall       Remove SmartiWay and its data' \
        'smartiway uninstall --dry-run  Preview removal'
}

update() {
    local host port ssh whatsapp extra
    local -a flags tls_args
    read -r host port ssh whatsapp extra < "$root/state/install-profile"
    [[ -n "$host" && -n "$port" && "$ssh" =~ ^[01]$ && "$whatsapp" =~ ^[01]$ && -z "$extra" ]] ||
        fail 'The installation profile is invalid.'
    flags=(--panel-port "$port" --with-ssh --with-whatsapp)
    if [[ "$host" == localhost ]]; then
        flags+=(--local)
    else
        [[ -s "$root/state/update-tls" ]] || fail 'Run install.sh once with your original domain and TLS options.'
        mapfile -d '' -t tls_args < "$root/state/update-tls"
        flags+=(--domain "$host" "${tls_args[@]}")
    fi
    checkout=$(mktemp -d)
    trap 'rm -rf -- "$checkout"' EXIT
    git clone --depth 1 --branch main https://github.com/nima-sadria/smartiway.git "$checkout"
    bash "$checkout/install.sh" "${flags[@]}"
}

reset_password() {
    exec 9>"/run/$unit.lock"
    flock -n 9 || fail 'Another SmartiWay maintenance operation is running.'
    systemctl stop "$unit-panel.service"
    trap 'systemctl start smartiway-stack.target smartiway-stack-panel.service' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    (
        set -a
        source "$root/state/panel.env"
        exec "$root/venv/bin/python" "$root/app/app.py" reset-admin
    )
    systemctl start "$unit.target" "$unit-panel.service"
    trap - EXIT INT TERM
    printf 'SmartiWay panel started. Sign in with the new password.\n'
}

if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
    usage
    exit 0
fi
if (( EUID != 0 )); then exec sudo -- "$0" "$@"; fi
[[ -f "$root/state/install-profile" ]] || fail 'SmartiWay is not installed.'

if (( $# == 0 )); then
    [[ -t 0 ]] || { usage; exit 1; }
    printf 'SmartiWay maintenance\n\n'
    PS3='Choose an option: '
    select action in 'SmartiWay uninstall' 'SmartiWay update' 'Reset password' 'Exit'; do
        case "$REPLY" in
            1) set -- uninstall; break ;;
            2) set -- update; break ;;
            3) set -- reset-password; break ;;
            4) exit 0 ;;
            *) printf 'Choose a number from 1 to 4.\n' ;;
        esac
    done
    if (( $# == 0 )); then exit 0; fi
fi

case "$*" in
    update) (update) ;;
    enable-node-core-update)
        install -m 600 /dev/null "$root/state/allow-node-core-update"
        printf '%s\n' 'Remote updates for stable sing-box enabled.'
        ;;
    disable-node-core-update)
        rm -f -- "$root/state/allow-node-core-update"
        printf '%s\n' 'Remote updates for sing-box disabled.'
        ;;
    reset-password) (reset_password) ;;
    'uninstall --dry-run') exec python3 "$root/app/uninstall.py" --dry-run ;;
    uninstall)
        [[ -t 0 ]] || fail 'Uninstall requires a terminal to confirm removal.'
        python3 "$root/app/uninstall.py" --dry-run
        read -r -p 'Permanently remove SmartiWay and its data? Type yes: ' confirmation
        if [[ "$confirmation" == yes ]]; then exec python3 "$root/app/uninstall.py"; fi
        ;;
    *) usage; exit 1 ;;
esac
