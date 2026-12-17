#!/usr/bin/env bash
#
# Installer for torx, the Tor proxy manager.
#
# One command installs torx, installs Tor and opens the menu:
#
#   curl -fsSL https://raw.githubusercontent.com/meran77777/tor/main/install.sh | sudo bash
#
# The installer runs on Debian based systems such as Debian, Ubuntu and Kali
# Linux.

set -euo pipefail

REPO_RAW_URL="https://raw.githubusercontent.com/meran77777/tor/main/torx.py"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
TARGET="${BIN_DIR}/torx"

# The files that torx makes while it runs.
RENEW_SCRIPT="/usr/local/sbin/torx-renew"
FIREWALL_SCRIPT="/usr/local/sbin/torx-firewall"
CRON_FILE="/etc/cron.d/torx"
STATE_DIR="/etc/torx"
SYSTEMD_UNITS=(
    "/etc/systemd/system/torx-renew.timer"
    "/etc/systemd/system/torx-renew.service"
    "/etc/systemd/system/torx-firewall.service"
)

# Whether to install the Tor package, and whether to open the menu.
WITH_TOR=1
START_AFTER_INSTALL=1

# Earlier versions of this project used these paths. The installer removes
# them, because an old program in an earlier part of PATH hides the new one.
LEGACY_PATHS=("/usr/bin/torx" "/usr/share/torx" "/usr/bin/restart_tor.sh")

WORK_DIR=""

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'
    C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'
else
    C_RESET=''; C_BOLD=''; C_RED=''; C_GREEN=''; C_YELLOW=''
fi

info()  { printf '%s\n' "${C_BOLD}::${C_RESET} $*"; }
ok()    { printf '%s\n' "${C_GREEN}[ok]${C_RESET} $*"; }
warn()  { printf '%s\n' "${C_YELLOW}[warn]${C_RESET} $*" >&2; }
die()   { printf '%s\n' "${C_RED}[error]${C_RESET} $*" >&2; exit 1; }

cleanup() {
    if [ -n "${WORK_DIR}" ] && [ -d "${WORK_DIR}" ]; then
        rm -rf -- "${WORK_DIR}"
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Installer for torx, the Tor proxy manager.

Usage:
  ./install.sh                install torx and Tor, then open the menu
  ./install.sh --no-start     install everything, do not open the menu
  ./install.sh --no-tor       install torx only, do not touch the Tor package
  ./install.sh --uninstall    remove torx and every file that it made
  ./install.sh --prefix DIR   install into DIR, not into /usr/local/bin
  ./install.sh --help         show this text

Remote install, in one command:
  curl -fsSL https://raw.githubusercontent.com/meran77777/tor/main/install.sh | sudo bash

The installer runs on Debian based systems such as Debian, Ubuntu and Kali
Linux.
EOF
}

# True when the installer runs from a file, and not from a pipe. In a pipe
# "$0" is the shell, thus a path that starts at "$0" means nothing.
running_from_file() {
    [ -f "$0" ]
}

# True when a terminal is available, also when stdin is a pipe.
have_terminal() {
    { : >/dev/tty; } 2>/dev/null
}

require_root() {
    if [ "$(id -u)" -eq 0 ]; then
        return
    fi
    if ! running_from_file; then
        die "This installer needs root rights. Run it again as:
  curl -fsSL ${REPO_RAW_URL%/torx.py}/install.sh | sudo bash"
    fi
    if command -v sudo >/dev/null 2>&1; then
        info "This installer needs root rights. It starts again through sudo."
        exec sudo -- "$0" "$@"
    fi
    die "Run this installer as root, or install sudo first."
}

detect_os() {
    if [ ! -r /etc/os-release ]; then
        warn "/etc/os-release is missing. The installer does not test the distribution."
        return
    fi
    # shellcheck disable=SC1091
    . /etc/os-release
    local family="${ID:-unknown} ${ID_LIKE:-}"
    case "${family}" in
        *debian*|*ubuntu*|*kali*)
            info "This system is ${PRETTY_NAME:-${ID:-unknown}}."
            ;;
        *)
            warn "${PRETTY_NAME:-${ID:-This system}} is not a Debian based distribution."
            warn "torx installs, but its package commands need apt-get."
            ;;
    esac
}

ensure_python() {
    if command -v python3 >/dev/null 2>&1; then
        return
    fi
    info "Python 3 is missing. The installer installs it."
    command -v apt-get >/dev/null 2>&1 \
        || die "torx needs python3, but apt-get is not available to install it."
    DEBIAN_FRONTEND=noninteractive apt-get update -qq \
        || warn "apt-get update reported errors."
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3 \
        || die "The installer could not install python3."
}

fetch_source() {
    # The copy beside this script comes first. Thus a git clone installs
    # itself, and not a different version from the network.
    local script_dir
    if running_from_file; then
        script_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
        if [ -f "${script_dir}/torx.py" ]; then
            info "The installer uses ${script_dir}/torx.py"
            cp -- "${script_dir}/torx.py" "${WORK_DIR}/torx.py"
            return
        fi
    fi

    info "The installer downloads torx.py"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --retry-delay 2 -o "${WORK_DIR}/torx.py" "${REPO_RAW_URL}" \
            || die "The download failed. Test the network and try again."
    elif command -v wget >/dev/null 2>&1; then
        wget -q --tries=3 -O "${WORK_DIR}/torx.py" "${REPO_RAW_URL}" \
            || die "The download failed. Test the network and try again."
    else
        die "This system has no curl and no wget to download torx.py."
    fi
    [ -s "${WORK_DIR}/torx.py" ] || die "The file that arrived is empty."
}

verify_source() {
    local error
    # Show the error in the source only, and not the full Python traceback.
    if ! error="$(python3 - "${WORK_DIR}/torx.py" 2>&1 <<'PY'
import sys
path = sys.argv[1]
try:
    with open(path, "rb") as handle:
        compile(handle.read(), path, "exec")
except SyntaxError as exc:
    sys.exit(f"line {exc.lineno}: {exc.msg}")
except OSError as exc:
    sys.exit(str(exc))
PY
    )"; then
        warn "${error}"
        die "torx.py does not compile. The installer stops here."
    fi
    ok "The source compiles."
}

remove_legacy() {
    local path
    for path in "${LEGACY_PATHS[@]}"; do
        if [ -e "${path}" ]; then
            info "The installer removes the earlier installation at ${path}"
            rm -rf -- "${path}"
        fi
    done
}

install_tor_package() {
    [ "${WITH_TOR}" -eq 1 ] || return 0
    printf '\n'
    info "The installer installs the Tor package..."
    # A failure here is not fatal. torx is in place, and it can try again.
    if ! "${TARGET}" --install; then
        warn "The installer could not install Tor. Run 'sudo torx --install'"
        warn "after you correct the problem."
        return 0
    fi
}

start_torx() {
    [ "${START_AFTER_INSTALL}" -eq 1 ] || return 0
    if ! have_terminal; then
        info "No terminal is available, thus the menu stays closed."
        info "Run 'torx' in a terminal to use it."
        return 0
    fi
    printf '\n'
    # In a pipe the standard input is the download. The menu needs the
    # terminal, thus the installer gives the terminal back here.
    "${TARGET}" </dev/tty || true
}

print_hints() {
    printf '\n'
    printf '%s\n' "  ${C_BOLD}torx${C_RESET}                        open the menu"
    printf '%s\n' "  ${C_BOLD}torx --check${C_RESET}                test the path through Tor"
    printf '%s\n' "  ${C_BOLD}torx --new-ip --get-ip${C_RESET}      change the exit IP and show it"
    printf '%s\n' "  ${C_BOLD}torx --every 45s${C_RESET}            change the exit IP every 45 seconds"
    printf '%s\n' "  ${C_BOLD}torx -i wlan0${C_RESET}               send the traffic of wlan0 through Tor"
    printf '%s\n' "  ${C_BOLD}torx --help${C_RESET}                 show every option"
    printf '\n'
}

do_install() {
    detect_os
    ensure_python

    WORK_DIR="$(mktemp -d)"
    fetch_source
    verify_source
    remove_legacy

    install -d -m 0755 "${BIN_DIR}"
    # The mode is 0755, never 0777. Every local user can write a file with
    # the mode 0777, and root then runs it.
    install -m 0755 -o root -g root "${WORK_DIR}/torx.py" "${TARGET}"
    ok "torx is at ${TARGET}"

    if ! command -v torx >/dev/null 2>&1; then
        warn "${BIN_DIR} is not in your PATH. Run ${TARGET}, or add this line:"
        warn "  export PATH=\"${BIN_DIR}:\$PATH\""
    fi

    install_tor_package

    printf '\n'
    ok "The installation is complete."
    print_hints
    start_torx
}

stop_services() {
    local unit
    # The firewall rules must go away before their script.
    if [ -x "${FIREWALL_SCRIPT}" ]; then
        info "The installer removes the firewall rules of the interface mode."
        "${FIREWALL_SCRIPT}" down >/dev/null 2>&1 || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        for unit in torx-renew.timer torx-firewall.service; do
            systemctl disable --now "${unit}" >/dev/null 2>&1 || true
        done
    fi
}

do_uninstall() {
    local removed=0
    local path
    stop_services
    for path in "${TARGET}" "${RENEW_SCRIPT}" "${FIREWALL_SCRIPT}" \
                "${CRON_FILE}" "${SYSTEMD_UNITS[@]}" "${STATE_DIR}" \
                "${LEGACY_PATHS[@]}"; do
        if [ -e "${path}" ]; then
            rm -rf -- "${path}"
            ok "Removed ${path}"
            removed=1
        fi
    done
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if [ "${removed}" -eq 0 ]; then
        info "There is nothing to remove. torx is not installed."
    else
        ok "torx is removed. The Tor package is still here."
        info "Remove it with: sudo apt-get remove tor"
    fi
}

main() {
    # Keep the first arguments. Thus a restart through sudo keeps them too.
    local original_args=("$@")
    local action="install"

    while [ "$#" -gt 0 ]; do
        case "$1" in
            -h|--help)      usage; exit 0 ;;
            -u|--uninstall) action="uninstall" ;;
            --no-tor)       WITH_TOR=0 ;;
            --no-start)     START_AFTER_INSTALL=0 ;;
            --prefix)
                [ "$#" -ge 2 ] || die "--prefix needs a directory."
                BIN_DIR="$2"; TARGET="${BIN_DIR}/torx"; shift ;;
            *) die "torx does not know the option $1 (try --help)" ;;
        esac
        shift
    done

    require_root ${original_args[@]+"${original_args[@]}"}

    if [ "${action}" = "uninstall" ]; then
        do_uninstall
    else
        do_install
    fi
}

main "$@"
