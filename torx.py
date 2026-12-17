#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
torx - command line manager for the Tor proxy.

torx installs Tor, controls the service and changes the exit IP. It runs on
Debian based distributions (Debian, Ubuntu, Kali Linux). It uses only the
Python 3 standard library, thus it works on a new system with no extra
packages.

torx has two modes:

  * The SOCKS mode gives a local SOCKS5 proxy. Each program must point to it.
  * The interface mode sends all the traffic of one network interface
    through Tor. The programs behind that interface need no proxy settings.

Run ``torx`` for the menu, or ``torx --help`` for the command line options.
"""

from __future__ import annotations

import argparse
import enum
import fcntl
import json
import logging
import math
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

__version__ = "3.0.0"

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
TORRC_PATH = Path("/etc/tor/torrc")
BACKUP_PATH = Path("/etc/tor/torrc.torx.bak")
STATE_DIR = Path("/etc/torx")
STATE_PATH = STATE_DIR / "torx.conf"

RENEW_SCRIPT_PATH = Path("/usr/local/sbin/torx-renew")
FIREWALL_SCRIPT_PATH = Path("/usr/local/sbin/torx-firewall")
CRON_FILE_PATH = Path("/etc/cron.d/torx")
SYSTEMD_DIR = Path("/etc/systemd/system")
RENEW_SERVICE_PATH = SYSTEMD_DIR / "torx-renew.service"
RENEW_TIMER_PATH = SYSTEMD_DIR / "torx-renew.timer"
FIREWALL_SERVICE_PATH = SYSTEMD_DIR / "torx-firewall.service"

DEFAULT_SOCKS_PORT = "9050"
DEFAULT_TRANS_PORT = "9040"
DEFAULT_DNS_PORT = "5353"
DEFAULT_CONTROL_PORT = "9051"

# Tor maps the names that it resolves onto this address range. The traffic to
# these addresses must go to the transparent port, or onion names do not work.
VIRTUAL_NETWORK = "10.192.0.0/10"

# Addresses that must not go through Tor. They are local, and Tor cannot
# reach them.
LOCAL_NETWORKS = (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4", "240.0.0.0/4",
)

# Endpoints for the exit IP lookup. The first one also tells whether the
# request really left the network through Tor.
IP_ENDPOINTS = (
    "https://check.torproject.org/api/ip",
    "https://api.ipify.org",
    "https://checkip.amazonaws.com",
)

# Tor selects exit nodes with ISO 3166-1 alpha-2 codes. The code for the
# United Kingdom is "gb". The code "uk" matches no relay at all.
COUNTRY_NAMES: Dict[str, str] = {
    "at": "Austria", "au": "Australia", "be": "Belgium", "bg": "Bulgaria",
    "br": "Brazil", "ca": "Canada", "ch": "Switzerland", "cl": "Chile",
    "cz": "Czechia", "de": "Germany", "dk": "Denmark", "ee": "Estonia",
    "es": "Spain", "fi": "Finland", "fr": "France", "gb": "United Kingdom",
    "gr": "Greece", "hk": "Hong Kong", "hr": "Croatia", "hu": "Hungary",
    "id": "Indonesia", "ie": "Ireland", "il": "Israel", "in": "India",
    "is": "Iceland", "it": "Italy", "jp": "Japan", "kr": "South Korea",
    "lt": "Lithuania", "lu": "Luxembourg", "lv": "Latvia", "md": "Moldova",
    "mx": "Mexico", "my": "Malaysia", "nl": "Netherlands", "no": "Norway",
    "nz": "New Zealand", "pl": "Poland", "pt": "Portugal", "ro": "Romania",
    "rs": "Serbia", "se": "Sweden", "sg": "Singapore", "si": "Slovenia",
    "sk": "Slovakia", "th": "Thailand", "tr": "Turkey", "tw": "Taiwan",
    "ua": "Ukraine", "us": "United States", "za": "South Africa",
}

# Frequent mistakes, mapped onto the code that Tor accepts.
COUNTRY_ALIASES: Dict[str, str] = {
    "uk": "gb", "en": "gb", "ger": "de", "usa": "us", "uae": "ae",
    "ned": "nl", "hol": "nl", "swe": "se", "sui": "ch", "esp": "es",
    "fra": "fr", "ita": "it", "jpn": "jp", "can": "ca",
}

COUNTRY_CODE_RE = re.compile(r"^[a-z]{2}$")
INTERFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,14}$")

# The intervals that the menu offers, in seconds.
SCHEDULE_PRESETS: Tuple[Tuple[int, str], ...] = (
    (15, "every 15 seconds"),
    (30, "every 30 seconds"),
    (45, "every 45 seconds"),
    (60, "every minute"),
    (300, "every 5 minutes"),
    (900, "every 15 minutes"),
    (1800, "every 30 minutes"),
    (3600, "every hour"),
    (14400, "every 4 hours"),
    (86400, "once a day"),
)

MIN_INTERVAL_SECONDS = 5
MAX_INTERVAL_SECONDS = 86400

# The most start times that torx writes into one cron file.
MAX_CRON_STARTS = 12

# Below this interval a restart of the service is too slow. torx then uses
# the control port, because Tor needs some seconds to start again.
FAST_INTERVAL_SECONDS = 300

logger = logging.getLogger("torx")


# --------------------------------------------------------------------------
# Banner
# --------------------------------------------------------------------------
BANNER_UNICODE = r"""
 ███╗   ███╗ ██████╗ ██╗  ██╗██████╗ ██╗  ██╗███╗   ██╗
 ████╗ ████║ ╚════██╗██║  ██║██╔══██╗██║  ██║████╗  ██║
 ██╔████╔██║  █████╔╝███████║██████╔╝███████║██╔██╗ ██║
 ██║╚██╔╝██║  ╚═══██╗██╔══██║██╔══██╗╚════██║██║╚██╗██║
 ██║ ╚═╝ ██║ ██████╔╝██║  ██║██║  ██║     ██║██║ ╚████║
 ╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝     ╚═╝╚═╝  ╚═══╝
"""

BANNER_ASCII = r"""
  __  __ _____  _   _ ____  _  _    _   _
 |  \/  |___ / | | | |  _ \| || |  | \ | |
 | |\/| | |_ \ | |_| | |_) | || |_ |  \| |
 | |  | |___) ||  _  |  _ < |__   _| |\  |
 |_|  |_|____/ |_| |_|_| \_\   |_| |_| \_|
"""


# --------------------------------------------------------------------------
# Terminal helpers
# --------------------------------------------------------------------------
def _colors_enabled() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM", "") in ("", "dumb"):
        return False
    return sys.stdout.isatty()


def _unicode_enabled() -> bool:
    """True when the terminal can show the box drawing characters."""
    encoding = (sys.stdout.encoding or "").lower()
    return "utf" in encoding


class Palette:
    """ANSI escapes. They are empty when the output is not a colour terminal."""

    def __init__(self, enabled: bool) -> None:
        self.reset = "\033[0m" if enabled else ""
        self.bold = "\033[1m" if enabled else ""
        self.dim = "\033[2m" if enabled else ""
        self.red = "\033[31m" if enabled else ""
        self.green = "\033[32m" if enabled else ""
        self.yellow = "\033[33m" if enabled else ""
        self.blue = "\033[34m" if enabled else ""
        self.magenta = "\033[35m" if enabled else ""
        self.cyan = "\033[36m" if enabled else ""


C = Palette(_colors_enabled())


class _LevelFormatter(logging.Formatter):
    """Mark the warnings and the errors. Keep the info messages plain."""

    PREFIXES = {
        logging.DEBUG: f"{C.dim}[debug]{C.reset} ",
        logging.WARNING: f"{C.yellow}[warn]{C.reset} ",
        logging.ERROR: f"{C.red}[error]{C.reset} ",
        logging.CRITICAL: f"{C.red}[error]{C.reset} ",
    }

    def format(self, record: logging.LogRecord) -> str:
        return self.PREFIXES.get(record.levelno, "") + record.getMessage()


def configure_logging(verbose: bool) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_LevelFormatter())
    logger.handlers[:] = [handler]
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.propagate = False


def terminal_size() -> Tuple[int, int]:
    size = shutil.get_terminal_size(fallback=(80, 24))
    return size.columns, size.lines


def clear_screen() -> None:
    if sys.stdout.isatty():
        # Move the cursor to the top, erase the screen and erase the
        # scrollback buffer.
        sys.stdout.write("\033[H\033[2J\033[3J")
        sys.stdout.flush()


def banner(compact: bool = False) -> str:
    """Return the program banner."""
    if compact:
        return f"{C.bold}{C.cyan}M3HR4N{C.reset}  {C.dim}torx v{__version__}{C.reset}"
    art = BANNER_UNICODE if _unicode_enabled() else BANNER_ASCII
    return f"{C.cyan}{art.strip(chr(10))}{C.reset}"


def print_banner() -> bool:
    """Show the banner. Return True when torx used the short form."""
    columns, lines = terminal_size()
    # The art needs 7 lines and 56 columns. A smaller terminal shows the
    # short form, because the art then pushes the menu off the screen.
    compact = lines < 28 or columns < 60
    print(banner(compact=compact))
    print()
    return compact


def rule(title: str = "", width: int = 56) -> str:
    """Return a section line for the menu."""
    bar = "-" if not _unicode_enabled() else "\u2500"
    if not title:
        return f"{C.dim}{bar * width}{C.reset}"
    head = f"{bar * 2} {title} "
    tail = bar * max(0, width - len(head))
    return f"{C.dim}{head}{tail}{C.reset}"


def ask(prompt: str) -> Optional[str]:
    """Read one line. Return None when the user stops with Ctrl+C or Ctrl+D."""
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None


def ask_yes_no(prompt: str, default: bool = False) -> bool:
    """Ask a question that has a yes or a no answer."""
    suffix = "[Y/n]" if default else "[y/N]"
    answer = ask(f"{prompt} {suffix}: ")
    if answer is None:
        return False
    if not answer:
        return default
    return answer.lower() in ("y", "yes")


# --------------------------------------------------------------------------
# SOCKS5 client (standard library only, PySocks and requests are not needed)
# --------------------------------------------------------------------------
SOCKS5_ERRORS = {
    1: "general SOCKS server failure",
    2: "the ruleset does not allow this connection",
    3: "the network is unreachable",
    4: "the host is unreachable",
    5: "the connection was refused",
    6: "the TTL expired",
    7: "the command is not supported",
    8: "the address type is not supported",
}

MAX_RESPONSE_BYTES = 256 * 1024


class SocksError(Exception):
    """The SOCKS proxy refused the connection, or it could not relay it."""


class SocksTimeout(SocksError):
    """Tor accepted the request, but it did not open a circuit.

    Usually Tor is still in its start phase, or the network blocks it. Thus
    another destination gives the same result.
    """


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise SocksError("the proxy closed the connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def socks5_connect(proxy_host: str, proxy_port: int, dest_host: str,
                   dest_port: int, timeout: float) -> socket.socket:
    """Open a TCP tunnel to dest_host:dest_port through a SOCKS5 proxy.

    torx sends the destination host name to the proxy. Thus Tor resolves the
    name inside its own network. This is the socks5h behaviour.
    """
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        # The greeting: version 5, one method, "no authentication".
        sock.sendall(b"\x05\x01\x00")
        version, method = _recv_exact(sock, 2)
        if version != 0x05:
            raise SocksError(f"the proxy sent SOCKS version {version}")
        if method != 0x00:
            raise SocksError("the proxy asks for authentication, which torx "
                             "does not support")

        host_bytes = dest_host.encode("idna")
        if len(host_bytes) > 255:
            raise SocksError("the destination host name is too long for SOCKS5")
        request = (b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes
                   + struct.pack("!H", dest_port))
        sock.sendall(request)

        try:
            reply = _recv_exact(sock, 4)
        except socket.timeout as exc:
            raise SocksTimeout(
                f"Tor did not open a circuit in {timeout:.0f}s"
            ) from exc
        if reply[1] != 0x00:
            raise SocksError(SOCKS5_ERRORS.get(reply[1], f"SOCKS error {reply[1]}"))

        # Read the bound address. The stream then starts at the payload.
        atyp = reply[3]
        if atyp == 0x01:
            _recv_exact(sock, 4)
        elif atyp == 0x03:
            _recv_exact(sock, _recv_exact(sock, 1)[0])
        elif atyp == 0x04:
            _recv_exact(sock, 16)
        else:
            raise SocksError(f"the proxy reply has address type {atyp}, which "
                             f"torx does not support")
        _recv_exact(sock, 2)
        return sock
    except Exception:
        sock.close()
        raise


def _dechunk(body: bytes) -> bytes:
    """Decode a body that has the chunked transfer encoding."""
    out = bytearray()
    while True:
        line_end = body.find(b"\r\n")
        if line_end == -1:
            break
        size_field = body[:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_field, 16)
        except ValueError:
            break
        if size == 0:
            break
        start = line_end + 2
        out += body[start:start + size]
        body = body[start + size + 2:]
    return bytes(out)


def http_get_via_socks(url: str, proxy_port: int, proxy_host: str = "127.0.0.1",
                       timeout: float = 20.0) -> str:
    """Make a small HTTP or HTTPS GET request through the Tor SOCKS proxy."""
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    host = parts.hostname
    if not host:
        raise SocksError(f"the URL is not valid: {url}")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    sock = socks5_connect(proxy_host, proxy_port, host, port, timeout)
    try:
        if parts.scheme == "https":
            context = ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=host)
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: torx\r\n"
            "Accept: */*\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n"
        )
        sock.sendall(request.encode("ascii"))

        chunks: List[bytes] = []
        received = 0
        while received < MAX_RESPONSE_BYTES:
            data = sock.recv(16384)
            if not data:
                break
            chunks.append(data)
            received += len(data)
        raw = b"".join(chunks)
    finally:
        try:
            sock.close()
        except OSError:
            pass

    head, separator, body = raw.partition(b"\r\n\r\n")
    if not separator:
        raise SocksError("the HTTP response from the remote host is not complete")
    header_lines = head.split(b"\r\n")
    status_parts = header_lines[0].split(None, 2)
    if len(status_parts) < 2 or not status_parts[1].isdigit():
        raise SocksError("the HTTP status line is not valid")
    status = int(status_parts[1])
    if status != 200:
        raise SocksError(f"the remote host answered with HTTP {status}")
    if any(line.lower().startswith(b"transfer-encoding:") and b"chunked" in line.lower()
           for line in header_lines[1:]):
        body = _dechunk(body)
    return body.decode("utf-8", errors="replace").strip()


# --------------------------------------------------------------------------
# torrc helpers
# --------------------------------------------------------------------------
# The directives that torx reads and writes. The key is the lower case name.
TORRC_DISPLAY_NAMES: Dict[str, str] = {
    "socksport": "SocksPort",
    "exitnodes": "ExitNodes",
    "strictnodes": "StrictNodes",
    "entrynodes": "EntryNodes",
    "excludenodes": "ExcludeNodes",
    "transport": "TransPort",
    "dnsport": "DNSPort",
    "automaphostsonresolve": "AutomapHostsOnResolve",
    "virtualaddrnetworkipv4": "VirtualAddrNetworkIPv4",
    "controlport": "ControlPort",
    "cookieauthentication": "CookieAuthentication",
    "cookieauthfile": "CookieAuthFile",
}


def options_display_name(canonical: str) -> str:
    """Return the spelling that torrc uses for a directive."""
    return TORRC_DISPLAY_NAMES.get(canonical, canonical)


def torrc_directive(line: str) -> Tuple[Optional[str], str]:
    """Return the lower case option name and the value of a torrc line.

    An empty line and a comment line both give (None, ""). torrc accepts the
    prefixes ``+``, ``/`` and ``\\`` in front of an option. torx ignores them
    when it compares the names.
    """
    text = line.strip()
    if not text or text.startswith("#"):
        return None, ""
    parts = text.split(None, 1)
    name = parts[0].lstrip("+/\\").lower()
    if not name:
        return None, ""
    value = parts[1].strip() if len(parts) > 1 else ""
    # torrc accepts a comment after a value. Remove it.
    value = value.split("#", 1)[0].strip()
    return name, value


def split_address_port(raw: str, default_port: str) -> Tuple[str, str]:
    """Split a Tor port value into an address and a port.

    Tor accepts ``9050``, ``127.0.0.1:9050`` and flags after the value, for
    example ``9050 IsolateDestAddr``.
    """
    first = raw.split()[0] if raw.split() else ""
    if not first:
        return "127.0.0.1", default_port
    if first.startswith("unix:"):
        return first, "0"
    if ":" in first:
        address, _, port = first.rpartition(":")
        address = address.strip("[]") or "127.0.0.1"
        return address, port if port.isdigit() else default_port
    if first.isdigit():
        return "127.0.0.1", first
    return "127.0.0.1", default_port


def normalise_country_codes(raw: str) -> Tuple[List[str], List[str]]:
    """Split the user input into the valid codes and the rejected words."""
    tokens = [t for t in re.split(r"[\s,;]+", raw.strip().lower()) if t]
    codes: List[str] = []
    invalid: List[str] = []
    for token in tokens:
        code = COUNTRY_ALIASES.get(token, token)
        if not COUNTRY_CODE_RE.match(code):
            invalid.append(token)
            continue
        if code not in codes:
            codes.append(code)
    return codes, invalid


def format_exit_nodes(codes: Sequence[str]) -> str:
    """Build the ExitNodes value. Tor needs a list with commas."""
    return ",".join("{%s}" % code for code in codes)


def describe_countries(value: str) -> str:
    """Make the ExitNodes value easy to read."""
    codes = [part.strip("{} ").lower() for part in value.split(",") if part.strip()]
    codes = [code for code in codes if code]
    if not codes:
        return "any country"
    return ", ".join(f"{code} ({COUNTRY_NAMES[code]})" if code in COUNTRY_NAMES
                     else code for code in codes)


class ConfigChange(enum.Enum):
    """The result of a torrc edit.

    A boolean cannot show the difference between "no change was necessary",
    which is a success, and "the file could not be written", which is a
    failure.
    """

    CHANGED = "changed"
    UNCHANGED = "unchanged"
    FAILED = "failed"


class Mode(enum.Enum):
    """The way that the traffic reaches Tor."""

    SOCKS = "socks"
    INTERFACE = "interface"


# --------------------------------------------------------------------------
# Interval helpers
# --------------------------------------------------------------------------
_INTERVAL_UNITS = {
    "s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1,
    "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60,
    "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600,
    "d": 86400, "day": 86400, "days": 86400,
}

_INTERVAL_RE = re.compile(r"^(\d+)\s*([a-z]*)$")


def parse_interval(text: str) -> Optional[int]:
    """Convert an interval such as ``45s``, ``5m`` or ``2h`` into seconds.

    A number with no unit is a number of minutes. This keeps the old
    ``--cron MINUTES`` behaviour.
    """
    match = _INTERVAL_RE.match(text.strip().lower())
    if not match:
        return None
    amount = int(match.group(1))
    unit = match.group(2)
    if not unit:
        return amount * 60
    factor = _INTERVAL_UNITS.get(unit)
    if factor is None:
        return None
    return amount * factor


def format_interval(seconds: int) -> str:
    """Describe an interval in words."""
    if seconds == 86400:
        return "once a day"
    if seconds < 60:
        return "every second" if seconds == 1 else f"every {seconds} seconds"
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return "every hour" if hours == 1 else f"every {hours} hours"
    if seconds % 60 == 0:
        minutes = seconds // 60
        return "every minute" if minutes == 1 else f"every {minutes} minutes"
    return f"every {seconds} seconds"


def systemd_interval(seconds: int) -> str:
    """Write an interval in the form that a systemd timer accepts."""
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}min"
    return f"{seconds}s"


def cron_expression_for_minutes(minutes: int) -> Optional[str]:
    """Return a cron expression for an interval in minutes, or None.

    cron can repeat a job only inside one hour or at a whole hour. Thus an
    interval such as 90 minutes has no cron expression.
    """
    if not 1 <= minutes <= 1440:
        return None
    if minutes == 1:
        return "* * * * *"
    if minutes == 1440:
        return "0 0 * * *"
    if minutes < 60:
        if 60 % minutes != 0:
            return None
        return f"*/{minutes} * * * *"
    if minutes % 60 == 0:
        hours = minutes // 60
        if 24 % hours != 0:
            return None
        return "0 * * * *" if hours == 1 else f"0 */{hours} * * *"
    return None


# --------------------------------------------------------------------------
# Network interface helpers
# --------------------------------------------------------------------------
_SIOCGIFADDR = 0x8915


def list_interfaces() -> List[str]:
    """Return the names of the network interfaces of this system."""
    try:
        names = sorted(name for _, name in socket.if_nameindex())
    except OSError:
        names = []
    if not names:
        try:
            names = sorted(path.name for path in Path("/sys/class/net").iterdir())
        except OSError:
            names = []
    return names


def interface_address(name: str) -> Optional[str]:
    """Return the first IPv4 address of an interface, or None."""
    if not INTERFACE_RE.match(name):
        return None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            packed = fcntl.ioctl(
                sock.fileno(), _SIOCGIFADDR,
                struct.pack("256s", name.encode("ascii")[:15]),
            )
        except OSError:
            return None
    return socket.inet_ntoa(packed[20:24])


def interface_is_up(name: str) -> bool:
    """True when the kernel reports the interface as up."""
    try:
        state = Path(f"/sys/class/net/{name}/operstate").read_text(
            encoding="ascii").strip()
    except OSError:
        return False
    return state in ("up", "unknown")


def default_route_interface() -> Optional[str]:
    """Return the interface of the default route, or None.

    The traffic to the internet leaves through this interface. The interface
    mode must not use it.
    """
    try:
        lines = Path("/proc/net/route").read_text(encoding="ascii").splitlines()
    except OSError:
        return None
    for line in lines[1:]:
        fields = line.split()
        if len(fields) > 2 and fields[1] == "00000000":
            return fields[0]
    return None


def is_listening(host: str, port: str, timeout: float = 2.0) -> bool:
    """True when a program accepts TCP connections on this address."""
    try:
        number = int(port)
    except (TypeError, ValueError):
        return False
    if not 1 <= number <= 65535:
        return False
    target = "127.0.0.1" if host in ("0.0.0.0", "*", "") else host
    try:
        with socket.create_connection((target, number), timeout=timeout):
            return True
    except OSError:
        return False


def port_is_free(port: str, host: str = "127.0.0.1") -> bool:
    """True when no program holds this port on this address."""
    try:
        number = int(port)
    except (TypeError, ValueError):
        return False
    if not 1 <= number <= 65535:
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, number))
        except OSError:
            return False
    return True


def valid_port(port: str) -> bool:
    return port.isdigit() and 1 <= int(port) <= 65535


# --------------------------------------------------------------------------
# State file
# --------------------------------------------------------------------------
def read_state() -> Dict[str, str]:
    """Read the torx state file. It holds the mode and the interface."""
    state: Dict[str, str] = {}
    if not STATE_PATH.exists():
        return state
    try:
        for line in STATE_PATH.read_text(encoding="utf-8",
                                         errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            state[key.strip().lower()] = value.strip().strip('"')
    except OSError as exc:
        logger.debug("cannot read %s: %s", STATE_PATH, exc)
    return state


def state_file_content(state: Dict[str, str]) -> str:
    lines = [
        "# The state of torx. torx writes this file.",
        "# The shell can read it, thus every value must stay simple.",
    ]
    for key in sorted(state):
        lines.append(f"{key}={state[key]}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Manager
# --------------------------------------------------------------------------
class TorManager:
    """Everything that touches the system: packages, service, files, network."""

    def __init__(self, auto_restart: bool = True, assume_yes: bool = False) -> None:
        self._tor_installed_cache: Optional[bool] = None
        self._torrc_cache: Optional[Dict[str, str]] = None
        self._service_backend: Optional[str] = None
        self._state_cache: Optional[Dict[str, str]] = None
        self.auto_restart = auto_restart
        self.assume_yes = assume_yes

    # ---------------- process helpers ----------------
    @staticmethod
    def is_root() -> bool:
        return os.geteuid() == 0

    def _privilege_prefix(self) -> Optional[List[str]]:
        """Return the argv prefix for a command that needs root.

        It gives ``[]`` for root, ``["sudo"]`` when sudo is available, and
        None when the command cannot receive root rights.
        """
        if self.is_root():
            return []
        sudo = shutil.which("sudo")
        if sudo:
            return [sudo]
        return None

    def _run(self, cmd: Sequence[str], sudo: bool = False,
             timeout: Optional[int] = 600, capture: bool = True,
             env_extra: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
        """Run a command. Return (returncode, stdout, stderr).

        This method never raises an exception. It reports a failure with the
        return code, thus the caller decides what to do.
        """
        argv = list(cmd)
        if sudo:
            prefix = self._privilege_prefix()
            if prefix is None:
                return 1, "", ("this command needs root rights, but sudo is not "
                               "installed; run torx as root")
            argv = prefix + argv

        env = None
        if env_extra:
            env = os.environ.copy()
            env.update(env_extra)

        logger.debug("run: %s", " ".join(argv))
        try:
            proc = subprocess.run(
                argv,
                capture_output=capture,
                text=True,
                check=False,
                timeout=timeout,
                env=env,
            )
        except FileNotFoundError:
            return 127, "", f"the command does not exist: {argv[0]}"
        except subprocess.TimeoutExpired:
            return 124, "", f"the command needed more than {timeout}s: {' '.join(argv)}"
        except OSError as exc:
            return 1, "", str(exc)

        stdout = (proc.stdout or "").strip() if capture else ""
        stderr = (proc.stderr or "").strip() if capture else ""
        if proc.returncode != 0:
            logger.debug("exit %s: %s", proc.returncode, stderr or stdout)
        return proc.returncode, stdout, stderr

    # ---------------- privileged file helpers ----------------
    def _write_privileged(self, path: Path, content: str,
                          mode: int = 0o644) -> bool:
        """Write a file that belongs to root.

        torx writes the content into a private temporary file. Then it moves
        the file into its place with ``install``. Thus the destination is
        never half written. The owner and the group of an existing file stay
        the same.
        """
        owner = "root"
        group = "root"
        if path.exists():
            try:
                info = path.stat()
                owner = str(info.st_uid)
                group = str(info.st_gid)
            except OSError:
                pass

        tmp_name = ""
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8",
                                             prefix="torx.", delete=False) as tmp:
                tmp.write(content)
                tmp_name = tmp.name
            os.chmod(tmp_name, 0o600)

            parent = path.parent
            if not parent.is_dir():
                rc, _, err = self._run(["install", "-d", "-m", "0755",
                                        str(parent)], sudo=True)
                if rc != 0:
                    logger.error("torx cannot create %s: %s", parent, err)
                    return False

            rc, out, err = self._run(
                ["install", "-m", format(mode, "04o"), "-o", owner, "-g", group,
                 tmp_name, str(path)],
                sudo=True,
            )
            if rc != 0:
                logger.error("torx cannot write %s: %s", path, err or out)
                return False
            return True
        except OSError as exc:
            logger.error("torx cannot prepare %s: %s", path, exc)
            return False
        finally:
            if tmp_name:
                try:
                    os.remove(tmp_name)
                except OSError:
                    pass

    def _remove_privileged(self, path: Path) -> bool:
        if not path.exists():
            return True
        rc, out, err = self._run(["rm", "-f", str(path)], sudo=True)
        if rc != 0:
            logger.error("torx cannot remove %s: %s", path, err or out)
            return False
        return True

    def _copy_privileged(self, src: Path, dst: Path) -> bool:
        rc, out, err = self._run(["cp", "-a", str(src), str(dst)], sudo=True)
        if rc != 0:
            logger.error("torx cannot copy %s to %s: %s", src, dst, err or out)
            return False
        return True

    def _read_privileged_hex(self, path: Path) -> Optional[bytes]:
        """Read a small binary file that only root can read."""
        try:
            return path.read_bytes()
        except OSError:
            pass
        # "od" prints the bytes as text, thus the content survives the pipe.
        rc, out, _ = self._run(["od", "-An", "-v", "-tx1", str(path)],
                               sudo=True, timeout=30)
        if rc != 0 or not out:
            return None
        try:
            return bytes.fromhex("".join(out.split()))
        except ValueError:
            return None

    def confirm(self, question: str, default: bool = False) -> bool:
        """Ask the user to confirm an action."""
        if self.assume_yes:
            return True
        if not sys.stdin.isatty():
            logger.error("%s torx stops here. Add --yes to answer yes.", question)
            return False
        return ask_yes_no(question, default=default)

    # ---------------- detection ----------------
    def is_tor_installed(self, use_cache: bool = True) -> bool:
        if use_cache and self._tor_installed_cache is not None:
            return self._tor_installed_cache
        found = shutil.which("tor") is not None or Path("/usr/sbin/tor").exists()
        self._tor_installed_cache = found
        return found

    def _require_tor(self) -> bool:
        if not self.is_tor_installed():
            logger.error("Tor is not installed. Run 'torx --install' first.")
            return False
        return True

    def _package_manager(self) -> Optional[str]:
        return shutil.which("apt-get")

    def _require_apt(self) -> bool:
        if self._package_manager() is None:
            logger.error(
                "torx did not find apt-get. The package commands work only on "
                "Debian based systems such as Debian, Ubuntu and Kali Linux."
            )
            return False
        return True

    def has_systemd(self) -> bool:
        return (Path("/run/systemd/system").is_dir()
                and shutil.which("systemctl") is not None)

    def service_backend(self) -> str:
        """Select the way to control the Tor service on this system."""
        if self._service_backend is not None:
            return self._service_backend
        if self.has_systemd():
            backend = "systemctl"
        elif shutil.which("service"):
            backend = "service"
        elif Path("/etc/init.d/tor").exists():
            backend = "initd"
        else:
            backend = "none"
        self._service_backend = backend
        logger.debug("service backend: %s", backend)
        return backend

    def _systemctl(self, *args: str, timeout: int = 120) -> Tuple[int, str, str]:
        return self._run(["systemctl", "--no-pager", *args], sudo=True,
                         timeout=timeout)

    # ---------------- state ----------------
    def state(self, use_cache: bool = True) -> Dict[str, str]:
        if use_cache and self._state_cache is not None:
            return self._state_cache
        self._state_cache = read_state()
        return self._state_cache

    def write_state(self, **values: Optional[str]) -> bool:
        """Change the state file. A value of None removes the key."""
        state = dict(self.state(use_cache=False))
        for key, value in values.items():
            if value is None:
                state.pop(key, None)
            else:
                state[key] = value
        if not self._write_privileged(STATE_PATH, state_file_content(state)):
            return False
        self._state_cache = state
        return True

    @property
    def mode(self) -> Mode:
        value = self.state().get("mode", Mode.SOCKS.value)
        try:
            return Mode(value)
        except ValueError:
            return Mode.SOCKS

    @property
    def interface(self) -> Optional[str]:
        name = self.state().get("interface", "")
        return name or None

    # ---------------- torrc ----------------
    def read_torrc(self, use_cache: bool = True) -> Dict[str, str]:
        """Return the directives of torrc that torx uses."""
        if use_cache and self._torrc_cache is not None:
            return self._torrc_cache

        values: Dict[str, str] = {}
        if not TORRC_PATH.exists():
            logger.debug("torx did not find torrc at %s", TORRC_PATH)
            self._torrc_cache = values
            return values

        try:
            with TORRC_PATH.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    name, value = torrc_directive(line)
                    if name in TORRC_DISPLAY_NAMES:
                        # Tor keeps the last value of most options. SocksPort,
                        # TransPort and DNSPort accumulate. For those torx
                        # shows the first value, because the clients use it.
                        if name in ("socksport", "transport", "dnsport",
                                    "controlport") and name in values:
                            continue
                        values[name] = value
        except OSError as exc:
            logger.error("torx cannot read %s: %s", TORRC_PATH, exc)

        self._torrc_cache = values
        return values

    def invalidate_cache(self) -> None:
        self._torrc_cache = None

    @property
    def socks_address(self) -> Tuple[str, str]:
        raw = self.read_torrc().get("socksport", "") or DEFAULT_SOCKS_PORT
        return split_address_port(raw, DEFAULT_SOCKS_PORT)

    @property
    def socks_port(self) -> str:
        return self.socks_address[1]

    @property
    def control_address(self) -> Optional[Tuple[str, str]]:
        raw = self.read_torrc().get("controlport", "")
        if not raw or raw.strip() in ("0", "auto"):
            return None
        host, port = split_address_port(raw, DEFAULT_CONTROL_PORT)
        if not valid_port(port):
            return None
        return host, port

    def _backup_torrc(self) -> Optional[Path]:
        if not TORRC_PATH.exists():
            return None
        if self._copy_privileged(TORRC_PATH, BACKUP_PATH):
            return BACKUP_PATH
        return None

    def _restore_torrc(self, backup: Path) -> bool:
        if not backup.exists():
            return False
        ok = self._copy_privileged(backup, TORRC_PATH)
        if ok:
            self.invalidate_cache()
        return ok

    def set_torrc_options(self, options: Dict[str, Optional[str]]) -> ConfigChange:
        """Set or remove torrc directives.

        ``options`` maps the name of a directive to its new value. A value of
        None removes every line of that directive.
        """
        if not TORRC_PATH.exists():
            logger.error("%s does not exist. Install Tor before you change its "
                         "configuration.", TORRC_PATH)
            return ConfigChange.FAILED

        try:
            original = TORRC_PATH.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            logger.error("torx cannot read %s: %s", TORRC_PATH, exc)
            return ConfigChange.FAILED

        wanted = {name.lower(): value for name, value in options.items()}
        seen: set = set()
        new_lines: List[str] = []

        for raw_line in original.splitlines(keepends=True):
            name, _ = torrc_directive(raw_line)
            if name is None or name not in wanted:
                new_lines.append(raw_line)
                continue
            value = wanted[name]
            if value is None:
                # Remove the directive.
                seen.add(name)
                continue
            if name in seen:
                # Remove the other lines of the same directive. The file then
                # holds exactly one line for it.
                continue
            seen.add(name)
            new_lines.append(f"{options_display_name(name)} {value}\n")

        missing = [n for n, v in wanted.items() if v is not None and n not in seen]
        if missing:
            if new_lines and not new_lines[-1].endswith("\n"):
                new_lines.append("\n")
            for name in missing:
                new_lines.append(f"{options_display_name(name)} {wanted[name]}\n")

        updated = "".join(new_lines)
        if updated == original:
            logger.debug("torrc already holds the requested values")
            return ConfigChange.UNCHANGED

        if self._backup_torrc() is None:
            logger.error("torx could not make a backup of %s, thus it did not "
                         "change the file.", TORRC_PATH)
            return ConfigChange.FAILED
        if not self._write_privileged(TORRC_PATH, updated):
            return ConfigChange.FAILED
        self.invalidate_cache()
        logger.info("%s is updated.", TORRC_PATH)
        return ConfigChange.CHANGED

    def verify_torrc(self) -> bool:
        """Ask Tor whether it accepts the configuration. This is advice only."""
        if not self.is_tor_installed():
            return True
        tor_bin = shutil.which("tor") or "/usr/sbin/tor"
        rc, out, err = self._run([tor_bin, "--verify-config", "-f", str(TORRC_PATH)],
                                 sudo=True, timeout=60)
        if rc == 0:
            logger.debug("tor --verify-config accepts the configuration")
            return True
        logger.warning("Tor reports a problem in the configuration:\n%s",
                       (err or out) or "(no details)")
        return False

    def apply_configuration(self, change: ConfigChange) -> bool:
        """Restart Tor after a change. Put the old file back after a failure."""
        if change is ConfigChange.FAILED:
            return False
        if change is ConfigChange.UNCHANGED:
            return True
        self.verify_torrc()
        if not self.auto_restart:
            logger.info("torx did not restart Tor. Run 'torx --restart' to use "
                        "the new configuration.")
            return True
        if not self.is_tor_installed():
            return True
        if self.tor_command("restart"):
            return True
        logger.error("Tor does not start with the new configuration.")
        if BACKUP_PATH.exists() and self._restore_torrc(BACKUP_PATH):
            logger.warning("torx put the previous configuration back from %s.",
                           BACKUP_PATH)
            self.tor_command("restart")
        return False

    def show_config(self) -> None:
        values = self.read_torrc(use_cache=False)
        host, port = self.socks_address
        control = self.control_address
        schedule = self.schedule_status()
        print(f"{C.bold}Configuration file{C.reset} : {TORRC_PATH}"
              f"{'' if TORRC_PATH.exists() else '  (it does not exist)'}")
        print(f"{C.bold}Mode{C.reset}               : {self.mode_description()}")
        print(f"{C.bold}SOCKS proxy{C.reset}        : {host}:{port}")
        if self.mode is Mode.INTERFACE:
            print(f"{C.bold}TransPort{C.reset}          : "
                  f"{values.get('transport', '(not set)')}")
            print(f"{C.bold}DNSPort{C.reset}            : "
                  f"{values.get('dnsport', '(not set)')}")
        print(f"{C.bold}Control port{C.reset}       : "
              f"{control[1] if control else 'off'}")
        print(f"{C.bold}Exit nodes{C.reset}         : "
              f"{describe_countries(values.get('exitnodes', ''))}")
        print(f"{C.bold}StrictNodes{C.reset}        : {values.get('strictnodes', '0')}")
        print(f"{C.bold}Automatic change{C.reset}   : {schedule or 'off'}")
        print(f"{C.bold}Service backend{C.reset}    : {self.service_backend()}")

    # ---------------- packages ----------------
    def install_tor(self) -> bool:
        if not self._require_apt():
            return False
        if self.is_tor_installed(use_cache=False):
            logger.info("Tor is installed. torx makes sure that it is current.")

        apt_env = {"DEBIAN_FRONTEND": "noninteractive"}
        logger.info("torx reads the package lists...")
        rc, out, err = self._run(["apt-get", "update"], sudo=True,
                                 timeout=900, env_extra=apt_env)
        if rc != 0:
            # An old entry for a different repository must not stop the
            # installation. Thus this is a warning only.
            logger.warning("apt-get update reported errors: %s",
                           (err or out).splitlines()[-1] if (err or out) else rc)

        packages = ["tor", "tor-geoipdb", "ca-certificates"]
        logger.info("torx installs: %s", ", ".join(packages))
        rc, out, err = self._run(
            ["apt-get", "install", "-y", "-o",
             "Dpkg::Options::=--force-confold"] + packages,
            sudo=True, timeout=1800, env_extra=apt_env,
        )
        if rc != 0:
            logger.error("The installation failed: %s", err or out)
            return False

        self._tor_installed_cache = True
        self.invalidate_cache()
        logger.info("%s[ok]%s Tor is installed.", C.green, C.reset)

        # Some Debian based images do not enable the service.
        if self.service_backend() == "systemctl":
            self._systemctl("enable", "tor", timeout=60)
        self.tor_command("start", quiet=True)
        return True

    def update_tor(self) -> bool:
        if not self._require_apt() or not self._require_tor():
            return False
        apt_env = {"DEBIAN_FRONTEND": "noninteractive"}
        logger.info("torx reads the package lists...")
        self._run(["apt-get", "update"], sudo=True, timeout=900, env_extra=apt_env)
        # "apt-get upgrade <package>" does not upgrade one package. The
        # supported way is "install --only-upgrade".
        rc, out, err = self._run(
            ["apt-get", "install", "-y", "--only-upgrade", "tor", "tor-geoipdb"],
            sudo=True, timeout=1800, env_extra=apt_env,
        )
        if rc != 0:
            logger.error("The update failed: %s", err or out)
            return False
        logger.info("%s[ok]%s Tor is current.", C.green, C.reset)
        return True

    def uninstall_tor(self, purge: bool = False) -> bool:
        if not self._require_apt():
            return False
        if not self.is_tor_installed(use_cache=False):
            logger.info("Tor is not installed. There is nothing to remove.")
            return True

        if self.mode is Mode.INTERFACE or FIREWALL_SCRIPT_PATH.exists():
            self.use_socks_mode(quiet=True, restart=False)
        self.remove_schedule(quiet=True)
        self.tor_command("stop", quiet=True)

        apt_env = {"DEBIAN_FRONTEND": "noninteractive"}
        action = "purge" if purge else "remove"
        rc, out, err = self._run(["apt-get", action, "-y", "tor", "tor-geoipdb"],
                                 sudo=True, timeout=1800, env_extra=apt_env)
        if rc != 0:
            logger.error("The removal failed: %s", err or out)
            return False
        self._run(["apt-get", "autoremove", "-y"], sudo=True,
                  timeout=900, env_extra=apt_env)
        self._tor_installed_cache = False
        self.invalidate_cache()
        logger.info("%s[ok]%s Tor is removed.", C.green, C.reset)
        return True

    # ---------------- service control ----------------
    def tor_command(self, action: str, quiet: bool = False) -> bool:
        if action not in {"start", "stop", "restart", "reload"}:
            logger.error("torx does not know the service action %s.", action)
            return False
        if not self._require_tor():
            return False

        backend = self.service_backend()
        if backend == "systemctl":
            cmd = ["systemctl", "--no-pager", action, "tor"]
        elif backend == "service":
            cmd = ["service", "tor", action]
        elif backend == "initd":
            cmd = ["/etc/init.d/tor", action]
        else:
            logger.error("torx found no service manager, thus it cannot control "
                         "Tor. Start Tor with: tor -f %s", TORRC_PATH)
            return False

        rc, out, err = self._run(cmd, sudo=True, timeout=120)
        if rc == 0:
            if not quiet:
                logger.info("%s[ok]%s Tor %s.", C.green, C.reset,
                            {"start": "runs", "stop": "is stopped",
                             "restart": "runs again", "reload": "read its "
                             "configuration again"}[action])
            return True
        if not quiet:
            logger.error("Tor did not %s: %s", action,
                         err or out or f"exit code {rc}")
        return False

    def is_tor_running(self) -> bool:
        backend = self.service_backend()
        if backend == "systemctl":
            _, out, _ = self._run(["systemctl", "is-active", "tor"], timeout=30)
            if out == "active":
                return True
            # The unit tor.service starts tor@default.service.
            _, out, _ = self._run(["systemctl", "is-active", "tor@default"],
                                  timeout=30)
            if out == "active":
                return True
        if shutil.which("pgrep"):
            rc, _, _ = self._run(["pgrep", "-x", "tor"], timeout=30)
            if rc == 0:
                return True
        # The last test: the proxy answers on its port.
        host, port = self.socks_address
        return is_listening(host, port)

    def show_status(self) -> bool:
        if not self._require_tor():
            return False
        backend = self.service_backend()
        if backend == "systemctl":
            cmd = ["systemctl", "--no-pager", "--full", "status", "tor"]
        elif backend == "service":
            cmd = ["service", "tor", "status"]
        elif backend == "initd":
            cmd = ["/etc/init.d/tor", "status"]
        else:
            print("Tor runs:", "yes" if self.is_tor_running() else "no")
            return True
        # systemctl status gives a non-zero exit code for a unit that does not
        # run. That is information, not an error. Thus torx shows the output.
        _, out, err = self._run(cmd, sudo=True, timeout=60)
        text = out or err
        if text:
            print(text)
        else:
            print("Tor runs:", "yes" if self.is_tor_running() else "no")
        return True

    # ---------------- network ----------------
    def get_tor_ip(self, port: Optional[str] = None,
                   timeout: float = 20.0) -> Optional[Tuple[str, Optional[bool]]]:
        """Return (ip, is_tor) as the remote host sees it, or None.

        ``is_tor`` is None when the endpoint cannot confirm the Tor network.
        """
        if not self._require_tor():
            return None
        host, default_port = self.socks_address
        port_str = port or default_port
        if not valid_port(port_str):
            logger.error("The SOCKS port %s is not valid.", port_str)
            if port_str == "0":
                logger.error("The SOCKS port is off. Set a port with "
                             "'torx --set-port %s'.", DEFAULT_SOCKS_PORT)
            return None
        proxy_host = "127.0.0.1" if host in ("0.0.0.0", "*", "") else host

        if not is_listening(proxy_host, port_str):
            logger.error("No program answers on %s:%s. Start Tor with "
                         "'torx --start'.", proxy_host, port_str)
            return None

        last_error = ""
        for url in IP_ENDPOINTS:
            try:
                body = http_get_via_socks(url, int(port_str),
                                          proxy_host=proxy_host, timeout=timeout)
            except SocksTimeout as exc:
                # Another destination gives the same result. Thus torx stops
                # here instead of a wait for every endpoint in the list.
                logger.error(
                    "%s. Usually Tor is still in its start phase, or this "
                    "network blocks it. Look at 'torx --status' and try again "
                    "in one minute.", exc)
                return None
            except (SocksError, OSError, ssl.SSLError, UnicodeError) as exc:
                last_error = str(exc)
                logger.debug("%s failed: %s", url, exc)
                continue

            if url.endswith("/api/ip"):
                # This endpoint answers with JSON. Different content comes
                # from a captive portal or from an error page. torx then
                # tries the next endpoint.
                try:
                    payload = json.loads(body)
                    ip = str(payload.get("IP", "")).strip()
                except (ValueError, AttributeError):
                    ip = ""
                if not ip:
                    logger.debug("unexpected content from %s: %.120s", url, body)
                    last_error = "the Tor check service sent unexpected content"
                    continue
                return ip, bool(payload.get("IsTor"))

            candidate = body.splitlines()[0].strip() if body else ""
            if candidate and len(candidate) <= 45:
                return candidate, None
            last_error = f"{url} sent unexpected content"

        logger.error("torx cannot find the exit IP%s",
                     f": {last_error}" if last_error else ".")
        return None

    def check_connection(self) -> bool:
        """Test the full path: package, service, port, traffic through Tor."""
        ok = True
        if self.is_tor_installed(use_cache=False):
            self._good("Tor is installed")
        else:
            self._bad("Tor is not installed")
            return False

        if self.is_tor_running():
            self._good("the Tor service runs")
        else:
            self._bad("the Tor service does not run")
            ok = False

        host, port = self.socks_address
        proxy_host = "127.0.0.1" if host in ("0.0.0.0", "*", "") else host
        if is_listening(proxy_host, port):
            self._good(f"the SOCKS proxy answers on {proxy_host}:{port}")
        else:
            self._bad(f"no program answers on {proxy_host}:{port}")
            ok = False

        if self.mode is Mode.INTERFACE:
            ok = self._check_interface_mode() and ok

        result = self.get_tor_ip()
        if result is None:
            self._bad("torx cannot reach the internet through Tor")
            return False
        ip, is_tor = result
        if is_tor is False:
            self._bad(f"the exit IP is {ip}, but the traffic did not go "
                      f"through Tor")
            return False
        if is_tor:
            self._good(f"the exit IP is {ip} "
                       f"(check.torproject.org confirms the Tor network)")
        else:
            self._good(f"the exit IP is {ip} "
                       f"{C.dim}(through the proxy; the Tor check service did "
                       f"not answer, thus this is not confirmed){C.reset}")
        return ok

    def _check_interface_mode(self) -> bool:
        """Test the parts that the interface mode needs."""
        ok = True
        name = self.interface or ""
        values = self.read_torrc()
        trans_host, trans_port = split_address_port(
            values.get("transport", ""), DEFAULT_TRANS_PORT)
        if values.get("transport"):
            if is_listening(trans_host, trans_port):
                self._good(f"the transparent port answers on "
                           f"{trans_host}:{trans_port}")
            else:
                self._bad(f"no program answers on {trans_host}:{trans_port}")
                ok = False
        else:
            self._bad("torrc has no TransPort line")
            ok = False

        rc, out, _ = self._run(["iptables", "-t", "nat", "-S", "PREROUTING"],
                               sudo=True, timeout=30)
        if rc == 0 and f"-i {name}" in out and "TORX_PRE" in out:
            self._good(f"the firewall sends the traffic of {name} to Tor")
        else:
            self._bad(f"the firewall rules for {name} are not in place; run "
                      f"'torx --mode interface --interface {name}' again")
            ok = False
        return ok

    @staticmethod
    def _good(text: str) -> None:
        print(f"{C.green}[ok]{C.reset}   {text}")

    @staticmethod
    def _bad(text: str) -> None:
        print(f"{C.red}[fail]{C.reset} {text}")

    # ---------------- configuration actions ----------------
    def set_socks_port(self, port: str) -> bool:
        port = port.strip()
        if not port.isdigit():
            logger.error("A port is a number between 1 and 65535. torx received "
                         "%r.", port)
            return False
        number = int(port)
        if not 1 <= number <= 65535:
            logger.error("The port %s is outside the range 1 to 65535.", port)
            return False
        if number < 1024:
            logger.warning("The port %s is a privileged port. Tor drops its root "
                           "rights after the start, thus it can fail to use the "
                           "port.", port)
        current = self.socks_port
        if port != current and not port_is_free(port):
            logger.error("Another program holds the port %s.", port)
            return False

        change = self.set_torrc_options({"socksport": port})
        if not self.apply_configuration(change):
            return False
        if change is ConfigChange.CHANGED:
            logger.info("The SOCKS proxy is now on 127.0.0.1:%s", port)
        return True

    def set_countries(self, raw_codes: str) -> bool:
        codes, invalid = normalise_country_codes(raw_codes)
        if invalid:
            logger.error("These words are not two letter country codes: %s",
                         ", ".join(invalid))
            return False
        if not codes:
            logger.error("torx received no country code.")
            return False

        unknown = [c for c in codes if c not in COUNTRY_NAMES]
        if unknown:
            logger.warning("torx does not know these codes: %s. It writes them "
                           "without a change. Look at the spelling if Tor cannot "
                           "build a circuit.", ", ".join(unknown))

        # StrictNodes tells Tor to obey the country list. Without it the list
        # is only a preference, and Tor can ignore it.
        change = self.set_torrc_options({
            "exitnodes": format_exit_nodes(codes),
            "strictnodes": "1",
        })
        if not self.apply_configuration(change):
            return False
        logger.info("The exit nodes are now in: %s",
                    describe_countries(format_exit_nodes(codes)))
        logger.info("A short list can leave Tor without a usable circuit. Use "
                    "'torx --clear-countries' to remove the limit.")
        return True

    def clear_countries(self) -> bool:
        change = self.set_torrc_options({"exitnodes": None, "strictnodes": None})
        if not self.apply_configuration(change):
            return False
        if change is ConfigChange.CHANGED:
            logger.info("The country limit is removed. Tor can use an exit node "
                        "in any country.")
        return True

    # ---------------- control port and new identity ----------------
    def enable_control_port(self, port: str = DEFAULT_CONTROL_PORT) -> bool:
        """Open the Tor control port on the loopback interface.

        torx uses the control port to ask Tor for new circuits. This is much
        faster than a restart of the service.
        """
        if not valid_port(port):
            logger.error("The control port %s is not valid.", port)
            return False
        change = self.set_torrc_options({
            "controlport": f"127.0.0.1:{port}",
            "cookieauthentication": "1",
        })
        if not self.apply_configuration(change):
            return False
        if change is ConfigChange.CHANGED:
            logger.info("The Tor control port is now on 127.0.0.1:%s. Only root "
                        "and the Tor user can read its cookie file.", port)
        return True

    def disable_control_port(self) -> bool:
        change = self.set_torrc_options({"controlport": None,
                                         "cookieauthentication": None})
        if not self.apply_configuration(change):
            return False
        if change is ConfigChange.CHANGED:
            logger.info("The Tor control port is off.")
        return True

    def ensure_control_port(self) -> bool:
        if self.control_address is not None:
            return True
        logger.info("A fast change of the exit IP needs the Tor control port.")
        return self.enable_control_port()

    def _control_cookie(self) -> Optional[bytes]:
        """Read the cookie that the Tor control port accepts."""
        values = self.read_torrc()
        candidates: List[Path] = []
        custom = values.get("cookieauthfile")
        if custom:
            candidates.append(Path(custom.strip('"')))
        candidates += [
            Path("/run/tor/control.authcookie"),
            Path("/var/run/tor/control.authcookie"),
            Path("/var/lib/tor/control_auth_cookie"),
        ]
        for path in candidates:
            if path.exists():
                data = self._read_privileged_hex(path)
                if data:
                    return data
        return None

    def signal_newnym(self) -> bool:
        """Ask Tor for new circuits through the control port."""
        address = self.control_address
        if address is None:
            logger.debug("the control port is off")
            return False
        host, port = address
        if host.startswith("unix:"):
            logger.debug("the control port uses a unix socket")
            return False
        target = "127.0.0.1" if host in ("0.0.0.0", "*", "") else host
        cookie = self._control_cookie()
        if cookie is None:
            logger.warning("torx cannot read the cookie of the Tor control "
                           "port. Add 'CookieAuthentication 1' to %s, or run "
                           "torx as root.", TORRC_PATH)
            return False

        try:
            with socket.create_connection((target, int(port)), timeout=10) as sock:
                sock.settimeout(10)
                stream = sock.makefile("rwb")
                stream.write(b"AUTHENTICATE " + cookie.hex().encode("ascii")
                             + b"\r\n")
                stream.flush()
                reply = stream.readline().decode("ascii", errors="replace")
                if not reply.startswith("250"):
                    logger.warning("The Tor control port refused the cookie: %s",
                                   reply.strip())
                    return False
                stream.write(b"SIGNAL NEWNYM\r\n")
                stream.flush()
                reply = stream.readline().decode("ascii", errors="replace")
                if not reply.startswith("250"):
                    logger.warning("Tor refused the NEWNYM signal: %s",
                                   reply.strip())
                    return False
                stream.write(b"QUIT\r\n")
                stream.flush()
        except OSError as exc:
            logger.debug("the control port at %s:%s does not answer: %s",
                         target, port, exc)
            return False
        return True

    def new_identity(self, quiet: bool = False) -> bool:
        """Make Tor use new circuits, thus the exit IP changes.

        torx sends a signal through the control port. If the control port is
        off, torx restarts the service instead.
        """
        if not self._require_tor():
            return False
        if self.signal_newnym():
            if not quiet:
                logger.info("%s[ok]%s Tor built new circuits.", C.green, C.reset)
            return True
        logger.debug("the control port is not usable, thus torx restarts Tor")
        return self.tor_command("restart", quiet=quiet)

    # ---------------- modes ----------------
    def mode_description(self) -> str:
        if self.mode is Mode.INTERFACE:
            name = self.interface or "?"
            return f"interface ({name})"
        host, port = self.socks_address
        return f"SOCKS proxy ({host}:{port})"

    def _firewall_down(self) -> bool:
        """Remove the firewall rules of the interface mode."""
        if not FIREWALL_SCRIPT_PATH.exists():
            return True
        rc, out, err = self._run(["/bin/sh", str(FIREWALL_SCRIPT_PATH), "down"],
                                 sudo=True, timeout=120)
        if rc != 0:
            logger.warning("torx could not remove every firewall rule: %s",
                           err or out)
            return False
        return True

    def use_socks_mode(self, quiet: bool = False, restart: bool = True) -> bool:
        """Use the SOCKS proxy mode. Each program points to the proxy."""
        was_interface = (self.mode is Mode.INTERFACE
                         or FIREWALL_SCRIPT_PATH.exists())
        ok = self._firewall_down()
        if self.has_systemd() and FIREWALL_SERVICE_PATH.exists():
            self._systemctl("disable", "--now", "torx-firewall.service",
                            timeout=60)
        ok = self._remove_privileged(FIREWALL_SERVICE_PATH) and ok
        ok = self._remove_privileged(FIREWALL_SCRIPT_PATH) and ok
        if self.has_systemd():
            self._systemctl("daemon-reload", timeout=60)

        previous_restart = self.auto_restart
        if not restart:
            self.auto_restart = False
        try:
            change = self.set_torrc_options({
                "transport": None,
                "dnsport": None,
                "automaphostsonresolve": None,
                "virtualaddrnetworkipv4": None,
            })
            ok = self.apply_configuration(change) and ok
        finally:
            self.auto_restart = previous_restart

        ok = self.write_state(mode=Mode.SOCKS.value, interface=None,
                              trans_port=None, dns_port=None) and ok
        if ok and not quiet:
            host, port = self.socks_address
            if was_interface:
                logger.info("%s[ok]%s torx uses the SOCKS mode again.",
                            C.green, C.reset)
            logger.info("Point a program to socks5h://%s:%s", host, port)
        return ok

    def use_interface_mode(self, name: str,
                           trans_port: str = DEFAULT_TRANS_PORT,
                           dns_port: str = DEFAULT_DNS_PORT) -> bool:
        """Send all the traffic of one interface through Tor.

        The traffic that arrives on the interface goes to the transparent
        port of Tor. The programs behind the interface need no proxy
        settings.
        """
        if not self._require_tor():
            return False
        if not INTERFACE_RE.match(name):
            logger.error("The interface name %r is not valid.", name)
            return False
        if shutil.which("iptables") is None:
            logger.error("torx did not find iptables. Install it with "
                         "'sudo apt-get install iptables'.")
            return False
        names = list_interfaces()
        if names and name not in names:
            logger.error("This system has no interface with the name %s. The "
                         "interfaces are: %s", name, ", ".join(names))
            return False
        if not valid_port(trans_port) or not valid_port(dns_port):
            logger.error("The transparent port and the DNS port must be numbers "
                         "between 1 and 65535.")
            return False
        if trans_port == dns_port:
            logger.error("The transparent port and the DNS port must differ.")
            return False

        default_interface = default_route_interface()
        if name == default_interface:
            logger.warning("The interface %s carries the default route. Tor "
                           "itself needs it. The rules can stop the traffic of "
                           "this system.", name)
            if not self.confirm(f"Use {name} anyway?"):
                logger.error("torx made no change. Use the SOCKS mode for the "
                             "traffic of this system.")
                return False

        address = interface_address(name)
        if not address:
            logger.error("The interface %s has no IPv4 address. Give it an "
                         "address first, because Tor must listen on it.", name)
            return False
        if not interface_is_up(name):
            logger.warning("The interface %s is down. Tor cannot use it until "
                           "it comes up.", name)

        logger.info("torx sends the traffic of %s (%s) through Tor.",
                    name, address)

        # Tor must listen before the firewall sends traffic to it.
        change = self.set_torrc_options({
            "transport": f"{address}:{trans_port}",
            "dnsport": f"{address}:{dns_port}",
            "automaphostsonresolve": "1",
            "virtualaddrnetworkipv4": VIRTUAL_NETWORK,
        })
        if not self.apply_configuration(change):
            return False
        if not self.auto_restart and change is ConfigChange.CHANGED:
            logger.warning("Tor did not start again, thus it does not listen on "
                           "the transparent port yet. The traffic of %s stops "
                           "until you run 'torx --restart'.", name)

        # Remove the rules of a previous interface before the new ones.
        self._firewall_down()
        script = self._firewall_script(name, trans_port, dns_port)
        if not self._write_privileged(FIREWALL_SCRIPT_PATH, script, mode=0o755):
            return False
        if not self.write_state(mode=Mode.INTERFACE.value, interface=name,
                                trans_port=trans_port, dns_port=dns_port):
            return False

        rc, out, err = self._run(["/bin/sh", str(FIREWALL_SCRIPT_PATH), "up"],
                                 sudo=True, timeout=120)
        if rc != 0:
            logger.error("torx could not install the firewall rules: %s",
                         err or out)
            self._firewall_down()
            return False

        if self.has_systemd():
            self._install_firewall_unit(name)
        else:
            logger.warning("This system has no systemd. The firewall rules are "
                           "lost after a restart of the system. Run this command "
                           "again after each restart.")

        logger.info("%s[ok]%s The traffic of %s goes through Tor. The programs "
                    "behind it need no proxy settings.", C.green, C.reset, name)
        logger.info("Tor carries TCP and DNS only. torx stops the other "
                    "protocols on %s, because they cannot use Tor.", name)
        return True

    def _install_firewall_unit(self, name: str) -> bool:
        unit = (
            "[Unit]\n"
            f"Description=torx: send the traffic of {name} through Tor\n"
            "After=tor.service network-online.target\n"
            "Wants=tor.service\n"
            "\n"
            "[Service]\n"
            "Type=oneshot\n"
            "RemainAfterExit=yes\n"
            f"ExecStart={FIREWALL_SCRIPT_PATH} up\n"
            f"ExecStop={FIREWALL_SCRIPT_PATH} down\n"
            "\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        if not self._write_privileged(FIREWALL_SERVICE_PATH, unit):
            return False
        self._systemctl("daemon-reload", timeout=60)
        rc, out, err = self._systemctl("enable", "torx-firewall.service",
                                       timeout=60)
        if rc != 0:
            logger.warning("torx could not enable torx-firewall.service: %s",
                           err or out)
            return False
        logger.info("The rules come back after a restart of the system.")
        return True

    @staticmethod
    def _firewall_script(name: str, trans_port: str, dns_port: str) -> str:
        """Build the script that holds the firewall rules."""
        local_nets = " ".join(LOCAL_NETWORKS)
        return f"""#!/bin/sh
# torx writes this file. Every change in it is lost.
#
# The rules send the traffic of one network interface through Tor. Tor
# carries TCP and DNS only, thus the other protocols must stop here. If they
# continue, they leave the interface without Tor.
set -eu

IFACE="{name}"
TRANS_PORT="{trans_port}"
DNS_PORT="{dns_port}"
VIRTUAL_NET="{VIRTUAL_NETWORK}"
LOCAL_NETS="{local_nets}"

reset_chain() {{
    # $1 is the table, $2 is the chain.
    iptables -t "$1" -N "$2" 2>/dev/null || true
    iptables -t "$1" -F "$2"
}}

up() {{
    reset_chain nat TORX_PRE
    # Tor maps the onion names onto the virtual network. This traffic must
    # reach the transparent port.
    iptables -t nat -A TORX_PRE -p tcp -d "$VIRTUAL_NET" \\
        -j REDIRECT --to-ports "$TRANS_PORT"
    # The local network stays local.
    for net in $LOCAL_NETS; do
        iptables -t nat -A TORX_PRE -d "$net" -j RETURN
    done
    iptables -t nat -A TORX_PRE -p udp --dport 53 \\
        -j REDIRECT --to-ports "$DNS_PORT"
    iptables -t nat -A TORX_PRE -p tcp --syn \\
        -j REDIRECT --to-ports "$TRANS_PORT"
    iptables -t nat -C PREROUTING -i "$IFACE" -j TORX_PRE 2>/dev/null \\
        || iptables -t nat -I PREROUTING 1 -i "$IFACE" -j TORX_PRE

    # Stop the traffic that Tor cannot carry.
    reset_chain filter TORX_FWD
    for net in $LOCAL_NETS; do
        iptables -A TORX_FWD -d "$net" -j RETURN
    done
    iptables -A TORX_FWD -j REJECT --reject-with icmp-port-unreachable \\
        2>/dev/null || iptables -A TORX_FWD -j DROP
    iptables -C FORWARD -i "$IFACE" -j TORX_FWD 2>/dev/null \\
        || iptables -I FORWARD 1 -i "$IFACE" -j TORX_FWD

    # The transparent port is for IPv4. Stop IPv6, or it leaves without Tor.
    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -N TORX_FWD6 2>/dev/null || true
        ip6tables -F TORX_FWD6
        ip6tables -A TORX_FWD6 -j DROP
        ip6tables -C FORWARD -i "$IFACE" -j TORX_FWD6 2>/dev/null \\
            || ip6tables -I FORWARD 1 -i "$IFACE" -j TORX_FWD6
    fi
}}

remove_jumps() {{
    # $1 is the command, $2 is the table, $3 is the parent chain and $4 is
    # the chain of torx. The rules of an earlier interface also go away.
    "$1" -t "$2" -S "$3" 2>/dev/null | grep -- "-j $4" | sed "s/^-A /-D /" \
        | while read -r rule; do
            # The shell must split the rule into separate words here.
            "$1" -t "$2" $rule 2>/dev/null || true
        done
}}

down() {{
    remove_jumps iptables nat PREROUTING TORX_PRE
    remove_jumps iptables filter FORWARD TORX_FWD
    iptables -t nat -F TORX_PRE 2>/dev/null || true
    iptables -t nat -X TORX_PRE 2>/dev/null || true
    iptables -F TORX_FWD 2>/dev/null || true
    iptables -X TORX_FWD 2>/dev/null || true
    if command -v ip6tables >/dev/null 2>&1; then
        remove_jumps ip6tables filter FORWARD TORX_FWD6
        ip6tables -F TORX_FWD6 2>/dev/null || true
        ip6tables -X TORX_FWD6 2>/dev/null || true
    fi
}}

case "${{1:-}}" in
    up)   up ;;
    down) down ;;
    *)    echo "usage: $0 up|down" >&2; exit 2 ;;
esac
"""

    # ---------------- scheduling ----------------
    @staticmethod
    def torx_executable() -> str:
        """Return the path of this program, for the renew script."""
        try:
            candidate = Path(sys.argv[0]).resolve()
            if candidate.is_file():
                return str(candidate)
        except OSError:
            pass
        return "/usr/local/bin/torx"

    def _renew_script(self) -> str:
        return f"""#!/bin/sh
# torx writes this file. Every change in it is lost.
#
# The script changes the Tor exit IP. torx asks Tor for new circuits through
# the control port. A restart of the service is the second choice, because
# Tor then needs some seconds to start again.
set -eu

TORX="{self.torx_executable()}"
if [ ! -x "$TORX" ]; then
    TORX="$(command -v torx 2>/dev/null || true)"
fi

if [ -n "$TORX" ] && [ -x "$TORX" ]; then
    exec "$TORX" --new-ip --non-interactive
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    exec systemctl restart tor
fi
if command -v service >/dev/null 2>&1; then
    exec service tor restart
fi
exec /etc/init.d/tor restart
"""

    def scheduled_interval(self) -> Optional[int]:
        """Return the interval of the active schedule in seconds, or None."""
        for path in (RENEW_TIMER_PATH, CRON_FILE_PATH):
            if not path.exists():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            match = re.search(r"^#\s*torx:interval=(\d+)", text, re.MULTILINE)
            if match:
                return int(match.group(1))
        return None

    def schedule_status(self) -> Optional[str]:
        """Describe the active schedule, or return None."""
        seconds = self.scheduled_interval()
        if seconds is None:
            return None
        backend = "systemd timer" if RENEW_TIMER_PATH.exists() else "cron"
        return f"{format_interval(seconds)} ({backend})"

    def set_schedule(self, seconds: int) -> bool:
        """Change the exit IP again and again, with this interval."""
        if not MIN_INTERVAL_SECONDS <= seconds <= MAX_INTERVAL_SECONDS:
            logger.error("The interval must be between %s seconds and one day. "
                         "torx received %s seconds.",
                         MIN_INTERVAL_SECONDS, seconds)
            return False
        if not self._require_tor():
            return False

        # A restart of Tor needs some seconds. A short interval thus needs
        # the control port, because the signal is immediate.
        if seconds < FAST_INTERVAL_SECONDS and not self.ensure_control_port():
            logger.error("torx cannot open the control port, thus a short "
                         "interval does not work. Use 5 minutes or more.")
            return False

        if not self._write_privileged(RENEW_SCRIPT_PATH, self._renew_script(),
                                      mode=0o755):
            return False

        if self.has_systemd():
            ok = self._schedule_with_systemd(seconds)
        else:
            ok = self._schedule_with_cron(seconds)
        if not ok:
            return False

        logger.info("%s[ok]%s Tor changes the exit IP %s.", C.green, C.reset,
                    format_interval(seconds))
        return True

    def _schedule_with_systemd(self, seconds: int) -> bool:
        """Install a systemd timer. It accepts every interval."""
        interval = systemd_interval(seconds)
        service = (
            "[Unit]\n"
            "Description=torx: change the Tor exit IP\n"
            "After=tor.service\n"
            "\n"
            "[Service]\n"
            "Type=oneshot\n"
            f"ExecStart={RENEW_SCRIPT_PATH}\n"
        )
        timer = (
            f"# torx:interval={seconds}\n"
            "[Unit]\n"
            f"Description=torx: change the Tor exit IP {format_interval(seconds)}\n"
            "\n"
            "[Timer]\n"
            f"OnBootSec={interval}\n"
            f"OnUnitActiveSec={interval}\n"
            # The default accuracy of a timer is one minute. A schedule in
            # seconds needs a better accuracy.
            "AccuracySec=1s\n"
            "Unit=torx-renew.service\n"
            "\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
        )
        if not self._write_privileged(RENEW_SERVICE_PATH, service):
            return False
        if not self._write_privileged(RENEW_TIMER_PATH, timer):
            return False
        # Two schedules for one job are one too many.
        self._remove_privileged(CRON_FILE_PATH)
        self._systemctl("daemon-reload", timeout=60)
        rc, out, err = self._systemctl("enable", "--now", "torx-renew.timer",
                                       timeout=60)
        if rc != 0:
            logger.error("torx could not start the timer: %s", err or out)
            return False
        return True

    def _schedule_with_cron(self, seconds: int) -> bool:
        """Install a cron job. cron starts a job once a minute at the most.

        For a shorter interval cron starts the job one time in each cycle of
        some minutes. A ``sleep`` command then gives the other start times
        inside the cycle. An interval of 45 seconds, for example, needs a
        cycle of 3 minutes and 4 start times.
        """
        lines: List[str] = []
        if seconds < 60:
            cycle = seconds // math.gcd(seconds, 60)
            starts = (cycle * 60) // seconds
            if 60 % cycle != 0 or starts > MAX_CRON_STARTS:
                logger.error(
                    "cron cannot repeat a job every %s seconds. This system has "
                    "no systemd, thus torx uses cron. Use 15, 30 or 45 seconds, "
                    "or a whole number of minutes.", seconds)
                return False
            expression = "* * * * *" if cycle == 1 else f"*/{cycle} * * * *"
            for index in range(starts):
                offset = index * seconds
                command = (f"sleep {offset} && {RENEW_SCRIPT_PATH}" if offset
                           else str(RENEW_SCRIPT_PATH))
                lines.append(f"{expression} root {command} >/dev/null 2>&1")
        else:
            minutes = seconds // 60
            if seconds % 60 != 0:
                logger.error("cron needs a whole number of minutes above one "
                             "minute. torx received %s seconds.", seconds)
                return False
            expression = cron_expression_for_minutes(minutes)
            if expression is None:
                logger.error(
                    "cron cannot repeat a job every %s minutes. Use a value "
                    "below 60 that divides 60, or a number of hours that "
                    "divides 24 (60, 120, 180, 240, 360, 480, 720, 1440).",
                    minutes)
                return False
            lines.append(f"{expression} root {RENEW_SCRIPT_PATH} >/dev/null 2>&1")

        # A file in /etc/cron.d names the user in its sixth field. Thus the
        # job has the rights that it needs, and no personal crontab changes.
        # The name of the file must hold no dot, or cron ignores it.
        content = (
            f"# torx:interval={seconds}\n"
            "# torx writes this file. Remove it, or run "
            "'torx --stop-schedule', to stop the job.\n"
            "SHELL=/bin/sh\n"
            "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
            'MAILTO=""\n'
            + "\n".join(lines) + "\n"
        )
        if not self._write_privileged(CRON_FILE_PATH, content, mode=0o644):
            return False
        if not shutil.which("crontab") and not Path("/usr/sbin/cron").exists():
            logger.warning("This system has no cron daemon. Install it with "
                           "'sudo apt-get install cron' and start it. Without "
                           "it the job never runs.")
        return True

    def remove_schedule(self, quiet: bool = False) -> bool:
        """Stop the automatic change of the exit IP."""
        existed = (CRON_FILE_PATH.exists() or RENEW_TIMER_PATH.exists()
                   or RENEW_SCRIPT_PATH.exists())
        if self.has_systemd() and RENEW_TIMER_PATH.exists():
            self._systemctl("disable", "--now", "torx-renew.timer", timeout=60)
        ok = self._remove_privileged(CRON_FILE_PATH)
        ok = self._remove_privileged(RENEW_TIMER_PATH) and ok
        ok = self._remove_privileged(RENEW_SERVICE_PATH) and ok
        ok = self._remove_privileged(RENEW_SCRIPT_PATH) and ok
        if self.has_systemd():
            self._systemctl("daemon-reload", timeout=60)
        if ok and not quiet:
            logger.info("The automatic change is off." if existed
                        else "There was no automatic change.")
        return ok


# --------------------------------------------------------------------------
# Tables
# --------------------------------------------------------------------------
_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def visible_length(text: str) -> int:
    """Return the length of the text without the colour escapes."""
    return len(_ANSI_RE.sub("", text))


def pad(text: str, width: int) -> str:
    return text + " " * max(0, width - visible_length(text))


def print_country_table(columns: int = 3) -> None:
    entries = [f"{code} - {name}" for code, name in sorted(COUNTRY_NAMES.items())]
    width = max(len(entry) for entry in entries) + 2
    for index in range(0, len(entries), columns):
        row = entries[index:index + columns]
        print("  " + "".join(entry.ljust(width) for entry in row).rstrip())


def print_interface_table() -> None:
    """Show the network interfaces of this system."""
    default_interface = default_route_interface()
    print(f"  {C.bold}{'Name':<12}{'IPv4 address':<18}{'State':<8}"
          f"Note{C.reset}")
    for name in list_interfaces():
        address = interface_address(name) or "-"
        state = "up" if interface_is_up(name) else "down"
        note = ""
        if name == default_interface:
            note = "the default route goes through it"
        elif name == "lo":
            note = "the loopback interface"
        print(f"  {name:<12}{address:<18}{state:<8}{C.dim}{note}{C.reset}")


# --------------------------------------------------------------------------
# Interactive menu
# --------------------------------------------------------------------------
MENU_GROUPS: Tuple[Tuple[str, Tuple[Tuple[str, str], ...]], ...] = (
    ("Service", (
        ("1", "Start Tor"),
        ("2", "Stop Tor"),
        ("3", "Restart Tor"),
        ("4", "Show the service status"),
    )),
    ("Exit IP", (
        ("5", "Show the exit IP"),
        ("6", "Change the exit IP now"),
        ("7", "Check the connection"),
    )),
    ("Mode", (
        ("8", "Use the SOCKS mode"),
        ("9", "Use the interface mode"),
        ("10", "Change the SOCKS port"),
    )),
    ("Exit nodes", (
        ("11", "Select the exit countries"),
        ("12", "Remove the country limit"),
    )),
    ("Automatic IP change", (
        ("13", "Set the interval"),
        ("14", "Stop the automatic change"),
    )),
    ("Packages", (
        ("15", "Install Tor"),
        ("16", "Update Tor"),
        ("17", "Remove Tor"),
        ("0", "Quit"),
    )),
)

COLUMN_WIDTH = 36


def _group_lines(group: Tuple[str, Tuple[Tuple[str, str], ...]],
                 width: int) -> List[str]:
    title, items = group
    lines = [rule(title, width - 2)]
    for key, label in items:
        lines.append(f"  {C.bold}{key:>2}{C.reset}) {label}")
    return lines


class Menu:
    def __init__(self, manager: TorManager) -> None:
        self.mgr = manager

    # -- screen -------------------------------------------------------------
    def _header(self) -> None:
        compact = print_banner()
        installed = self.mgr.is_tor_installed(use_cache=False)
        if installed:
            running = self.mgr.is_tor_running()
            dot = "\u25cf" if _unicode_enabled() else "*"
            state = (f"{C.green}{dot} running{C.reset}" if running
                     else f"{C.yellow}{dot} stopped{C.reset}")
        else:
            state = f"{C.red}x not installed{C.reset}"

        values = self.mgr.read_torrc(use_cache=False)
        schedule = self.mgr.schedule_status()
        if not compact:
            print(f"  {C.bold}torx{C.reset} {C.dim}v{__version__} - Tor proxy "
                  f"manager{C.reset}")
            print()
        print(f"  Tor service   : {state}")
        print(f"  Mode          : {self.mgr.mode_description()}")
        print(f"  Exit nodes    : {describe_countries(values.get('exitnodes', ''))}")
        print(f"  Automatic IP  : {schedule or 'off'}")
        print()

    def _print_menu(self) -> None:
        columns, _ = terminal_size()
        if columns < COLUMN_WIDTH * 2:
            for group in MENU_GROUPS:
                for line in _group_lines(group, COLUMN_WIDTH):
                    print(line)
                print()
            return

        left: List[str] = []
        right: List[str] = []
        for index, group in enumerate(MENU_GROUPS):
            target = left if index < 3 else right
            if target:
                target.append("")
            target.extend(_group_lines(group, COLUMN_WIDTH))
        while len(right) < len(left):
            right.append("")
        while len(left) < len(right):
            left.append("")
        for first, second in zip(left, right):
            print((pad(first, COLUMN_WIDTH) + second).rstrip())
        print()

    # -- loop ---------------------------------------------------------------
    def run(self) -> int:
        if not sys.stdin.isatty():
            logger.error("The menu needs a terminal. Use the command line "
                         "options. Run 'torx --help' to see them.")
            return 2

        handlers = {
            "1": lambda: self.mgr.tor_command("start"),
            "2": lambda: self.mgr.tor_command("stop"),
            "3": lambda: self.mgr.tor_command("restart"),
            "4": self.mgr.show_status,
            "5": self._show_ip,
            "6": self._new_ip,
            "7": self.mgr.check_connection,
            "8": self._socks_mode,
            "9": self._interface_mode,
            "10": self._change_port,
            "11": self._change_countries,
            "12": self._clear_countries,
            "13": self._schedule,
            "14": self._unschedule,
            "15": self._install,
            "16": self._update,
            "17": self._uninstall,
        }

        while True:
            clear_screen()
            self._header()
            self._print_menu()

            choice = ask("  Choice: ")
            if choice is None or choice == "0":
                print("  Goodbye.")
                return 0
            handler = handlers.get(choice)
            if handler is None:
                print(f"  {C.yellow}'{choice}' is not one of the options."
                      f"{C.reset}")
            else:
                print()
                try:
                    handler()
                except KeyboardInterrupt:
                    print(f"\n{C.yellow}The action stopped.{C.reset}")
            if ask("\n  Press Enter to continue... ") is None:
                return 0

    # -- actions ------------------------------------------------------------
    def _install(self) -> None:
        self.mgr.install_tor()

    def _update(self) -> None:
        self.mgr.update_tor()

    def _uninstall(self) -> None:
        if not ask_yes_no("  Remove Tor from this system?"):
            print("  torx made no change.")
            return
        purge = ask_yes_no("  Also delete the files in /etc/tor?")
        self.mgr.uninstall_tor(purge=purge)

    def _show_ip(self) -> None:
        result = self.mgr.get_tor_ip()
        if result is None:
            return
        ip, is_tor = result
        if is_tor is True:
            print(f"  Exit IP: {C.bold}{ip}{C.reset} "
                  f"{C.green}(through Tor){C.reset}")
        elif is_tor is False:
            print(f"  Exit IP: {C.bold}{ip}{C.reset} "
                  f"{C.red}(this traffic did not go through Tor){C.reset}")
        else:
            print(f"  Exit IP: {C.bold}{ip}{C.reset}")

    def _new_ip(self) -> None:
        if not self.mgr.new_identity():
            return
        result = self.mgr.get_tor_ip()
        if result:
            print(f"  New exit IP: {C.bold}{result[0]}{C.reset}")

    def _change_port(self) -> None:
        print(f"  The SOCKS proxy is on port {self.mgr.socks_port}.")
        port = ask("  New port (Enter to stop): ")
        if not port:
            print("  torx made no change.")
            return
        self.mgr.set_socks_port(port)

    def _socks_mode(self) -> None:
        if self.mgr.mode is Mode.SOCKS:
            print("  torx is already in the SOCKS mode.")
            host, port = self.mgr.socks_address
            print(f"  Point a program to socks5h://{host}:{port}")
            return
        self.mgr.use_socks_mode()

    def _interface_mode(self) -> None:
        print("  The interface mode sends all the traffic of one interface")
        print("  through Tor. The programs behind it need no proxy settings.")
        print("  Tor carries TCP and DNS only. torx stops the other protocols.")
        print()
        print_interface_table()
        print()
        name = ask("  Interface name (Enter to stop): ")
        if not name:
            print("  torx made no change.")
            return
        trans_port = ask(f"  Transparent port [{DEFAULT_TRANS_PORT}]: ")
        if trans_port is None:
            return
        dns_port = ask(f"  DNS port [{DEFAULT_DNS_PORT}]: ")
        if dns_port is None:
            return
        self.mgr.use_interface_mode(
            name,
            trans_port=trans_port or DEFAULT_TRANS_PORT,
            dns_port=dns_port or DEFAULT_DNS_PORT,
        )

    def _change_countries(self) -> None:
        print("  These are the known countries:\n")
        print_country_table()
        print("\n  Give one code or more. Separate them with a space or a comma,")
        print("  for example: de nl se")
        raw = ask("  Codes (Enter to stop): ")
        if not raw:
            print("  torx made no change.")
            return
        self.mgr.set_countries(raw)

    def _clear_countries(self) -> None:
        self.mgr.clear_countries()

    def _schedule(self) -> None:
        current = self.mgr.schedule_status()
        print(f"  The automatic change is: {current or 'off'}")
        print("  How often must the exit IP change?\n")
        for index, (seconds, label) in enumerate(SCHEDULE_PRESETS, start=1):
            print(f"   {index:>2}) {label}")
        print(f"   {len(SCHEDULE_PRESETS) + 1:>2}) another interval")
        pick = ask(f"\n  Choice [1-{len(SCHEDULE_PRESETS) + 1}]: ")
        if not pick or not pick.isdigit():
            print("  torx made no change.")
            return
        index = int(pick)
        if 1 <= index <= len(SCHEDULE_PRESETS):
            self.mgr.set_schedule(SCHEDULE_PRESETS[index - 1][0])
            return
        if index == len(SCHEDULE_PRESETS) + 1:
            print("  Give the interval with its unit, for example 45s, 5m or 2h.")
            raw = ask("  Interval: ")
            if not raw:
                print("  torx made no change.")
                return
            seconds = parse_interval(raw)
            if seconds is None:
                print(f"  {C.yellow}'{raw}' is not an interval. Use a number "
                      f"and a unit, for example 45s.{C.reset}")
                return
            self.mgr.set_schedule(seconds)
            return
        print("  torx made no change.")

    def _unschedule(self) -> None:
        self.mgr.remove_schedule()


# --------------------------------------------------------------------------
# Command line interface
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="torx",
        description="Manage the Tor proxy on Debian based systems.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  torx                                open the menu\n"
            "  torx --install                      install Tor and start it\n"
            "  torx --check                        test the path through Tor\n"
            "  torx --new-ip --get-ip              change the exit IP and show it\n"
            "  torx --set-countries de,nl          use the exit nodes of two "
            "countries\n"
            "  torx --every 45s                    change the exit IP every 45 "
            "seconds\n"
            "  torx --mode interface -i wlan0      send the traffic of wlan0 "
            "through Tor\n"
            "  torx --mode socks                   go back to the SOCKS proxy\n"
            "\n"
            "intervals:\n"
            "  --every accepts 45s, 5m, 2h and 1d. A number with no unit is a\n"
            "  number of minutes. An interval below one minute needs systemd.\n"
        ),
    )
    parser.add_argument("--version", action="version",
                        version=f"torx {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show every command that torx runs")
    parser.add_argument("--non-interactive", action="store_true",
                        help="never open the menu")
    parser.add_argument("--no-restart", action="store_true",
                        help="do not restart Tor after a change of the "
                             "configuration")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="answer yes to every question")
    parser.add_argument("--banner", action="store_true",
                        help="show the program banner")

    packages = parser.add_argument_group("packages")
    packages.add_argument("--install", action="store_true",
                          help="install Tor and its GeoIP database")
    packages.add_argument("--update", action="store_true",
                          help="update the Tor packages")
    packages.add_argument("--uninstall", action="store_true",
                          help="remove the Tor packages")
    packages.add_argument("--purge", action="store_true",
                          help="with --uninstall, also delete /etc/tor")

    config = parser.add_argument_group("configuration")
    config.add_argument("--set-port", metavar="PORT",
                        help="set the SOCKS port in torrc")
    config.add_argument("--set-countries", metavar="CODES",
                        help="use only the exit nodes of these countries")
    config.add_argument("--clear-countries", action="store_true",
                        help="use the exit nodes of every country")
    config.add_argument("--list-countries", action="store_true",
                        help="show the known country codes")
    config.add_argument("--show-config", action="store_true",
                        help="show the current settings")

    mode = parser.add_argument_group("mode")
    mode.add_argument("--mode", choices=[m.value for m in Mode],
                      help="socks: each program points to the proxy. "
                           "interface: all the traffic of one interface goes "
                           "through Tor")
    mode.add_argument("-i", "--interface", metavar="NAME",
                      help="the interface for the interface mode")
    mode.add_argument("--trans-port", metavar="PORT", default=DEFAULT_TRANS_PORT,
                      help=f"the transparent port of Tor "
                           f"(default {DEFAULT_TRANS_PORT})")
    mode.add_argument("--dns-port", metavar="PORT", default=DEFAULT_DNS_PORT,
                     help=f"the DNS port of Tor (default {DEFAULT_DNS_PORT})")
    mode.add_argument("--list-interfaces", action="store_true",
                      help="show the network interfaces of this system")

    service = parser.add_argument_group("service")
    service.add_argument("--start", action="store_true", help="start Tor")
    service.add_argument("--stop", action="store_true", help="stop Tor")
    service.add_argument("--restart", action="store_true",
                         help="restart Tor, which also changes the exit IP")
    service.add_argument("--reload", action="store_true",
                         help="make Tor read its configuration again")
    service.add_argument("--status", action="store_true",
                         help="show the status of the service")

    control = parser.add_argument_group("control port")
    control.add_argument("--enable-control", action="store_true",
                         help="open the Tor control port on the loopback "
                              "interface")
    control.add_argument("--disable-control", action="store_true",
                         help="close the Tor control port")

    network = parser.add_argument_group("network")
    network.add_argument("--get-ip", action="store_true",
                         help="show the current exit IP")
    network.add_argument("--new-ip", action="store_true",
                         help="change the exit IP now")
    network.add_argument("--check", action="store_true",
                         help="test that the traffic goes through Tor")

    schedule = parser.add_argument_group("automatic IP change")
    schedule.add_argument("--every", metavar="INTERVAL",
                          help="change the exit IP again and again, for "
                               "example 45s, 5m or 2h")
    schedule.add_argument("--cron", type=int, metavar="MINUTES",
                          help="the same as --every, in minutes")
    schedule.add_argument("--stop-schedule", "--remove-cron", action="store_true",
                          dest="stop_schedule",
                          help="stop the automatic change")

    return parser


def run_cli(args: argparse.Namespace) -> int:
    mgr = TorManager(auto_restart=not args.no_restart, assume_yes=args.yes)
    ok = True
    acted = False

    # The commands that read only come first. Thus they work together with
    # every other command.
    if args.banner:
        acted = True
        print(banner())
    if args.list_countries:
        acted = True
        print_country_table()
    if args.list_interfaces:
        acted = True
        print_interface_table()

    if args.install:
        acted = True
        ok = mgr.install_tor() and ok
    if args.update:
        acted = True
        ok = mgr.update_tor() and ok

    if args.enable_control:
        acted = True
        ok = mgr.enable_control_port() and ok
    if args.disable_control:
        acted = True
        ok = mgr.disable_control_port() and ok

    if args.set_port:
        acted = True
        ok = mgr.set_socks_port(args.set_port) and ok
    if args.set_countries:
        acted = True
        ok = mgr.set_countries(args.set_countries) and ok
    if args.clear_countries:
        acted = True
        ok = mgr.clear_countries() and ok

    if args.mode == Mode.SOCKS.value:
        acted = True
        ok = mgr.use_socks_mode() and ok
    elif args.mode == Mode.INTERFACE.value:
        acted = True
        ok = mgr.use_interface_mode(args.interface,
                                    trans_port=args.trans_port,
                                    dns_port=args.dns_port) and ok

    if args.every is not None:
        acted = True
        seconds = parse_interval(args.every)
        if seconds is None:
            logger.error("The interval %r is not valid. Use a number and a "
                         "unit, for example 45s, 5m or 2h.", args.every)
            ok = False
        else:
            ok = mgr.set_schedule(seconds) and ok
    if args.cron is not None:
        acted = True
        ok = mgr.set_schedule(args.cron * 60) and ok
    if args.stop_schedule:
        acted = True
        ok = mgr.remove_schedule() and ok

    for flag, action in (("start", "start"), ("stop", "stop"),
                         ("restart", "restart"), ("reload", "reload")):
        if getattr(args, flag):
            acted = True
            ok = mgr.tor_command(action) and ok

    if args.new_ip:
        acted = True
        ok = mgr.new_identity() and ok

    if args.show_config:
        acted = True
        mgr.show_config()
    if args.status:
        acted = True
        ok = mgr.show_status() and ok

    if args.get_ip:
        acted = True
        result = mgr.get_tor_ip()
        if result is None:
            ok = False
        else:
            print(result[0])
    if args.check:
        acted = True
        ok = mgr.check_connection() and ok

    if args.uninstall:
        acted = True
        ok = mgr.uninstall_tor(purge=args.purge) and ok

    if not acted:
        if args.non_interactive or not sys.stdin.isatty():
            print_banner()
            build_parser().print_help()
            return 0
        return Menu(mgr).run()

    return 0 if ok else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(args.verbose)

    if sys.platform != "linux":
        logger.error("torx controls a system service, thus it runs on Linux "
                     "only.")
        return 2
    if args.purge and not args.uninstall:
        parser.error("--purge works only together with --uninstall")
    if args.interface and not args.mode:
        # The name of an interface is a request for the interface mode.
        args.mode = Mode.INTERFACE.value
    if args.mode == Mode.INTERFACE.value and not args.interface:
        parser.error("--mode interface needs --interface NAME; "
                     "'torx --list-interfaces' shows the names")
    if args.mode == Mode.SOCKS.value and args.interface:
        parser.error("--interface works only with --mode interface")
    if args.every is not None and args.cron is not None:
        parser.error("--every and --cron do the same thing; use one of them")

    try:
        return run_cli(args)
    except KeyboardInterrupt:
        print()
        logger.warning("The action stopped.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
