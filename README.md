# torx

```
 ███╗   ███╗ ██████╗ ██╗  ██╗██████╗ ██╗  ██╗███╗   ██╗
 ████╗ ████║ ╚════██╗██║  ██║██╔══██╗██║  ██║████╗  ██║
 ██╔████╔██║  █████╔╝███████║██████╔╝███████║██╔██╗ ██║
 ██║╚██╔╝██║  ╚═══██╗██╔══██║██╔══██╗╚════██║██║╚██╗██║
 ██║ ╚═╝ ██║ ██████╔╝██║  ██║██║  ██║     ██║██║ ╚████║
 ╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝     ╚═╝╚═╝  ╚═══╝
```

A command line manager for the Tor proxy on Debian based systems.

torx installs Tor and keeps the service in operation. It changes the exit IP
on demand or on a schedule. It limits the exit nodes to the countries that you
select. It also makes sure that the traffic really leaves through the Tor
network. You can use the menu, or you can use the options from a script.

```
 M3HR4N  torx v3.0.0

  Tor service   : ● running
  Mode          : interface (wlan0)
  Exit nodes    : de (Germany), nl (Netherlands)
  Automatic IP  : every 45 seconds (systemd timer)
```

---

## The two modes

torx has two modes. Select the mode that your work needs.

| Mode | What it does | When to use it |
| --- | --- | --- |
| `socks` | Tor opens a SOCKS5 proxy on the loopback interface. | One program, or a small number of programs, must use Tor. |
| `interface` | All the traffic of one network interface goes through Tor. | The devices behind that interface must use Tor, and you cannot set a proxy in them. |

### The SOCKS mode

This is the default mode. Tor listens on `127.0.0.1:9050`. Each program must
point to the proxy:

```bash
curl --proxy socks5h://127.0.0.1:9050 https://check.torproject.org/api/ip
```

The letter `h` in `socks5h` is important. With it, Tor resolves the names
inside its own network. Without it, the local resolver sees the names.

### The interface mode

In this mode you select one network interface. torx then sends the traffic
that arrives on that interface through Tor. The devices behind the interface
need no proxy settings.

```bash
torx --list-interfaces           # show the names
torx --mode interface -i wlan0   # send the traffic of wlan0 through Tor
torx --mode socks                # go back to the SOCKS proxy
```

torx does these things for the interface mode:

1. It adds `TransPort` and `DNSPort` to the Tor configuration. Tor listens on
   the address of the interface.
2. It writes the firewall rules into `/usr/local/sbin/torx-firewall`.
3. It sends each new TCP connection to the transparent port of Tor.
4. It sends each DNS request to the DNS port of Tor.
5. It stops the other protocols. Tor carries TCP and DNS only. The other
   protocols leave the interface without Tor, thus torx stops them.
6. It keeps the local network traffic away from Tor.
7. It installs a systemd unit. Thus the rules come back after a restart of
   the system.

Be careful with the interface that carries the default route. Tor needs that
interface for its own traffic. torx gives a warning first, and it continues
only after your confirmation. Use the SOCKS mode for the traffic of the
system itself.

The interface mode needs `iptables`. The Debian package `iptables` gives it.

---

## Install

One command installs torx, installs Tor, starts the service and opens the
menu:

```bash
curl -fsSL https://raw.githubusercontent.com/meran77777/tor/main/install.sh | sudo bash
```

With `wget`:

```bash
wget -qO- https://raw.githubusercontent.com/meran77777/tor/main/install.sh | sudo bash
```

From a clone:

```bash
git clone https://github.com/meran77777/tor.git
cd tor
sudo ./install.sh
```

The installer compiles the source before it puts a file in place. It also
removes an installation from an earlier version in `/usr/bin`.

### The options of the installer

| Option | Effect |
| --- | --- |
| *(none)* | install torx and Tor, then open the menu |
| `--no-start` | install everything, do not open the menu |
| `--no-tor` | install torx only, do not touch the Tor package |
| `--prefix DIR` | install into `DIR`, not into `/usr/local/bin` |
| `--uninstall` | remove torx and every file that it made |
| `--help` | show the usage |

Use `--no-start` for an installation with no operator: a Dockerfile, a
provisioning script or a CI job. The installer finds that it has no terminal,
and it does not open the menu. Thus an installation in a pipe never stops.

---

## Usage

Run `torx` with no option for the menu. Or use the options:

```bash
torx --check                    # does the traffic really go through Tor?
torx --get-ip                   # show the current exit IP
torx --new-ip                   # build new circuits, thus the exit IP changes
torx --set-countries de,nl,se   # use the exit nodes of 3 countries only
torx --clear-countries          # use the exit nodes of every country
torx --set-port 9150            # move the SOCKS proxy to another port
torx --every 45s                # change the exit IP every 45 seconds
torx --stop-schedule            # stop the automatic change
```

You can combine the options. torx runs them in a sensible order. The exit
status is not zero when a step fails:

```bash
torx --new-ip --get-ip
```

### All the options

| Group | Options |
| --- | --- |
| Packages | `--install` `--update` `--uninstall` `--purge` |
| Configuration | `--set-port` `--set-countries` `--clear-countries` `--list-countries` `--show-config` |
| Mode | `--mode` `--interface` `--trans-port` `--dns-port` `--list-interfaces` |
| Service | `--start` `--stop` `--restart` `--reload` `--status` |
| Control port | `--enable-control` `--disable-control` |
| Network | `--get-ip` `--new-ip` `--check` |
| Automatic IP change | `--every` `--cron` `--stop-schedule` |
| Other | `--no-restart` `--non-interactive` `--yes` `--verbose` `--version` `--help` |

`torx --help` shows the full list with a description of each option.

---

## The automatic change of the exit IP

`--every` accepts an interval in seconds, minutes, hours or days:

```bash
torx --every 15s      # every 15 seconds
torx --every 30s      # every 30 seconds
torx --every 45s      # every 45 seconds
torx --every 1m       # every minute
torx --every 30m      # every 30 minutes
torx --every 2h       # every 2 hours
torx --every 30       # a number with no unit is a number of minutes
```

The menu has the same intervals in a list.

torx selects the best mechanism for the schedule:

| Mechanism | Condition | Accuracy |
| --- | --- | --- |
| systemd timer | the system has systemd | 1 second, for each interval |
| cron | the system has no systemd | 1 second for 15, 30 and 45 seconds, and for a whole number of minutes |

cron starts a job one time each minute at the most. For a shorter interval,
torx writes one line for each start time in the cycle, and a `sleep` command
gives the time inside the minute. An interval of 45 seconds, for example,
needs a cycle of 3 minutes and 4 start times.

### How torx changes the exit IP

A restart of the Tor service also changes the exit IP, but Tor then needs
some seconds to start again. An interval of 15 seconds is thus not possible
with a restart.

For a short interval torx opens the Tor control port on `127.0.0.1:9051` and
sets `CookieAuthentication 1`. It then sends the signal `NEWNYM` to Tor. Tor
builds new circuits immediately, and the daemon stays in operation. Only root
and the Tor user can read the cookie file of the control port.

torx opens the control port automatically for an interval below 5 minutes.
You can also control it:

```bash
torx --enable-control     # open the control port
torx --disable-control    # close the control port
```

If the control port is not available, torx restarts the service instead.

---

## The source

The project has two files. There is nothing to build, and there is nothing
to package.

| Path | Purpose |
| --- | --- |
| `torx.py` | the full program: options, menu, Tor control, SOCKS client |
| `install.sh` | the installer and the uninstaller |

### Inside `torx.py`

One file, in sections, with the Python 3 standard library only:

- **Configuration** - the paths, the country table and the endpoints for the
  IP lookup.
- **Banner** - the start screen, in Unicode art and in ASCII art.
- **Terminal helpers** - the colours, which obey `NO_COLOR` and a destination
  that is not a terminal, and the input, which survives `Ctrl+C` and
  `Ctrl+D`.
- **SOCKS5 client** - `socks5_connect()` and `http_get_via_socks()` speak
  SOCKS5 and HTTP with `socket` and `ssl`. Thus torx needs no `requests` and
  no `PySocks`. Recent Debian, Ubuntu and Kali releases refuse to install
  these two packages with `pip`, because of
  [PEP 668](https://peps.python.org/pep-0668/).
- **torrc helpers** - `torrc_directive()` reads a configuration line.
  `set_torrc_options()` writes the directives, and it keeps the comments, the
  format and the other settings.
- **Interval helpers** - `parse_interval()` reads `45s`, `5m` and `2h`.
- **Network interface helpers** - the interface names, their addresses and
  the interface of the default route, from the kernel and from `/proc`.
- **`TorManager`** - everything that touches the system: the packages through
  `apt-get`, the service, the privileged writes, the firewall rules, the
  network tests and the schedule.
- **`Menu`** - the interactive interface.
- **Command line** - `build_parser()`, `run_cli()` and `main()`.

Three design points are important:

*Privileged writes.* A normal user can run `torx`. Each write to a file of
root goes into a private temporary file first. Then `install` moves the file
into its place through `sudo`, and the owner and the mode of the destination
stay the same. torx reports a write that it cannot do as a failure, never as
a success.

*Configuration rollback.* torx copies `torrc` to `/etc/tor/torrc.torx.bak`
before it writes. It then tests the new file with `tor --verify-config`. If
Tor still refuses to start, torx puts the previous file back and starts the
service again. Thus a bad edit cannot stop the daemon for a long time.

*Firewall rules in their own chains.* The rules of the interface mode go into
the chains `TORX_PRE`, `TORX_FWD` and `TORX_FWD6`. The other rules of the
system stay as they are. `torx --mode socks` removes the chains, also when
the interface has a different name now.

### What torx puts on the system

| Path | Who makes it | Purpose |
| --- | --- | --- |
| `/usr/local/bin/torx` | the installer | the program |
| `/etc/tor/torrc` | the Tor package, torx writes in it | the Tor configuration |
| `/etc/tor/torrc.torx.bak` | torx | the copy of the last good configuration |
| `/etc/torx/torx.conf` | torx | the mode and the interface |
| `/etc/cron.d/torx` | `--every` without systemd | the schedule for cron |
| `/etc/systemd/system/torx-renew.timer` | `--every` with systemd | the schedule for systemd |
| `/etc/systemd/system/torx-renew.service` | `--every` with systemd | the job of the timer |
| `/usr/local/sbin/torx-renew` | `--every` | the script that changes the exit IP |
| `/usr/local/sbin/torx-firewall` | `--mode interface` | the firewall rules |
| `/etc/systemd/system/torx-firewall.service` | `--mode interface` | the rules after a restart |

---

## Requirements

- Debian, Ubuntu or Kali Linux, or another system with `apt-get`.
- Python 3.8 or later. Every supported release has it. torx needs no `pip`
  package and no virtual environment.
- `sudo`, or a shell as root.
- `iptables`, for the interface mode only.

torx uses systemd when the system has it. It uses `service` and
`/etc/init.d/tor` if systemd is not available. Thus torx also works in a
container and on WSL.

---

## Notes on anonymity

`--set-countries` writes `ExitNodes` together with `StrictNodes 1`. Without
`StrictNodes`, Tor reads the country list as a preference, and it can ignore
the list. The Tor Project gives a warning about this function: a short list
of exit nodes makes your traffic easier to recognize, and Tor can also stay
without a usable circuit. `torx --clear-countries` removes the limit.

`torx --check` asks `check.torproject.org`. This service tells whether the
request really arrived through Tor, and not only through the proxy.

The interface mode stops the protocols that Tor cannot carry. But a
transparent proxy is not a perfect protection. A program behind the interface
can send data that identifies it, and Tor cannot prevent this. The Tor
Browser is still the best choice for private browsing.

torx sends your data to nobody. Its only outbound requests are the exit IP
lookups, and those go through Tor.

---

## Uninstall

```bash
sudo ./install.sh --uninstall     # remove torx, keep Tor
sudo torx --uninstall             # also remove the Tor package
sudo torx --uninstall --purge     # and delete /etc/tor
```

The uninstaller removes the firewall rules, the schedule and the state file.

---

## Troubleshooting

**`torx --get-ip` reports that no circuit opened.** Tor is still in its start
phase, or the network blocks it. Look at `torx --status`, wait one minute and
try again.

**The schedule never starts the job.** With cron, the system needs a cron
daemon: `sudo apt-get install cron && sudo systemctl enable --now cron`. With
systemd, look at `systemctl list-timers torx-renew.timer`. torx gives a
warning when the daemon is missing.

**Tor does not start after a change of the countries.** The list is too
short. Run `torx --clear-countries`, or put `/etc/tor/torrc.torx.bak` back.

**The traffic of the interface stops in the interface mode.** Tor must listen
on the address of the interface. Run `torx --check`. It tests the
transparent port and the firewall rules. A new address on the interface needs
the command `torx --mode interface -i NAME` again.

Add `--verbose` to each command to see every system command that torx runs.
