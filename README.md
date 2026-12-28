# FeroProbe

A fast, nmap-style network scanner written natively in Rust: no nmap, no libpcap,
no external binaries.

> Only scan networks and hosts you own or have explicit permission to test.

## Status

| Feature | State |
| --- | --- |
| TCP connect scan, `-sT` (no root needed) | ✅ |
| TCP SYN scan, `-sS`, IPv4 and IPv6 (raw sockets, Linux, root or `CAP_NET_RAW`) | ✅ |
| FIN, NULL, Xmas, ACK, Window and Maimon scans (`-sF`, `-sN`, `-sX`, `-sA`, `-sW`, `-sM`) and custom flags with `--scanflags`, IPv4 and IPv6 (raw sockets, Linux, root) | ✅ |
| UDP scan, `-sU`, with DNS, NetBIOS, NTP, SNMP and SSDP payloads | ✅ |
| SCTP scans `-sY` (INIT) and `-sZ` (COOKIE ECHO), IPv4 and IPv6 (raw sockets, Linux, root) | ✅ |
| IP protocol scan `-sO` (which protocols a host runs), IPv4 and IPv6 (raw sockets, Linux, root) | ✅ |
| Host discovery with nmap's default probes (raw ICMP echo/timestamp, SYN 443, ACK 80 as root; connects otherwise), localhost skipped as root, `-sn`, `-Pn` | ✅ |
| Ping types `-PS`, `-PA`, `-PU`, `-PE`, `-PP`, `-PM` | ✅ |
| Reverse DNS names, `-n`, `-R`, `--dns-servers`; `--randomize-hosts` | ✅ |
| ARP (IPv4) and neighbour discovery (IPv6) on the local network, with MAC address and vendor (Linux, root; `--disable-arp-ping` to turn off) | ✅ |
| MAC vendor names from the full IEEE OUI list (system `oui.txt` or `--oui-file`) | ✅ |
| Timing templates `-T0`…`-T5`, `--scan-delay`, `--min-rate`, `--host-timeout`, `--stats-every` | ✅ |
| Targets: IPv4 and IPv6 addresses, CIDR, `a.b.c.X-Y` ranges, `fe80::1%eth0`, hostnames (`-6` for their IPv6 address) | ✅ |
| nmap-style `-p` port specs with `T:`/`U:`/`S:` and `P:` (IP protocols for `-sO`), top ports, `-F`, `--exclude-ports`, shuffled port order (`-r` keeps it) | ✅ |
| Table, JSON, nmap-style XML and grepable output, `--reason`, `--open`, `--packet-trace` | ✅ |
| Report files `-oN`, `-oX`, `-oS`, `-oG`, `-oJ`, `-oA`, `--append-output`, XML stylesheet options; target lists `-iL`; `--exclude`, `--excludefile`; progress with `-v` | ✅ |
| `feroprobe-diff`: compare two XML reports (FeroProbe's or nmap's) and show what changed, like nmap's `ndiff` | ✅ |
| Service and version detection, `-sV`, with our own probes and rules | ✅ |
| OS detection, `-O`, a multi-probe fingerprint matched against our own OS database, with `--osscan-limit`, `--osscan-guess`, `--max-os-tries`, IPv4 and IPv6 (Linux, root) | ✅ |
| Traceroute, `--traceroute`, IPv4 and IPv6 (Linux, root), and `-A` (`-sV -O -sC --traceroute`) | ✅ |
| Script scanning, `--script`, `--script-args`, `--script-help`, `--script-timeout`, `--script-trace`, `--script-updatedb`, `-sC`: sandboxed Lua scripts that can only reach the scanned host's probed ports, with our own script library (sockets, TLS, an HTTP client) and our own default scripts (SSH host keys, FTP, SMTP, POP3, IMAP, MySQL, VNC, X11, RPC, NTP, HTTP title, methods and robots.txt, TLS certificates, cipher suites, ALPN, NPN and SSLv2, SMB OS discovery, dialects and signing) | ✅ |

**[The FeroProbe manual](docs/manual.md)** documents every option, its
default and how options interact, laid out like nmap's reference guide. It
is also available as a man page, [`docs/feroprobe.1`](docs/feroprobe.1)
(`man -l docs/feroprobe.1`). See [DEVELOPMENT.md](DEVELOPMENT.md) for the
full feature list and the remaining gap to nmap parity.

## Install

Download a binary for Linux (x86_64, static musl, or arm64), macOS (Apple
silicon or Intel) or Windows (x86_64) from the
[releases page](https://github.com/jkobierczynski/FeroProbe/releases), or build
it:

```sh
cargo install --git https://github.com/jkobierczynski/FeroProbe feroprobe
```

## Usage

```sh
cargo build --release

# Discover hosts, then scan the top 1000 ports (SYN scan when root on Linux,
# connect scan otherwise)
./target/release/feroprobe 192.168.1.0/24

# Ping sweep only (as root on Linux, hosts on the local network are found
# with ARP, which also shows their MAC address and vendor)
./target/release/feroprobe -sn 192.168.1.0/24

# Full SYN scan of one host, showing why each port got its state
sudo ./target/release/feroprobe -sS -p - --reason 10.0.0.5

# TCP and UDP together, skipping discovery
./target/release/feroprobe -Pn -sT -sU -p 53,123,161 scanme.example.org

# Which software runs on the open ports
./target/release/feroprobe -sV -p 22,80,443,6379 10.0.0.5

# Guess the operating system (raw sockets, so root)
sudo ./target/release/feroprobe -O 10.0.0.5

# IPv6: a prefix on the local link (found with neighbour discovery as root,
# with MAC addresses), a link-local host on a given interface, and the IPv6
# address of a hostname
sudo ./target/release/feroprobe -sn 2001:db8::/120 fe80::1%eth0
./target/release/feroprobe -6 -p 22,443 scanme.example.org

# Only open ports, as JSON
./target/release/feroprobe --top-ports 1000 --open -o json 10.0.0.1-50

# nmap-style XML, for tools that read nmap's -oX reports
./target/release/feroprobe -sV -o xml 10.0.0.0/24 > scan.xml
# The report says scanner="feroprobe". Add --nmap-label for importers
# that only accept scanner="nmap"; a comment still names FeroProbe.

# What changed since the last scan (exit status 1 if anything did)
./target/release/feroprobe-diff scan-monday.xml scan-tuesday.xml
```

Run `feroprobe --help` (or `feroprobe` alone) for all options, on one page
laid out like nmap's, and see [the manual](docs/manual.md) for the full
reference.

To see why FeroProbe does what it does, add `--explain`. Before sending
anything it prints its plan to standard error, step by step, with the reason
for each choice: which hosts get ARP and which get ping probes (and which
probes), whether names are looked up, which scan type was picked and why,
where the ports came from, the timing, and what runs after the port scan.
This is FeroProbe's own option; nmap has nothing like it.

To see what FeroProbe actually sends, add `--packet-trace`. Like nmap's, it
prints one line per probe and per answer on standard output:

```
SENT (0.0008s) ICMP [10.0.0.2 > 10.0.0.5 Echo request (type=8/code=0) id=5387 seq=0]
SENT (0.0011s) ICMP [10.0.0.2 > 10.0.0.5 Timestamp request (type=13/code=0) id=5387 seq=0]
RCVD (0.0015s) ICMP [10.0.0.5 > 10.0.0.2 Echo reply (type=0/code=0) id=5387 seq=0] ttl=64
SENT (0.0016s) TCP 10.0.0.2:51453 > 10.0.0.5:80 A seq=1834164010 win=65109
SENT (0.0016s) TCP 10.0.0.2:41696 > 10.0.0.5:443 S seq=1795275464 win=65109
RCVD (0.0017s) TCP 10.0.0.5:443 > 10.0.0.2:41696 AR seq=0 win=0 ttl=64
SENT (0.0543s) TCP 10.0.0.2:48100 > 10.0.0.5:22 S seq=2448842408 win=1024
RCVD (0.0545s) TCP 10.0.0.5:22 > 10.0.0.2:48100 SA seq=1290442 win=64240 ttl=64
```

To see what a command would send without sending anything, use
`--dry-run`. It prints one line per probe, in the `--packet-trace` layout,
then stops; it needs no root and gets no answers, so there are no port
states:

```
# Dry run (--dry-run): these are the probes the scan would send. Nothing is sent.
# Target 10.0.0.5 from 10.0.0.2
# Host discovery
NOT SENT (dry run) ICMP [10.0.0.2 > 10.0.0.5 Echo request (type=8/code=0) id=14847 seq=0]
NOT SENT (dry run) CONN TCP localhost > 10.0.0.5:443
NOT SENT (dry run) CONN TCP localhost > 10.0.0.5:80
# TCP scan with raw packets, flags S
NOT SENT (dry run) TCP 10.0.0.2:43970 > 10.0.0.5:22 S seq=1654920040 win=65109
```

nmap has no such option; its list scan (`-sL`) only lists the targets.

**A dry run shows FeroProbe's probes, not nmap's.** Do not use it to check
an nmap command before running it with nmap: with the same options nmap
sends different packets, and some of its features probe outside `-p` (for
example `-A` runs nmap's scripts, one of which sends a UDP datagram to port
1434 of every host, and `-O` may pick random closed ports). The manual's
`--dry-run` section lists these differences per option.

FeroProbe itself never probes outside the scan: `-sV` and `-O` only probe
the open ports the scan found, and `--traceroute` only uses a TCP port the
command names (a scanned port, the `-p` port with `-sn`, or a discovery port). When `-A` runs without root, the parts it skips are
named in a warning instead of being dropped silently as nmap does.

This matters most on operational-technology and industrial-control (OT/ICS)
networks, where an unexpected packet can hang or reset a fragile device such
as a PLC or RTU. With `--dry-run`, an operator can check every target,
port, flag and fragment a command would send, and confirm that it stays
within the approved scope, before any scan probe is sent. Hostname targets
are still resolved through the system resolver, even with `-n`, so give
numeric addresses when no DNS traffic is allowed. Then run
the same command without `--dry-run`, ideally with a gentle timing template
(`-T0`/`-T1`), a low `--max-rate` and a short, explicit port list.

Example output:

```
Starting FeroProbe 0.8.0

Scan report for 127.0.0.1
Host is up, localhost-response.
Not shown: 9998 closed ports
PORT       STATE          SERVICE        REASON
2024/tcp   open           unknown        syn-ack
8000/tcp   open           unknown        syn-ack

FeroProbe done: 1 host(s), 1 up, 10000 port(s) each, in 2.11s
```

As in nmap, a non-open state is folded into the "Not shown" line only when
it has more than 25 ports (50 with `-v`, 75 with `-vv`, ...); smaller groups
are listed port by port, so `-p 80` on a closed port shows
`80/tcp closed http`. Open ports are always listed.

With `-sV`:

```
PORT       STATE          SERVICE        VERSION
22/tcp     open           ssh            OpenSSH 9.6p1 (Ubuntu-3ubuntu13.5; protocol 2.0)
443/tcp    open           ssl/http       nginx 1.25.3 (cert CN: example.org)
6379/tcp   open           redis          Redis key-value store 7.0.15
```

### Version detection

`-sV` connects to each open port and works out what is running:

1. On usual TLS ports (443, 993, 8443, ...) it tries TLS first and probes
   the service inside the tunnel. The certificate's subject name is shown.
2. It sends the probes meant for that port: HTTP, Redis, SMB (dialect and
   signing), RDP (security mode), Microsoft SQL Server (release), LDAP
   (vendor, host and naming context), MongoDB, ONC RPC and many more.
3. It listens, since SSH, FTP, SMTP, POP3, IMAP, MySQL, VNC and others talk
   first.
4. It tries the other probes, the most common first, up to the intensity
   (`--version-intensity 0-9`, default 7; `--version-light` is 2,
   `--version-all` is 9), as nmap does; then TLS if the port stayed silent.

The probes and rules are FeroProbe's own, in
[`crates/feroprobe-core/data/service-rules.txt`](crates/feroprobe-core/data/service-rules.txt),
built into the binary; `--service-rules FILE` replaces them. nmap's probe
database is not used, because its license does not allow redistributing it.
`--version-trace` prints every probe, reply and matching rule. Replies that
no rule recognizes are printed under "Unrecognized service replies", which
is the starting point for a new rule. A `Service Info` line shows the host
name, OS and CPEs the services gave away. Open UDP ports, and UDP ports left
`open|filtered`, get the UDP probes (DNS, SNMP, NetBIOS, NTP, SIP, IPMI and
more). `--version-timeout` sets how long to wait for each reply (default
3000 ms).

### OS detection

`-O` sends each host with an open TCP port at most 9 probes per try: four
SYNs with different TCP options, an ECN SYN and an ACK to the open port, a SYN
and an ACK to a closed port the scan found, and an ICMP echo only when host
discovery sends echo requests anyway. The answers (option layouts, windows,
flags, IP ID and timestamp sequences, initial TTL) form a fingerprint that is
matched against FeroProbe's own OS database, which names versions where the
probes tell them apart:

```
Device type: general purpose
Running: Linux 4.X|5.X|6.X
OS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5 cpe:/o:linux:linux_kernel:6
OS details: Linux 4.19 - 6.x
Network Distance: 1 hop
```

The database is FeroProbe's own ([docs/os-fingerprints.md](docs/os-fingerprints.md)),
not nmap's, and much smaller: a host it does not know gets `No exact OS
matches` and its fingerprint, which is what a new signature is written from.
`--osscan-guess` shows near matches, `--osscan-limit` skips hosts without both
an open and a closed TCP port, `--max-os-tries` caps the tries (default 5). It
needs raw sockets, so Linux with root or `CAP_NET_RAW`. IPv6 hosts are covered
too.

### Traceroute and -A

`--traceroute` finds the routers between you and each host that is up. It
sends TCP SYN probes with TTL (IPv6: hop limit) 1 to 30 all at once, to a
port the scan found open, else one it found closed, else 80. Routers answer
the probes that expire with ICMP "time exceeded", and the host answers the
first probe that reaches it, which ends the route:

```text
TRACEROUTE (using port 443/tcp)
HOP RTT        ADDRESS
1   0.29 ms    192.168.1.1
2   ...
3   9.84 ms    203.0.113.5
```

A hop that never answers shows `...`. The route is in the JSON output under
`trace`, and in the XML as nmap's `<trace>` element. It needs raw sockets:
Linux, root or `CAP_NET_RAW`. With `-Pn` every target is traced, even one
that never answered the scan.

To trace only, without a port scan, add `-sn`; add `-Pn` to skip host
discovery too. The probes then go to port 80, or the first port given with
`-p`:

```sh
sudo feroprobe -sn --traceroute example.org             # discovery, then trace
sudo feroprobe -sn -Pn --traceroute -p 443 example.org  # trace only, to 443
```

`-A` turns on `-sV`, `-O` and `--traceroute` together. Without raw-socket
privileges it runs only `-sV` and prints a warning.

### FIN, NULL, Xmas, ACK, Window and Maimon scans

These send TCP segments with other flags than SYN and read the answers the
way nmap does. They need the same raw-socket privileges as `-sS`, and one TCP
scan type can run at a time (it can be combined with `-sU`).

| Scan | Flags sent | Reset | No answer |
| --- | --- | --- | --- |
| `-sF` FIN, `-sN` NULL, `-sX` Xmas | FIN / none / FIN+PSH+URG | closed | open\|filtered |
| `-sM` Maimon | FIN+ACK | closed | open\|filtered |
| `-sA` ACK | ACK | unfiltered | filtered |
| `-sW` Window | ACK | open if the reset has a non-zero window, else closed | filtered |

An ICMP unreachable error marks the port filtered in all of them, with the
error as the reason (`host-unreach`, `admin-prohibited`, ...). FIN, NULL and
Xmas rely on RFC 793 behaviour: Windows and some network devices reset every
port, so every port looks closed. Most systems, Linux included, reset Maimon
probes to open ports too, so `-sM` shows them closed. Only some systems put a
non-zero window in the reset for `-sW`; Linux always sends zero, so `-sW`
shows every port on Linux as closed. `-sA` is for mapping
firewalls: "unfiltered" says a probe got through, not whether the port is open.

`--scanflags` sends any flag combination instead, given as names run together
(`SYNFIN`, `URGPSHFIN`; also `ECE`, `CWR`, `RST`) or a number. The answers are
read like those of the scan type given with it, or a SYN scan's without one:

```sh
sudo feroprobe --scanflags SYNFIN -p 80,443 10.0.0.5
sudo feroprobe -sA --scanflags ACKPSH -p 1-1024 10.0.0.5
```

### SCTP scans

`-sY` and `-sZ` scan SCTP, the transport behind telephone- and mobile-network
signalling (Diameter, S1/NG, SIGTRAN). They need the same raw-socket
privileges as `-sS`.

- `-sY` sends an INIT, the first chunk of SCTP's handshake, and never finishes
  it: an **INIT-ACK** means the port is open, an **ABORT** means closed, and
  silence (or an ICMP unreachable) means filtered.
- `-sZ` sends a COOKIE ECHO out of the blue: an open port drops it silently
  (**open|filtered**) and a closed one answers with an **ABORT**. It slips past
  some firewalls that block INIT chunks.

Name SCTP ports in `-p` with `S:`, e.g. `-sY -p S:2905,3868,S:9900`. With no
`-p`, a built-in list of common SCTP ports is used.

```sh
sudo feroprobe -sY -p S:2905,3868 10.0.0.5
```

### IP protocol scan

`-sO` finds which IP protocols (ICMP, IGMP, TCP, UDP, GRE, ESP, SCTP, ...) a
host supports, rather than which ports. Its "ports" are protocol numbers, 0 to
255, named with `P:` in `-p` (`-sO -p P:1,6,17,47`); with no `-p` it tries all
256. FeroProbe gives the protocols nmap gives a real probe (ICMP echo, IGMP
query, a TCP ACK, a UDP datagram, an SCTP INIT) one, and sends the rest as a
bare IP header.

- **open**: the host answered in that protocol, or sent an ICMP *port*
  unreachable (so the protocol is there, the port was not)
- **closed**: an ICMP *protocol* unreachable
- **filtered**: another ICMP unreachable, from the host or a router
- **open|filtered**: no answer at all

```sh
sudo feroprobe -sO -p P:1,6,17,47,50,132 10.0.0.5
```

### Scripts

`--script` runs Lua scripts after the scan, against the hosts and ports it
found, as nmap's scripting engine does, with nmap's selection syntax (names,
categories, files, directories, `"safe and not intrusive"`):

```sh
feroprobe -p 22,25 --script banner 192.0.2.10
feroprobe -sV -p 80,443 --script http-title,ssl-cert 192.0.2.10
feroprobe --script ./my-scripts/ --script-args 'mine.depth=2' 192.0.2.10
feroprobe --script-help banner
```

The scripts are FeroProbe's own, written for its `fero` library (nmap's
scripts cannot be shipped under their licence and do not run unchanged).
Each script runs in a sandbox, without file or command access, and the
engine lets it connect only to the host it runs against and only to the
ports the scan probed there. Script HTTP requests name FeroProbe in their
`User-Agent`, so web server logs and the shipped IDS rules can recognize
them. See the manual's "Script scanning" section.

### Settings file and ICS protection

FeroProbe reads optional settings from `~/.config/feroprobe/config.toml`
(`$XDG_CONFIG_HOME/feroprobe/config.toml` when that is set) and then from
`.feroproberc` in the current directory, which wins; command-line options
win over both. The one setting today is `ics_protection`, off by default:

```toml
ics_protection = true
```

With it on, FeroProbe refuses `-sV`, `-O`, `-A` and `--script`, whose probes
can hang or crash fragile PLCs and other control devices, and warns when a scan
includes a well-known OT port (502, 102, 20000, 44818, 47808).
`--override-ics-protection` allows one run anyway, with a warning. FeroProbe
is not an ICS-specific tool and does not switch this on for you. Under
`sudo`, your own settings file is read too. A `.feroproberc` in the working
directory can switch protection on but not off. For a binary with protection
always on, build with `--features ics-protection-default`. See
[docs/ics-protection.md](docs/ics-protection.md).

### Privileges

The SYN scan and the other raw TCP scans send hand-built packets over raw
sockets, which needs root. On
Linux you can instead grant the binary just that capability:

```sh
sudo setcap cap_net_raw+ep ./target/release/feroprobe
```

Under `sudo`, FeroProbe reads its settings files and then gives root up:
it becomes the user who ran `sudo` and, on Linux, keeps only the network
capabilities a scan needs. Reports and other files are then read and
written as you, not as root (nmap stays root throughout). `--keep-root`
keeps root for a run that needs root-only files; see the manual's
"Giving up root under sudo".

Without it, a scan with no `-s` option uses a connect scan instead, and
discovery connects to TCP ports 80 and 443 (plus an ICMP echo through an
unprivileged ping socket where the OS allows one, which nmap doesn't do). An explicit `-sS` still needs the privileges; use `-sT` to ask for an
unprivileged TCP scan. With IPv6 targets on a system without IPv6, the default
is also a connect scan.

### IPv6

Every scan type takes IPv6 targets, and IPv4 and IPv6 targets can be mixed in
one scan. Hostnames resolve to their IPv4 address, like nmap; `-6` picks the
IPv6 address instead. As in nmap, a name without an address of that version
is skipped with a hint to try (or drop) `-6`, and a name that does not
resolve at all is skipped with a warning while the other targets are
scanned.

- Discovery pings with ICMPv6 echo. As root on Linux, targets on a directly
  connected link are asked with neighbour discovery (NDP) instead, which, like
  ARP for IPv4, also gives their MAC address and vendor.
- A link-local address (`fe80::/10`) needs the interface it is on:
  `fe80::1%eth0` (or `%2`, by index). Without one, the only interface that has
  a link-local address is used.
- A CIDR block may hold at most 2^20 addresses (a `/108`), so a whole `/64`
  cannot be swept; give the part you want, e.g. `2001:db8::/120`.

### Target lists, exclusions and report files

These work like nmap's:

| Option | What it does |
| --- | --- |
| `-iL FILE` | Read targets from FILE: any target form, separated by spaces or newlines, `#` starts a comment. `-` reads standard input. Combines with targets on the command line |
| `--exclude A,B,...` | Leave out these hosts: addresses, CIDR blocks of any size, ranges or hostnames |
| `--excludefile FILE` | Leave out the hosts in FILE (same format as `-iL`) |
| `-oN FILE` | Also write the normal report (the table) to FILE |
| `-oX FILE` | Also write the XML report to FILE |
| `-oG FILE` | Also write the grepable report to FILE: one line per host, like nmap's |
| `-oJ FILE` | Also write the JSON report to FILE (FeroProbe's own) |
| `-oA BASE` | Write `BASE.nmap`, `BASE.xml` and `BASE.gnmap` at once |
| `-oS FILE` | Also write the normal report in nmap's "script kiddie" spelling to FILE |
| `--append-output` | Add to the report files instead of replacing them |
| `--stylesheet PATH/URL`, `--webxml`, `--no-stylesheet` | Which XSL stylesheet the XML report links: FeroProbe's own `feroprobe.xsl` by default (shipped next to the binary), its published copy, or none |
| `-v`, `-vv` | Report progress on standard error: each phase with its time, and the open ports each scan found when it finishes |

A target that the system resolver would read as an old-style IPv4 number
is refused rather than scanned: a bare number (`2222` would be 0.0.8.174),
fewer than four parts (`10.1.2`), octal (`010.0.0.1` would be 8.0.0.1) or
hex (`0x7f000001`). Write addresses as four decimal parts.

Two reports cannot share a file, and `-iL -` cannot be combined with
`--excludefile -`. A report file of `-` means standard output, which then carries that report
instead of the table. `-o table|json|xml|grepable` still picks the format of
standard output.

```sh
feroprobe -iL hosts.txt --exclude 10.0.0.1,10.0.9.0/24 -oA weekly
feroprobe -v -oG - 192.168.1.0/24 | grep '/open/'
```

### Choosing ports

| Option | What it does |
| --- | --- |
| `-p 22,80,1000-2000` | These ports; `-p-` is all 65535 |
| `-p 22,U:53,161,T:80` | `T:` and `U:` apply to the ports after them; ports before any prefix are both TCP and UDP. Here TCP gets 22 and 80, UDP gets 22, 53 and 161 |
| `--top-ports N` | The N most common ports of each protocol, in nmap's ranking (by default 1000 for TCP and UDP, as in nmap, and 50 for SCTP) |
| `-F` | Fast: the 100 most common TCP and UDP ports |
| `--exclude-ports SPEC` | Leave these out, written like `-p`. As in nmap, this also removes them from the discovery probes (`-PS`, `-PA`, `-PU` and the default TCP pings to 443 and 80) |
| `-r` | Probe ports in order; by default the order is shuffled, like nmap's (reports are always sorted) |

FeroProbe warns like nmap does when ports and scan types don't match:
`-sS -p 77,U:44` scans TCP 77 and warns that `U:44` needs `-sU`. A scan
type left without any ports is skipped with a warning, as in
`-sS -sU -p U:53`, which only scans UDP.

### Host discovery and names

Before scanning, FeroProbe checks which targets are up, with nmap's default
probes; any answer counts. As root on Linux these are raw packets: an ICMP
echo request, a TCP SYN to port 443, a TCP ACK to port 80 and an ICMP
timestamp request (IPv4 only), the same as `-PE -PS443 -PA80 -PP`. Without
privileges it connects to TCP ports 80 and 443 instead. Hosts on the local
Ethernet network are asked with ARP or neighbour discovery instead (Linux,
root). The `-P` options pick other probes, as in nmap; given any of them,
only those run:

| Option | Probe | A live host answers with |
| --- | --- | --- |
| `-PS[ports]` | TCP SYN (default port 80; raw sockets on Linux, else a connect) | a SYN/ACK or a reset |
| `-PA[ports]` | bare TCP ACK (default port 80; raw sockets on Linux, else a connect like `-PS`) | a reset |
| `-PU[ports]` | UDP datagram (default port 40125) | a reply, or ICMP port unreachable |
| `-PE` | ICMP or ICMPv6 echo request | an echo reply |
| `-PP` | ICMP timestamp request (IPv4, raw sockets) | a timestamp reply |
| `-PM` | ICMP address mask request (IPv4, raw sockets) | an address mask reply (rare today) |
| `-Pn` | none: every target counts as up | |

Ports run on without a space (`-PS22,443`, `-PU53`); with a space,
`-PS 22` is an error because `22` is not a host. The options can be
repeated. A probe type the process can't send is skipped, so the others
decide.

As root on Linux, hosts on a directly connected Ethernet network are asked
with ARP (IPv4) or neighbour discovery (IPv6) first, like nmap does, and the
answer settles them: the `-P` probes then go only to the other hosts. To
send the `-P` probes to local hosts too, add `--disable-arp-ping` (or its
nmap name `--send-ip`).

As root, a target that is this machine (`127.0.0.1`, `::1` or one of its own
addresses, all routed over the loopback interface) is not probed at all: like
nmap, FeroProbe reports it up with the reason `localhost-response` and goes
straight to the port scan. Without privileges it gets the usual probes.

Hosts that are up get a reverse DNS lookup, shown as `Scan report for name
(address)`, as `type="PTR"` hostnames in XML, and in grepable and JSON output.
`-n` turns the lookups off, `-R` looks up every target, up or not, and
`--dns-servers 192.0.2.53,192.0.2.54` asks those servers directly instead of
the system resolver. `--randomize-hosts` scans the targets in random order.

```sh
sudo feroprobe -sn -PE -PP -PS22,443 -PA80 10.0.0.0/24
feroprobe -sn -PU53 --dns-servers 10.0.0.53 10.0.0.0/24
```

### Timing templates

`-T0` to `-T5` (or `-T paranoid` … `-T insane`) work like nmap's: each bundles
a timeout, retries, parallelism, packet rate and delay between probes.

| Template | Timeout | Retries | Parallel | Max rate (pps) | Scan delay |
| --- | --- | --- | --- | --- | --- |
| `-T0` paranoid | 5 s | 2 | 1 | none | 5 min |
| `-T1` sneaky | 5 s | 2 | 1 | none | 15 s |
| `-T2` polite | 3 s | 2 | 10 | none | 0.4 s |
| `-T3` normal (default) | 1.5 s | 1 | 500 | none | none |
| `-T4` aggressive | 1 s | 1 | 1000 | none | none |
| `-T5` insane | 0.3 s | 0 | 2000 | none | none |

On Windows no template goes below a 3 s timeout, since Windows reports a
refused connection only about 2 s after the reset. `--timeout`, `--retries`,
`-c/--concurrency`, `--max-rate` and `--scan-delay` override the template's
value, so `-T4 --max-rate 2000` is aggressive with a lower packet rate.

| Option | What it does |
| --- | --- |
| `--min-rate N` | Send at least N probes per second. It raises `--max-rate` to N, shortens a template's scan delay, and lets enough connect and UDP probes be in flight to keep N per second even when every probe times out (up to the open-file limit, with a warning). It is an error with a lower `--max-rate` or a longer explicit `--scan-delay` |
| `--host-timeout TIME` | Give up on a host whose port scans, detection and scripts take longer than TIME (`30s`, `5m`). Hosts then run on their own clocks, up to 32 at once, sharing the parallelism and packet rate. A timed-out host is reported without ports or script output: "Skipping host … due to host timeout", `Status: Timeout` in `-oG`, `timedout="true"` in XML |
| `--stats-every TIME` | Print a progress line to standard error at this interval: `Stats: 0:01:05 elapsed; TCP SYN scan: 45.20% done (4520 of 10000 probes)` |

While a scan runs in a terminal, keys work as in nmap: `v`/`V` and `d`/`D`
raise or lower the verbosity and debugging level, `p`/`P` turn the packet
trace on or off, `?` lists the keys and any other key prints the status line
(`--noninteractive` turns this off). `-d` (`-dd`, `-d<level>`) adds nmap's
debugging output, such as the timing report, and `--iflist` prints the
interfaces and routes FeroProbe sees.

### MAC vendor names

ARP discovery shows each local host's MAC address and its maker. FeroProbe does
not ship the IEEE OUI registry; it reads it at run time from the first of
`/usr/share/hwdata/oui.txt`, `/usr/share/ieee-data/oui.txt` and similar system
locations (installed by the `hwdata` or `ieee-data` packages, or by Wireshark).
Point it at another copy with `--oui-file`, for example the IEEE's own
[oui.csv](https://standards-oui.ieee.org/oui/oui.csv) or
[oui.txt](https://standards-oui.ieee.org/oui/oui.txt). Without any list, a
small built-in table of common vendors is used.

```sh
curl -o oui.csv https://standards-oui.ieee.org/oui/oui.csv
sudo ./target/release/feroprobe -sn --oui-file oui.csv 192.168.1.0/24
```

## Benchmarks

```sh
cargo bench -p feroprobe-core
```

measures packet building and parsing, port-spec parsing, and a connect scan of
1000 closed localhost ports. On a cloud VM: a SYN packet builds in about 10 ns,
a SYN-ACK parses in about 3.5 ns, the checksum runs at about 11 GiB/s, and the
connect scan takes about 18 ms (about 55,000 ports per second).

## Releases

Pushing a tag such as `v0.8.0` runs `.github/workflows/release.yml`, which
builds the binaries above, smoke-tests each one (the Intel macOS build, which
is cross-compiled, gets an architecture check instead), and publishes them with
SHA-256 checksums as a GitHub release.

## Layout

- `crates/feroprobe-core`: the scanning engine as a library: target and port
  parsing, connect/SYN/UDP scans, host discovery, and a small packet module
  (TCP, IPv4, ICMP, ICMPv6 and NDP) with no external packet crate.
- `crates/feroprobe-cli`: the `feroprobe` command-line tool.

## Port states

| State | Meaning |
| --- | --- |
| open | TCP: SYN-ACK or completed handshake. UDP: the service replied |
| closed | TCP: the host replied with a reset. UDP: ICMP port unreachable |
| filtered | No reply (TCP) or an ICMP unreachable error from a filter |
| open\|filtered | No reply where an open port stays silent too (UDP, FIN, NULL, Xmas, Maimon): a silent service or a firewall |
| unfiltered | ACK scan: the host reset the probe, so no filter dropped it; open or closed is unknown |
| closed\|filtered | Idle scan (`-sI`, planned): the zombie's IP ID did not move; closed or filtered is unknown |

UDP note: hosts rate-limit ICMP errors, so scanning many closed UDP ports fast
can report some as open|filtered. Lower `--concurrency` for more accuracy.

**Windows note:** Windows waits about 2 seconds after a reset before it reports
"connection refused", so the default timeout there is 3000 ms instead of 1500 ms.
With a lower `--timeout`, closed ports show as filtered on Windows. The SYN scan
(Linux only for now) does not have this limitation.

## Responsible use

Scan only networks you own or are allowed to test. FeroProbe follows nmap
closely, with a few deliberate exceptions that keep it from helping
attackers hide: evasion options such as decoys and spoofed addresses are
refused against public targets unless you pass `--allow-public-evasion` to
authorize a network you are permitted to test, its probes carry a documented
signature, an opt-in `ics_protection` setting refuses the options that can
upset fragile industrial devices, and the repository ships Suricata and Snort rules for
defenders. See [docs/responsible-use.md](docs/responsible-use.md) for the
reasons and the current state.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
