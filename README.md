# Xlocks

A self-hosted, switchable content filter: a **DNS sinkhole** plus an **HTTPS inspection proxy** that
blocks adult sites (from blocklists and page analysis) and known malware domains (from blocklists).
Pages are analysed on your machine. **No AI model is needed.**

> Use it only on devices you own or manage, and tell the people who use them: it decrypts their HTTPS traffic.

## How it works

```mermaid
flowchart LR
  D[Client device] -->|DNS query| S[DNS sinkhole]
  S -->|blocked| Z[0.0.0.0 / NXDOMAIN]
  S -->|otherwise| U[Upstream DoH / UDP]
  D -->|HTTP and HTTPS<br/>proxy setting or gateway redirect| P[mitmproxy + Xlocks addon]
  P -->|bypass, cached safe, or protection off| T[TLS passed through untouched]
  P -->|unknown page| E[Extract text signals] --> C[Classifier<br/>heuristic or Ollama]
  C -->|score >= threshold| B[Block page + learn domain]
  C -->|safe| O[Show page + cache verdict]
  B --> DB[(SQLite)]
  O --> DB
  S <--> DB
  W[Dashboard and CLI] <--> DB
```

**DNS does not send traffic to the proxy.** They are two separate layers. Page inspection happens only
for devices that you point at the proxy (or route through a gateway running transparent mode).

| Layer | What the device needs | What it does |
|---|---|---|
| DNS only | DNS server = Xlocks | Blocks listed and learned domains. The browser shows a connection error, not a block page. Learns nothing new. |
| Proxy | Proxy setting + Xlocks certificate | Also analyses unknown pages and shows a block page. |

Decision order: your manual rule, learned block, imported blocklist, passthrough list, cached "safe", then inspect.

## Layout

```
xlocks/
  core/        config, domain handling, SQLite store, passthrough list
  dns/         DNS wire format, upstream forwarder, UDP/TCP server
  proxy/       mitmproxy addon, decision logic, HTML extractor, access guard
  classifier/  heuristic scorer, Ollama client, fallback engine
  web/         dashboard API and static page
  cli/         the xlocks command, process runner, list import, CA export
tests/  examples/  scripts/transparent.sh
setup.sh  Makefile  Dockerfile  docker-compose.yml  config.example.toml
```

## Quickstart (Ubuntu / WSL / Raspberry Pi OS)

Needs Python 3.12+ (Ubuntu 24.04 has it). Run these inside the project folder.

```bash
sudo apt update && sudo apt install -y python3-venv make dnsutils
./setup.sh                      # creates .venv, installs, downloads blocklists
source .venv/bin/activate       # repeat in every new terminal
make test
xlocks start -d                 # run in the background
xlocks status
xlocks dashboard-url            # open this link; keep it private
```

If `./setup.sh` says "Permission denied", run `bash setup.sh`.

### Try it, one layer at a time

```bash
# 1. Classifier (no network)
xlocks scan examples/adult-keywords.html     # BLOCK
xlocks scan examples/health-education.html   # ALLOW
xlocks scan examples/safe.html               # ALLOW

# 2. DNS sinkhole
xlocks block example.org
dig @127.0.0.1 -p 5300 example.org +short    # 0.0.0.0
dig @127.0.0.1 -p 5300 github.com +short     # a real IP (tests forwarding)
xlocks toggle off
dig @127.0.0.1 -p 5300 example.org +short    # a real IP again
xlocks toggle on && xlocks unrule example.org

# 3. Proxy, before trusting the certificate anywhere (-k: this one test only)
xlocks block example.org
curl -k -x http://127.0.0.1:8080 https://example.org/   # "Blocked by Xlocks" HTML
xlocks unrule example.org
```

If step 3 fails, read `~/.xlocks/xlocks.log`.

### Browsing from Windows with Xlocks in WSL

Start with the **proxy only**: it applies the blocklists too. In WSL's default network mode, Windows
generally cannot reach a UDP DNS server inside WSL through `127.0.0.1`.

1. Export the certificate and copy it to Windows:
   ```bash
   xlocks export-ca
   cp ca-export/xlocks-ca.cer /mnt/c/Users/YOUR_WINDOWS_NAME/Downloads/
   ```
2. Install it (next section).
3. Windows Settings > Network & internet > Proxy > Manual setup: `127.0.0.1`, port `8080`.
4. **When you finish, turn the Windows proxy off.** If it stays on while Xlocks is stopped, browsing fails.

## Installing the root certificate

The certificate appears after the first `xlocks start` with mitmproxy installed. `xlocks export-ca`
writes only the **public** certificate to `ca-export/`. Never copy or share anything else from
`~/.xlocks/certs/`: with the private key, someone could impersonate any website to your devices.

- **Windows (Chrome, Edge):** in PowerShell, `certutil -user -addstore Root "$HOME\Downloads\xlocks-ca.cer"`,
  then confirm and restart the browser. Remove later: `certutil -user -delstore Root mitmproxy`.
- **Linux system tools:**
  `sudo cp ca-export/xlocks-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`
- **Linux Chrome/Chromium:** import `xlocks-ca.crt` as a trusted authority in the browser's certificate settings.
- **Firefox (all systems):** Settings > Privacy & Security > Certificates > View Certificates >
  Authorities > Import, and trust it for websites.
- **Android:** Settings > Security > Encryption & credentials > Install a certificate > CA certificate
  (names vary). Since Android 7, most **apps ignore user-installed certificates**. Some browsers accept
  them. Expect inspected apps to fail; DNS blocking still works for them.
- **iOS:** open the `.cer`, install the profile, then enable it under Settings > General > About >
  Certificate Trust Settings. Pinned apps will still fail.

## Using it on a LAN

Give the machine a fixed IP. Put this in `~/.xlocks/config.toml` (see `config.example.toml`):

```toml
dns_host = "192.168.1.10"     # your machine's LAN address
dns_port = 53
proxy_host = "192.168.1.10"   # only if devices will use the proxy
```

- Port 53 is privileged. To avoid running everything as root:
  `sudo sysctl -w net.ipv4.ip_unprivileged_port_start=53` (lasts until reboot; applies to all users).
- Ubuntu's `systemd-resolved` listens on `127.0.0.53`, so binding to your LAN address avoids a clash.
- Set each device's DNS (or the router's DHCP DNS option) to that address. A second, unfiltered DNS
  server in the list lets devices skip Xlocks.
- The proxy has **no password**. It accepts private-network clients only. Use a firewall and never expose
  ports 53, 8080 or 8787 to the internet. The dashboard stays local.

### Transparent mode (advanced)

Only for a Linux router that is already your devices' gateway, with NAT working. Set
`proxy_mode = "transparent"`, set `dns_host` and `proxy_host` to the LAN address or `0.0.0.0`
(behind a firewall), restart, then run `sudo scripts/transparent.sh apply eth0`.
Undo with `remove`. The rules cover IPv4 only and do not survive a reboot.
Devices still need the certificate for inspection. It does not work for traffic from the router itself,
and is not a WSL option.

## Docker

```bash
docker compose up -d --build
docker compose exec xlocks xlocks update-lists
docker compose exec xlocks xlocks dashboard-url
docker compose exec xlocks xlocks export-ca --out /data/export
docker compose cp xlocks:/data/export ./ca-export
```

Ports are local-only by default (DNS on 5300). See the comments in `docker-compose.yml` before opening
them. Behind Docker's network translation, client addresses may not be the real ones, so rely on a firewall
rather than the client allowlist.

## Commands

| Command | Meaning |
|---|---|
| `start [-d]`, `stop`, `status` | run and inspect services |
| `toggle [on\|off\|paused] [--minutes 15]` | master switch |
| `allow`, `block`, `bypass`, `unrule`, `check` `DOMAIN` | manage and explain rules |
| `scan FILE [--url URL]` | test the classifier on saved HTML |
| `update-lists [--file F --name N]` | download or import blocklists (not automatic; rerun periodically) |
| `export-ca`, `dashboard-url` | certificate and dashboard sign-in |

**`toggle off` and `stop` differ.** `off` keeps DNS and proxy running and stops filtering. `stop` shuts
them down, so devices still pointing at Xlocks lose connectivity. `paused --minutes N` turns itself back
on. HTTPS connections already passed through stay uninspected until the browser opens new ones.

## Classifiers

**Heuristic (default).** Weighted keywords in English, French and a few Arabic terms, applied to the
domain, path, title, meta tags, text and image alt text/URLs, plus self-rating labels. It takes
milliseconds. It is **not a trained model**, its score is not a probability, and its accuracy has not been
measured on a real dataset. It will miss image-only sites and other languages, and can misjudge pages.

**Ollama (optional, later).**
```bash
curl -fsSL https://ollama.com/install.sh | sh    # review remote scripts before running them
ollama pull qwen2.5:1.5b
```
Then choose Ollama in the dashboard. It reads text only. Expect much slower first visits than the
heuristic, possibly several seconds on a CPU (not measured). Obvious heuristic hits are blocked without
asking the model. If Ollama fails or times out, the heuristic answers. A small model can be wrong, and
page text can try to manipulate it.

## What gets learned

A block is saved for the host (minus `www.`) and its subdomains. Set `learn_scope = "root"` to block the
whole registrable domain. On shared platforms (Reddit, YouTube, Wikipedia, GitHub and others in
`core/domains.py`), only that page load is blocked, and pages are checked each time. The public-suffix and
platform lists are small built-in subsets, so add to them as needed. Learned blocks are permanent unless
`block_ttl` is set; use **Allow** in the dashboard to override mistakes. Safe verdicts last 24 hours, so a
host that later changes is not re-checked until then.

## Limits: this is not tamper-proof

- A user who controls the device can remove the proxy or certificate, change DNS, or use a VPN or Tor.
- Encrypted DNS (browser "Secure DNS", Android "Private DNS") skips the DNS layer. Disable it on managed
  devices. Xlocks only signals Firefox to turn off its *automatic* DoH.
- In proxy mode, the proxy machine's own resolver looks up sites.
- Only top-level HTML pages from GET requests are analysed. Content loaded later by JavaScript, images,
  video, non-2xx pages and responses over 10 MB are not.
- Search results and feeds on shared platforms can contain adult content that goes undetected.
  Turn on SafeSearch too.
- Malware and phishing protection comes from the malware blocklist. The heuristic does not detect them.
- If classification itself fails, the page is allowed (fail-open).
- DNS answers are not cached, CNAME targets are not checked, and DNSSEC is left to the upstream.
- The proxy checks where a name resolves before connecting, but a DNS record that changes between the
  check and the connection (DNS rebinding) could get past that check.

## Troubleshooting

| Problem | What to do |
|---|---|
| `NOT installed` for mitmproxy | Activate `.venv`; run `pip install -e ".[proxy]"` (Python 3.12+). |
| Certificate warnings everywhere | The certificate is not trusted by that browser. Check the steps above. |
| HSTS error with no "continue" button | Same cause. HSTS sites work once the certificate is trusted. Do not click past or disable TLS checks. |
| One app fails but the browser works | Probably certificate pinning: `xlocks bypass api.example.com`, then restart the app. Add every host it uses. |
| Bank or update service breaks | `xlocks bypass DOMAIN`. |
| Wrong block | Dashboard > Allow, or `xlocks allow DOMAIN`. Browsers and the OS may cache DNS briefly. |
| Site not inspected | It may be cached as safe or listed for passthrough: `xlocks check DOMAIN`. |
| QUIC / HTTP/3 skips filtering | In a gateway setup, block UDP 443 (the transparent script does). |
| Port already in use | `sudo ss -lntup` shows the owner; change the port in the config. |
| `421 Host header does not match` | The request named one site and connected to another, so it was refused. |
| Upstream errors in the log | Your network may block DoH. Set `upstreams = ["udp://YOUR_RESOLVER_IP:53"]`. |

## Uninstall

Turn off the proxy and restore DNS on each device, **remove the certificate** from each device,
run `xlocks stop`, then delete the project folder and `~/.xlocks`.
