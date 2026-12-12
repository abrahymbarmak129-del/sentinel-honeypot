# honeypot-cpp

A C++17 low interaction honeypot. It listens on several ports, presents a
believable old service on each one, and records everything that arrives:
timestamp, source address, port, service, raw bytes in hex and as text, and any
username, password or command it can parse out of the traffic.

**Nothing received is ever executed.** There is no shell, no parser feeding an
interpreter, and no code path that runs client input. Every service answers
with fixed bytes or fixed decoy files.

Run it only on infrastructure you own or are authorised to operate. A honeypot
attracts real hostile traffic: keep it on a host with no other role, keep it
firewalled, and never put credentials or real data near it.

## Web dashboard

The sensor serves its own dashboard. It is the same page that is published at
<https://abrahymbarmak129-del.github.io/sentinel-honeypot/>, and every row in it
is a line the sensor wrote to its capture log.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
cp config.example.ini config.ini
./build/honeypot-cpp --config config.ini
# dashboard: http://127.0.0.1:8081
```

The dashboard runs on its own port (`[control] port`, 8081 by default) and reads
the JSONL logs in the data directory. It never touches the sensor's own ports and
never executes anything it reads.

| Endpoint | What it does |
| --- | --- |
| `GET /api/health` | version, listeners, event count |
| `GET /api/stats` | totals, unique sources, rate limited, per service and category, top sources, top paths, 24 hour timeline |
| `GET /api/events?limit=&offset=&service=&category=&q=` | the capture log, newest first, filtered |
| `GET /api/stream` | server-sent events: each new capture line as it is written |
| `GET /api/config` | the running configuration, with no token values |
| `POST /api/export` | writes the day's CSV and returns the path |

Set `[control] token` before the dashboard leaves loopback: it shows captured
credentials. The page asks for the token and keeps it in local storage.

If the sensor is not running the page says so and prints the commands above; it
never invents traffic. GitHub Pages can serve the page but it cannot run the C++
sensor, so the published URL is the dashboard UI and the backend is the sensor on
your machine.

Assets live in `web/`; `docs/` is the same three files, published by GitHub Pages.
`scripts/sync-docs.sh` copies one to the other.

![the dashboard](docs/preview.png)

## What it presents

| Port | Service | Behaviour |
| --- | --- | --- |
| 22 | SSH | `SSH-2.0-OpenSSH_5.3p1 Debian-3ubuntu7` banner, then a plausible KEXINIT proposal. Anything a script sends is captured and logged. |
| 80 | HTTP | Apache 2.4.29 style responses, decoys for `/.env`, `/.git/config`, `/etc/passwd`, `/phpmyadmin/`, `/wp-login.php`, `/admin`, `/api/v1/users`, `/robots.txt`, `/server-status`, 404 otherwise. |
| 3306 | MySQL | MariaDB 10.1 greeting, parses the username from the handshake response, answers OK to any login, then answers `COM_QUERY` with a table error and logs the SQL. |
| 6379 | Redis | `PING` returns `+PONG`, `AUTH` returns `+OK` and the password is logged, `INFO` returns a version block, anything else returns an unknown command error. |

The SSH listener is banner level on purpose: completing a real key exchange
would mean shipping a full SSH stack, and a low interaction sensor does not
need one. It logs the client version string, the connection itself and any
plaintext credentials that simple bots send. If you need full credential
capture over SSH, that is a different (high interaction) design.

## Build

With CMake:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/honeypot-cpp --help
```

Plain g++ on Linux:

```sh
g++ -std=c++17 -O2 -Wall -Wextra -pthread -o honeypot-cpp src/*.cpp
```

Windows with MinGW:

```sh
g++ -std=c++17 -O2 -Wall -Wextra -o honeypot-cpp.exe src/*.cpp -lws2_32
```

Standard library and the platform socket API only. The one external program it
may call is `curl`, and only to fetch an `https://` feed (the CISA KEV
catalogue). It is executed with an argument array, never through a shell.

## Quick start

```sh
cp config.example.ini config.ini
# edit ports, then run
export HONEYPOT_TOKEN="your-ingest-bearer-token"
./honeypot-cpp --config config.ini --data-dir ./data
```

Ports below 1024 need root or `CAP_NET_BIND_SERVICE`; the example config uses
high ports so it runs as an ordinary user.

Logs land in `data/logs/events-YYYY-MM-DD.jsonl`, one JSON object per line:

```json
{"ts":"2026-12-11T01:07:03Z","ip":"203.0.113.9","port":8080,"service":"http","bytes":34,
 "hex":"474554202f2e656e7620485454502f312e310d0a...","text":"GET /.env HTTP/1.1\\nHost: x",
 "username":"","password":"","command":"GET /.env","path":"/.env","user_agent":"nmap",
 "country":"NL","asn":"AS12345 Example Hosting","category":"sensitive_file","label":"",
 "rate_limited":false}
```

## Configuration

`config.example.ini` is the reference. The keys that matter:

| Section / key | Meaning |
| --- | --- |
| `[general] data_dir` | logs, caches, exported CSV |
| `[general] listen_host` | interface to bind, `0.0.0.0` in a container |
| `[general] slow_mode`, `slow_min_ms`, `slow_max_ms` | random delay before each response |
| `[general] export_daily`, `export_dir` | hourly CSV of the day's captures |
| `[ports] ssh`, `http`, `mysql`, `redis` | port per service, `0` disables it |
| `[http] decoy_dir` | optional directory served before the built in decoys |
| `[limits] max_bytes_per_conn` | hard cap on bytes read per connection |
| `[limits] idle_timeout_sec` | idle timeout, so a silent client cannot hold a thread |
| `[limits] max_conn_per_ip_per_min` | per address connection budget |
| `[limits] max_concurrent_per_ip` | simultaneous connections from one address |
| `[limits] max_handlers` | total concurrent handler threads |
| `[enrichment] enabled`, `endpoint`, `timeout_ms` | country and ASN lookup |
| `[uploader] url`, `interval_sec`, `token_env` | ingest endpoint and bearer token source |
| `[feed] url`, `interval_sec`, `max_events` | CISA KEV catalogue pull |

### Slow response mode

`slow_mode = true` sleeps a random 200 to 1200 ms before answering. Automated
scanners time out aggressively and drop a host that answers instantly with
obvious canned content; a slow, slightly inconsistent answer reads like a real
overloaded server, so the scanner stays and sends more.

### Geo and ASN enrichment

Country and ASN come from `ip-api.com` over plain HTTP, with a 1.5 second hard
timeout, an on disk cache (`data/geo-cache.txt`) and a budget of 30 lookups per
minute, well under the free tier's 45. Failed lookups are cached for ten
minutes so a burst of scanners costs one request each. Set
`enrichment.enabled = false` if you would rather not call out at all.

### Per IP limits

Each address gets 30 connections a minute and 4 at a time by default. Over the
limit the connection is closed immediately and logged with
`category: "rate_limited"`, so you can still see the flood without serving it.

## Uploader

Every 30 seconds the uploader reads new lines from the current log file and
posts them in batches of 100:

```json
{
  "source": "honeypot-cpp",
  "type": "honeypot_event",
  "events": [ { "ts": "...", "ip": "...", "port": 8080, "service": "http", "...": "..." } ]
}
```

The bearer token comes from the environment variable named by
`uploader.token_env` (default `HONEYPOT_TOKEN`), never from the config file:

```sh
export HONEYPOT_TOKEN="..."
```

The read offset lives in `data/uploader-state.json` and only advances for
batches the endpoint accepted with a 2xx, so a restart neither reposts nor
skips events.

## Daily threat feed

On start and every 24 hours the feed job downloads the CISA KEV catalogue and
posts only entries whose `dateAdded` is newer than the last run:

```json
{
  "source": "honeypot-cpp",
  "type": "threat_feed",
  "feed": "cisa-kev",
  "events": [
    {"type":"kev_entry","cve_id":"CVE-2026-0001","vendor":"Acme","product":"Widget",
     "name":"Acme Widget RCE","date_added":"2026-12-01","due_date":"2026-12-20",
     "ransomware":"Known","description":"Remote code execution in Acme Widget."}
  ]
}
```

The high water mark is kept in `data/kev-state.json`. `feed.max_events` caps one
run at 200 entries so a first run cannot dump the whole catalogue at once. The
catalogue URL is `https://`, so this build fetches it with `curl`; if curl is
missing the job logs the error and tries again next cycle.

## Dataset export

```sh
./honeypot-cpp --config config.ini --export            # today
./honeypot-cpp --config config.ini --export 2026-12-10 # one day
./honeypot-cpp --config config.ini --export-all        # every captured day
```

Writes `data/exports/captured-YYYY-MM-DD.csv`:

```
timestamp,ip,port,service,payload,category,label
2026-12-11T01:07:03Z,203.0.113.9,8080,http,"GET /.env HTTP/1.1\nHost: x",sensitive_file,
2026-12-11T01:09:44Z,198.51.100.7,6379,redis,"AUTH hunter2",config_write_attempt,
2026-12-11T01:12:01Z,192.0.2.44,3306,mysql,"SELECT * FROM users",sql_command,
```

`payload` is the printable rendering of what arrived. `category` is the
built in classifier: `sensitive_file`, `source_disclosure`, `admin_panel_probe`,
`cms_probe`, `path_traversal`, `sql_injection`, `xss_attempt`,
`command_injection`, `scanner`, `credential_attempt`, `sql_command`,
`protocol_command`, `rate_limited`, `unknown`. `label` is deliberately empty so
you can fill it with your own ground truth and retrain on it.

## Running it safely on a VPS

The sensor is designed to sit in its own throwaway container:

```sh
docker build -t honeypot-cpp .
docker run -d --name honeypot \
  -p 22:22 -p 80:80 -p 3306:3306 -p 6379:6379 \
  -e HONEYPOT_TOKEN="$HONEYPOT_TOKEN" \
  -v honeypot-data:/var/lib/honeypot \
  --restart unless-stopped \
  honeypot-cpp
```

Why that shape:

* **Container, non root.** The image runs as uid 10001 with no shell, no
  package manager calls at runtime and a read only application tree. If a
  service is somehow compromised, the blast radius is the container.
* **One job per host.** Do not co-host this with anything you care about. The
  point is to be found by scanners, and that means the address will be probed
  hard.
* **Firewall.** Only publish the honeypot ports. The VPS provider's firewall
  should drop everything else, including outbound traffic to your internal
  network.
* **Volumes for data only.** Mount `data` (logs, cache, exports) and nothing
  else.
* **Log shipping.** The uploader handles that; it only needs outbound HTTPS to
  your ingest endpoint.
* **Watch the disk.** Logs are capped per connection, but a sustained flood
  still writes. Rotate or prune `data/logs` on a schedule.
* **Port 22.** Binding 22 on the host means moving your real SSH to another
  port first, or publishing the honeypot on a different host address. Do not
  lock yourself out.

If you would rather not use Docker, run the binary under a dedicated
unprivileged user with `systemd` hardening (`NoNewPrivileges`, `ProtectSystem`,
`PrivateTmp`, `RestrictAddressFamilies=AF_INET AF_INET6`) and give it
`CAP_NET_BIND_SERVICE` only if you need the low ports.

## Lure design

What actually attracts scanners, and why this sensor uses it:

* **Open, unremarkable service ports.** 22, 80, 3306 and 6379 are on every
  mass scan list. A host that answers on all four looks like a small careless
  server, which is exactly the profile automated campaigns harvest.
* **Old version banners.** `OpenSSH 5.3p1`, `Apache 2.4.29` and
  `MariaDB 10.1.44` are versions with known CVEs. Scanners match banner
  versions against exploit templates, so an old banner gets follow up traffic
  that a current one does not. The version is the lure; the service behind it
  is still fixed content.
* **Decoy files that promise credentials.** `/.env` with an AWS key pair and
  database password, `/.git/config` with a remote URL, `/wp-login.php` and
  `/phpmyadmin/` login forms, `/api/v1/users` with a plausible user list. These
  are what credential stuffing and initial access bots look for first, and they
  are all fake values that lead nowhere.
* **Paths that confirm a stack.** `/server-status`, `/robots.txt` listing
  `/admin` and `/backup`, `/.git/HEAD`. They tell a scanner "this is a real
  LAMP box with a sloppy deploy", which raises the chance it comes back with
  more.
* **Hostnames.** If you point a domain at the sensor, use names scanners try by
  default or that look like internal infrastructure: `dev.`, `staging.`,
  `admin.`, `vpn.`, `mail.`, `db.`, `backup.`. Wildcard DNS on a throwaway
  domain plus a catch all vhost collects traffic aimed at any subdomain.
* **Answers that are slightly wrong.** A 404 page with the server signature, a
  MySQL error naming a table that does not exist, a Redis `-ERR unknown
  command`. Perfect answers look synthetic; plausible errors keep a tool in its
  probing loop.
* **Patience.** Slow mode plus generous idle timeouts means scanners finish
  their payload list instead of abandoning the host after a 200 ms connect.

## Layout

```
src/common.hpp      Event struct and JSON/CSV rendering
src/config.*        ini reader
src/logger.*        JSONL writer, daily rotation
src/net.*           sockets, listen/accept, http client for feeds and ingest
src/enrich.*        country and ASN lookup with cache and budget
src/services.hpp    Session, Context, RateLimiter
src/context.cpp     event emission, slow mode, rate limiter
src/service_ssh.cpp
src/service_http.cpp
src/service_mysql.cpp
src/service_redis.cpp
src/uploader.*      log tail to ingest endpoint
src/feed.*          CISA KEV pull
src/exporter.*      dated CSV
src/main.cpp        wiring and listener threads
```

## Limitations

* SSH is banner level, as described above.
* The MySQL service accepts any login and never returns result sets; tools that
  require a real result set will disconnect after the error.
* The HTTP decoys are fixed content. Set `[http] decoy_dir` if you want to
  serve your own files.
* Geo lookup uses a free public API; without network access the fields stay
  empty and nothing else changes.
