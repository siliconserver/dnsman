<div align="center">

<img src="app/static/favicon.svg" width="72" alt="DNSman logo">

# DNSman

**A small web tool to manage the local DNS of a Pi-hole v6.**
See which IP belongs to which device, edit DNS records, CNAMEs and static DHCP leases in bulk,
and let a consistency check find the typos before they bite.

[![CI](https://github.com/siliconserver/dnsman/actions/workflows/ci.yml/badge.svg)](https://github.com/siliconserver/dnsman/actions/workflows/ci.yml)
[![Release](https://github.com/siliconserver/dnsman/actions/workflows/release.yml/badge.svg)](https://github.com/siliconserver/dnsman/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-22d3ee.svg)](LICENSE)

</div>

![IP map](docs/screenshots/ip-map.png)

## Features

- **IP map.** Every address of your network as a tile: free, assigned to a device, static DHCP, DHCP lease, or
  answering but unknown. Each tile shows the DNS name (the PTR), the device behind it and, with the periodic table
  scheme, the element symbol. Filter for free static IPs or search by name, device or MAC.
- **Device assignment.** Note which device uses an IP ("big NAS", "UniFi router") and release it again. This is pure
  documentation in DNSman's own database; DNS is never touched from here.
- **DNS tab.** Local DNS records (A/AAAA), CNAMEs and static DHCP leases, read live from Pi-hole. Add several entries
  at once, edit, delete (also multiple). Everything is **staged first** and written to Pi-hole in **one request** when
  you press *Save*, with a diff to review.
- **DHCP.** Active leases and static leases, a device label per MAC address, and *Make static* to turn a lease into a
  fixed one. Suggests the first free IP outside the DHCP range.
- **PTR records.** Pi-hole (dnsmasq) answers reverse lookups for local DNS records automatically, using the first name
  of an IP. DNSman shows that PTR name everywhere and warns when an IP has several A records.
- **Consistency check.** Finds CNAMEs pointing nowhere, names that are both A record and CNAME, duplicated names with
  and without domain, conflicting static leases. Unambiguous problems come with a fix you can stage with one click.
- **Periodic table naming scheme (optional).** For networks where the last octet is the atomic number
  (`.86` = radon, CNAME `Rn`). The check then also finds missing or misplaced element hosts, typos in element names
  and missing or wrong symbol CNAMEs. English and German element names are both understood.
- **Optional ping scan** to find devices that have no entry yet.
- **Change log** of everything done through DNSman.
- Single admin login (argon2 hashed), CSRF protection, login throttling, strict security headers. The Pi-hole
  password is stored encrypted. No external fonts, scripts or CDNs.

## Screenshots

| | |
|---|---|
| ![IP detail](docs/screenshots/ip-detail.png) | ![DNS tab](docs/screenshots/dns.png) |
| **IP detail**: device, PTR, A records, CNAMEs, DHCP | **DNS**: add several entries at once |
| ![Check](docs/screenshots/check.png) | ![Changes](docs/screenshots/changes.png) |
| **Check**: problems with ready-made fixes | **Changes**: review the diff, then save |
| ![DHCP](docs/screenshots/dhcp.png) | ![Settings](docs/screenshots/settings.png) |
| **DHCP**: leases, static leases, device labels | **Settings** |

The screenshots show the built-in demo data (`python -m scripts.demo`), not a real network.

## Quick start

DNSman runs as a container behind Traefik. You need Docker with the compose plugin and a Pi-hole **v6**.

### 1. Prepare Pi-hole

1. Create an app password: *Settings → Web interface / API → Configure app password*.
2. Allow app passwords to change the configuration, otherwise DNSman can only read:
   ```sh
   sudo pihole-FTL --config webserver.api.app_sudo true
   ```

### 2. Run DNSman

```sh
sudo mkdir -p /opt/dnsman/data && cd /opt/dnsman
sudo chown 1000:1000 data   # the container runs as UID 1000
curl -O https://raw.githubusercontent.com/siliconserver/dnsman/main/docker-compose.yml
curl -o .env https://raw.githubusercontent.com/siliconserver/dnsman/main/.env.example
# edit .env: SECRET_KEY (openssl rand -hex 32), ADMIN_PASSWORD, DNSMAN_DOMAIN, Traefik values
docker compose up -d
```

Open `https://<DNSMAN_DOMAIN>`, log in, enter the Pi-hole URL and app password under **Settings**, press
**Test connection** and **Import from Pi-hole** (domain, DHCP range and router), then check the network in CIDR
notation.

### Update

```sh
docker compose pull && docker compose up -d
```

## Configuration

Secrets and deployment values live in `.env` (see [`.env.example`](.env.example)); it is listed in `.gitignore`.
Everything else is configured in the UI and stored in SQLite in `./data/dnsman.db` next to the compose file (e.g. `/opt/dnsman/data`). Back up that folder.

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | – (required) | At least 32 characters. Signs sessions and encrypts the stored Pi-hole password. |
| `ADMIN_USER` | `admin` | Admin user, created on first start. |
| `ADMIN_PASSWORD` | random | Initial admin password. If empty, a random one is printed to the log once. Change it in the UI. |
| `PIHOLE_URL` / `PIHOLE_PASSWORD` | – | Optional. Seed the Pi-hole connection on the first start; afterwards the UI settings win. |
| `DNSMAN_VERSION` | `latest` | Image tag: `latest`, a version like `0.1.0`, or `edge`. |
| `DNSMAN_DOMAIN` | – | Hostname for the Traefik router. |
| `TRAEFIK_NETWORK` / `TRAEFIK_ENTRYPOINT` / `TRAEFIK_CERTRESOLVER` | – | Traefik network, entrypoint and cert resolver. |
| `COOKIE_SECURE` | `true` | Set to `false` only when accessing DNSman over plain http. |
| `SESSION_HOURS` | `12` | Session lifetime. |

Settings in the UI: Pi-hole URL and app password, TLS verification, domain (appended to bare names), network (CIDR),
DHCP range, router, periodic table scheme.

## How it works

- Pi-hole stays the source of truth for DNS and DHCP. DNSman reads `dns.hosts`, `dns.cnameRecords`, `dhcp.hosts`,
  the DHCP leases and the network table through the v6 REST API.
- Saving staged changes sends one `PATCH /api/config` with the complete new lists, so Pi-hole reloads once. Before
  writing, DNSman re-reads Pi-hole and refuses to save if an entry you wanted to delete is gone or one you wanted to
  add already exists, so concurrent edits in the Pi-hole UI are not overwritten.
- DNSman's own SQLite database holds: settings, the admin user, device labels per IP and per MAC, staged changes,
  ping results and the change log.

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q && ruff check .
python -m scripts.demo   # http://127.0.0.1:8765, admin / demo-password, fake Pi-hole with demo data
```

### Releases

Commits on `main` follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:` …;
squash-merge PRs with such a title).

- Every pull request runs tests, lint and a test build of the image.
- Every merge to `main` pushes `ghcr.io/siliconserver/dnsman:edge` (and `:sha-<commit>`), and
  [release-please](https://github.com/googleapis/release-please) updates a release PR with the next version and
  changelog.
- Merging the release PR creates the tag `vX.Y.Z`, a GitHub release and the images `:X.Y.Z`, `:X.Y` and `:latest`
  for `linux/amd64` and `linux/arm64`.

## License

[MIT](LICENSE)
