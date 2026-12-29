# Blockmerge

`blockmerge` retrieves configured IP blocklists and merges them into one or more named lists, each written to its own file. All binaries default to `blockmerge.toml`. The daemon can also [serve the lists](#api).

## Lists

Declare the lists to generate, and say for each source which lists it belongs on:

```toml
[output]
lists = ["scanners", "hostile"]   # required; writes scanners.txt and hostile.txt
directory = "output"              # the default; also --output-dir / BLOCKMERGE_OUTPUT_DIR
timestamp_header = true           # the default; false for CIDR-only output

[[blocklists]]
name = "scanner-feed"
url = "https://example.com/scanners.txt"
lists = ["scanners"]

[[blocklists]]
name = "botnet-feed"
url = "https://example.com/botnets.txt"
lists = ["scanners", "hostile"]

[[allowlists]]                    # no lists: applies to every list
name = "own-networks"
net_list = ["198.51.100.0/24", "2001:db8::/32"]
```

- A list name has 1 to 32 of the characters `a-z 0-9 _ -` and starts with a letter.
- Every `[[blocklists]]` source must set `lists`.
- [Allowlists](#allowlists) and [country rules](#geoip-country-blocks) without `lists` apply to every list, including lists you add later.
- Files of lists that you remove or rename are left in place, because something may still be reading them. Delete them yourself.

What a list is used for is up to the program that reads it. With cidrwall, for example, one list can be cut off completely while another may still answer connections from your side:

```toml
[lists]
scanners = "/var/lib/blockmerge/output/scanners.txt"
hostile = "/var/lib/blockmerge/output/hostile.txt"

[zones]
WAN = ["eth0"]

[[xdp.rules]]
list = "hostile"
ingress_zones = ["WAN"]

[[xdp.rules]]
list = "scanners"
ingress_zones = ["WAN"]
connections = "new"
udp = "track"
```

### `lists.json`

Every refresh also writes `lists.json` beside the lists, to describe them:

```json
{
  "version": 1,
  "generated_at": "2026-12-29T12:00:00.123456789+00:00",
  "lists": [
    {
      "name": "scanners",
      "file": "scanners.txt",
      "entries": 120000,
      "changed_at": "2026-12-29T06:00:00.123456789+00:00"
    }
  ]
}
```

Unchanged list files are not rewritten, so use `generated_at` to see whether refreshes still happen.

### Upgrading

Configurations from before named lists are refused. To keep the two files that earlier versions wrote:

| Before | Now |
| --- | --- |
| | `[output]` `lists = ["inbound", "outbound"]` |
| Blocklist with `direction = "inbound"` or without `direction` | `lists = ["inbound"]` |
| `direction = "outbound"` | `lists = ["outbound"]` |
| `direction = "both"` | `lists = ["inbound", "outbound"]` |
| Allowlist or country rule without `direction` | `lists = ["inbound"]`; without `lists` it now applies to every list |
| `--inbound-output`, `--outbound-output` and their environment variables | `--output-dir` / `BLOCKMERGE_OUTPUT_DIR`; files are always named `<name>.txt` |
| Default files `blocklist_output_inbound.txt` and `blocklist_output_outbound.txt` | `output/inbound.txt` and `output/outbound.txt` |
| `blockmerge-offline-generate --output FILE` | `--output-dir DIRECTORY` |

Misspelled settings of sources, country rules and `[output]` are now errors as well. In the state file, `version` is 2 and `last_generation` has a `lists` table. Cached sources and DNS addresses are kept.

## API

The daemon can serve the lists to other machines, and answer questions about them. Both are off by default:

```toml
[api]
lists = ["0.0.0.0:8080", "[::]:8080"]     # only the list files and lists.json
full = ["unix:/run/blockmerge/api.sock"]  # also lookup, sources and health
```

Addresses are `IP:port`, `[IPv6]:port` or `unix:/path`. `[::]` covers IPv6 only, so add `0.0.0.0` for IPv4.

| Request | Served on | Answer |
| --- | --- | --- |
| `/<name>.txt`, `/lists.json` | `lists` and `full` | The generated files. Clients that send `If-Modified-Since` only download a list again when it has changed. |
| `/v1/lookup?ip=192.0.2.5` | `full` | The lists that contain the address, and the sources that do |
| `/v1/sources` | `full` | How the last download of every source went |
| `/v1/health` | `full` | Status 200, or 503 when no lists were written yet or the last refresh failed |

The API is read-only. **It has no login and no encryption:**

- Whoever can change the answers on their way decides what your clients block. Keep `lists` on a private network or behind an HTTPS proxy.
- `full` shows the names and state of your sources, so prefer a Unix socket. Its mode is 0660: the user and group that Blockmerge runs as can use it. The directory must exist.

A lookup explains why an address is blocked, or why it is not:

```console
$ curl --unix-socket /run/blockmerge/api.sock 'http://localhost/v1/lookup?ip=192.0.2.5'
{
  "address": "192.0.2.5",
  "lists": [{ "name": "scanners", "entry": "192.0.2.0/24" }],
  "matches": [
    { "source": "scanner-feed", "type": "blocklist", "entry": "192.0.2.0/24", "lists": ["scanners", "hostile"] },
    { "source": "own-networks", "type": "allowlist", "entry": "192.0.2.0/28", "lists": ["hostile"] }
  ],
  "unavailable": []
}
```

- `lists` comes from the written files. Here the allowlist keeps the address off `hostile`.
- `matches` has the most specific entry of each source, with `dns_name` or `country` where that is the reason.
- `unavailable` names downloaded sources that have no usable cached copy to search. With `[resilience] enabled = false` that is all of them except the country database.
- Lookups read the files from disk, one at a time. With millions of entries one takes about a second. When too many wait, further ones get status 503.

`/v1/health` stays 200 when a single source fails, and names it in `failing_sources`. A refresh that hangs shows as an old `refresh_running_since`.

Each address accepts 64 connections at a time, and a connection lasts at most 10 minutes. Put a web server or proxy in front of the output directory to serve many clients, or for compression.

To build without the API, use `cargo build --release --no-default-features`.

## Containers

Build all container variants locally with Docker Buildx:

```bash
docker buildx bake --load
```

All Bake targets are `linux/amd64`. This command also works on Apple Silicon through Buildx emulation. Build a subset with `docker buildx bake debian --load`, `docker buildx bake alpine --load`, or an individual target such as `docker buildx bake cli-alpine --load`.

The resulting images are:

| Image | Purpose |
| --- | --- |
| `blockmerge:debian` | Scheduled daemon on Debian |
| `blockmerge:alpine` | Scheduled daemon on Alpine |

Container processes run as UID/GID `10001`. On Linux, ensure bind-mounted writable directories belong to that user before starting a container:

```bash
mkdir -p data output
sudo chown -R 10001:10001 data output
```

Run the scheduled daemon, which writes generated lists to the local `output` directory and preserves refresh state in `data`:

```bash
docker run --detach --name blockmerge \
  --volume "$PWD/blockmerge.toml:/app/config/blockmerge.toml:ro" \
  --volume "$PWD/data:/app/data" \
  --volume "$PWD/output:/app/output" \
  blockmerge:debian
```

The daemon is the default command. Supply any `blockmerge` argument to replace `--daemon` and perform a one-shot run; for example:

```bash
docker run --rm \
  --volume "$PWD/blockmerge.toml:/app/config/blockmerge.toml:ro" \
  --volume "$PWD/data:/app/data" \
  --volume "$PWD/output:/app/output" \
  blockmerge:alpine --config /app/config/blockmerge.toml
```

To serve the lists as well, set `[api] lists = ["0.0.0.0:8080"]` and add `--publish 8080:8080`.

## Scheduled daemon

Run `blockmerge --daemon` to refresh blocklists continuously using the required `[schedule]` section. It honors `run_on_startup`, accepts either `interval` or `cron`, retains the configured refresh state/cache between runs, and exits cleanly on Ctrl-C or SIGTERM.

Without `--daemon`, `blockmerge` refreshes the lists once and exits.

Generated files start with a `# Blockmerge updated at ...` UTC timestamp by default; see `timestamp_header` above. Blockmerge compares the generated CIDRs with the existing file, ignoring that header. Unchanged lists are not rewritten, so their timestamp records the last actual change.

### Large-list memory validation

An ignored release-mode test exercises parsing, merging, rendering, and writing 4,228,762 deterministic IPv4 entries. On Linux, it reads its own peak resident memory from `/proc/self/status` and verifies that it remains below 512 MiB:

```bash
cargo test --release \
  source::tests::processes_4_2m_entries_under_512_memory_budget \
  -- --ignored --exact --nocapture
```

The expected maximum resident set size is below the 512 MiB memory budget.

## Offline snapshots

Run `blockmerge-download-raw --output-dir <directory>` to save raw source bodies and write a `manifest.json`. The manifest is a required versioned JSON document whose entries include a relative filename, source URL when applicable, SHA-256 checksum, and download timestamp. `blockmerge-offline-generate` verifies every checksum before parsing the saved bodies with the current `blockmerge.toml` rules.

Legacy array-shaped manifests are unsupported. Regenerate them with `blockmerge-download-raw`.

## Resilient refreshes

Network sources use a last-known-good raw-body cache by default. After a fetch failure, Blockmerge uses a verified cached body only while it is younger than `max_stale_age` and has fewer than `max_consecutive_failures` consecutive failures. The defaults are 24 hours and four failures; override them in `[resilience]` or set `enabled = false` to disable fallback.

Cached HTTP sources automatically use `ETag` and `Last-Modified` validators when provided by the server. An unchanged response reuses the checksum-verified cached body instead of downloading it again. Conditional requests require resilience and are disabled when `enabled = false`; normal-source fallback is disabled as before, while GeoIP retains its independent scheduled snapshot behavior. No per-source opt-in is required.

State and cached bodies use native per-user application directories through `etcetera`. Override them for containers or services with `--state-file` / `BLOCKMERGE_STATE_FILE` and `--cache-dir` / `BLOCKMERGE_CACHE_DIR`; command-line values take precedence over environment variables. In the container, mount the selected paths when refresh state must survive replacement.

## Allowlists

Addresses in an `[[allowlists]]` source are removed from the generated lists, whichever blocklist they came from. Set `lists` to limit one to some lists. A source uses one of `url`, `net_list` or `dns_list`:

```toml
[[allowlists]]
name = "own-networks"
net_list = ["198.51.100.0/24", "2001:db8::/32"]

[[allowlists]]
name = "own-services"
dns_list = ["vpn.example.com", "mail.example.com"]

[dns] # optional, showing the defaults
interval = "5m"
grace_period = "1h"
```

`dns_list` allows the current IPv4 and IPv6 addresses of each name, found with the system resolver. Names are looked up on every refresh. `blockmerge --daemon` also looks them up every `interval`, and when an address changed it rebuilds the lists from cached sources without downloading them. With `[resilience] enabled = false` there is no cache, so a change downloads every source again.

- When a lookup fails, the last known addresses stay allowed, including after a restart. A name that has never resolved allows nothing, and the failure is logged.
- An address that is no longer in the answer stays allowed for `grace_period`, because many services rotate addresses.
- Whoever controls a name controls what it exempts, so list only names you trust. Names behind a CDN share their addresses with unrelated sites, which become exempt too.
- Wildcards cannot be looked up.

## GeoIP country blocks

Configure a supported GeoIP service as an optional source. The database is downloaded no more often than every 24 hours and the last verified snapshot is retained indefinitely while the source remains enabled. Normal blocklist refreshes continue to use that snapshot between GeoIP downloads; allowlists still take precedence over country blocks.

IPLocate is package-owned: Blockmerge selects its supported endpoint, ZIP/CSV format, and `apikey` query parameter.

```toml
[geoip]
name = "geoip"
service = "iplocate"
refresh_interval = "24h"
api_key_env = "IPLOCATE_API_KEY"
# api_key = "optional-inline-fallback"

[[geoip.country_rules]]
country_codes = ["XA", "XB"]
lists = ["scanners"]

[[geoip.country_rules]]           # no lists: applies to every list
country_codes = ["XC"]
```

A rule without `lists` also covers lists you add later. If you then add a list whose addresses are cut off completely, those countries are cut off too, so give the rule `lists` to prevent that. Blockmerge logs where each rule applies when it starts. A country that several rules name is on all of their lists.

Use a custom service when it provides a CSV or ZIP-compressed CSV with network and country-code columns:

```toml
[geoip]
service = "custom"
refresh_interval = "24h"
api_key_env = "CUSTOM_GEOIP_KEY"

[geoip.custom]
download_url = "https://provider.example/ip-to-country.csv.zip"
format = "zip_csv" # or "csv"
network_column = "network"          # defaults to "network"
country_code_column = "country_code" # defaults to "country_code"
api_key_query_parameter = "apikey"   # omit for unauthenticated downloads
```

`refresh_interval` cannot be shorter than 24 hours. If an eligible GeoIP download fails, Blockmerge retains the previous verified snapshot and retries on the next eligible daily attempt. If no snapshot exists yet, it writes outputs from the other configured sources. `blockmerge-download-raw` is an explicit manual snapshot command and downloads GeoIP immediately.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual
licensed as above, without any additional terms or conditions.
