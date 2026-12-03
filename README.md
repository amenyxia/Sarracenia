<div align="center">

<h1><img src="icon.svg" height="44" align="absmiddle" alt="Sarracenia">&nbsp; Sarracenia</h1>

[![MIT License](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Go Version](https://img.shields.io/github/go-mod/go-version/amenyxia/Sarracenia)](https://golang.org)
[![GitHub release (latest by date)](https://img.shields.io/github/v/release/amenyxia/Sarracenia)](https://github.com/amenyxia/Sarracenia/releases/latest)
[![Docker Image](https://img.shields.io/badge/ghcr.io-amenyxia/sarracenia-blue?logo=docker)](https://github.com/amenyxia/Sarracenia/pkgs/container/sarracenia)
[![Repo size](https://img.shields.io/github/repo-size/amenyxia/Sarracenia)](https://github.com/amenyxia/Sarracenia)

[![Sarracenia Test / Build / Release](https://github.com/amenyxia/Sarracenia/actions/workflows/go.yml/badge.svg)](https://github.com/amenyxia/Sarracenia/actions/workflows/go.yml)
[![CodeQL](https://github.com/amenyxia/Sarracenia/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/amenyxia/Sarracenia/actions/workflows/github-code-scanning/codeql)

</div>

A high-performance, configurable anti-scraper tarpit server written in Go.

Sarracenia is meant to serve as a defensive countermeasure against web scrapers by serving generated, endless, and
good-enough web content to be believable. It's primary goal is to trap scrapers and keep them away from your actual
web content, or as a more strict enforcer for those who don't listen to robots.txt.

Sarracenia is made to use a very low amount of resources while remaining performant, and uses SQLite databases to hold
data when it's not being used. This allows Sarracenia to have functionality like multiple markov models, each trained
on hundreds of MB of text data or even larger, while keeping its memory footprint in the double digits at most.

Please note that Sarracenia is currently feature complete, as I have added everything that I wanted to.

If you want new features, or encountered a bug that needs fixing, please open a github issue or a pull request.
Contributions are welcome!

---

### Core Libraries

* **`pkg/markov`**: A persistent Markov chain library supporting streaming generation, database-backed storage, and
  advanced sampling techniques.
    * [Documentation](./pkg/markov/README.md)
* **`pkg/templating`**: A dynamic HTML generation engine capable of producing complex, randomized DOM structures and
  executing logic-heavy templates.
    * [Documentation](./pkg/templating/README.md)

---

## Installation

### 1. From Release (Recommended)

1. Download the latest binary for your OS from
   the [Releases Page](https://github.com/amenyxia/Sarracenia/releases/latest).
2. Download `example.zip` from the same release.
3. Extract `example.zip` into your working folder alongside the binary:
   ```
   /your/app/dir/
   ├── sarracenia              # The binary
   ├── config.json             # From example.zip
   └── data/                   # From example.zip (includes built dashboard)
   ```
4. Run the binary:
    * Linux/macOS: `./sarracenia`
    * Windows: `.\sarracenia.exe`

### 2. Docker

A pre-built image is available on the GitHub Container Registry.

```yaml
services:
  sarracenia:
    image: ghcr.io/amenyxia/sarracenia:latest
    container_name: sarracenia
    restart: unless-stopped
    ports:
      - "7277:7277" # Tarpit Server
      - "7278:7278" # Dashboard & API
    volumes:
      - ./data:/app/data
```

### 3. From Source

**Prerequisites:** Go 1.24+, Node.js 22+ (for building the example dashboard)

```sh
git clone https://github.com/amenyxia/Sarracenia.git
cd Sarracenia
npm --prefix dashboard ci && npm --prefix dashboard run build
go build -o example/sarracenia ./cmd/main
cd example && ./sarracenia
```

#### Upgrading an Existing Installation

Sarracenia tracks schema versions independently for `config.json` (via top-level `config_version`, treating
unversioned configs as `0`) and each SQLite database (via SQLite's built-in `PRAGMA user_version`). On startup,
Sarracenia automatically applies any pending config and database migrations in order, logs each change, and writes a
`config.json.bak` backup whenever `config.json` is updated.

---

## Testing

```sh
# Run all tests
go test ./...

# Run a specific package
go test ./pkg/markov/
go test ./cmd/main/

# Run a single test by name
go test ./cmd/main/ -run TestGetClientIP
```

---

## Initial Setup

1. **Access the Dashboard**:
   By default, the dashboard runs on port `:7278`. Open a browser and navigate to `http://localhost:7278`.
    * Note: The port for the dashboard does not implement rate-limiting. If you are not behind a service to circumvent
      that such as Cloudflare, do not expose the API to the internet.

2. **Get the Master API Key**:
   On first launch, the server creates the master key automatically at startup. It gets the master key from one of two
   sources.
    * If the `sarr-master-key` environment variable is set, that value becomes the master key.
    * Otherwise, a key is generated and logged at warn level:
      `level=WARN msg="No API keys existed, generated master API key:" key=sarr_...`
    * You can then use this key to access the dashboard.

---

## Configuration

Configuration is managed via `config.json` (versioned by top-level `config_version`). By default Sarracenia loads
`./config.json`, which can be overridden via the `-config <path>` flag or the `SARR_CONFIG_PATH` environment variable
(precedence: `-config` flag > `SARR_CONFIG_PATH` > `./config.json`).

### Server Configuration (`server_config`)

| Key                     | Description                                                                                       | Default                                                            |
|:------------------------|:--------------------------------------------------------------------------------------------------|:-------------------------------------------------------------------|
| `server_addr`           | Tarpit server listener address.                                                                   | `:7277`                                                            |
| `api_addr`              | API/Dashboard server listener address.                                                            | `:7278`                                                            |
| `log_level`             | Logging verbosity (`debug`, `info`, `warn`, `error`).                                             | `info`                                                             |
| `trusted_proxies`       | List of CIDRs or IPs to trust for `CF-Connecting-IP`, `X-Real-IP`, and `X-Forwarded-For` headers. | `[]`                                                               |
| `data_dir`              | Base directory for data files.                                                                    | `./data`                                                           |
| `markov_database_path`  | Path to the Markov chain database.                                                                | `./data/sarracenia_markov.db?_journal_mode=WAL&_busy_timeout=5000` |
| `auth_database_path`    | Path to the Auth, Whitelist, and Blacklist database.                                              | `./data/sarracenia_auth.db?_journal_mode=WAL&_busy_timeout=5000`   |
| `stats_database_path`  | Path to the Statistics database.                                                                   | `./data/sarracenia_stats.db?_journal_mode=WAL&_busy_timeout=5000`  |
| `dashboard_path`       | Path to the dashboard directory. Serves statically if `index.html` exists; otherwise parses `*.gohtml`. | `./data/dashboard/`                                                |
| `blacklist_status_code` | HTTP status code returned immediately to blacklisted clients (`100`–`599`).                       | `404`                                                              |
| `enabled_templates`    | List of templates enabled for random selection.                                                    | `["page.tmpl.html"]`                                               |

### Tarpit Configuration (`tarpit_config`)

Controls the behavior of the tarpit response mechanism.

| Key                      | Description                                                          | Default                                                                                                                                                                                                                                     |
|:-------------------------|:---------------------------------------------------------------------|:--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `enable_drip_feed`       | If true, responses are sent in slow chunks to hold connections open. | `false`                                                                                                                                                                                                                                     |
| `min_initial_delay_ms`   | Minimum delay before sending the first byte.                         | `0`                                                                                                                                                                                                                                         |
| `max_initial_delay_ms`   | Maximum delay before sending the first byte.                         | `15000`                                                                                                                                                                                                                                     |
| `min_drip_feed_delay_ms` | Minimum delay between subsequent chunks.                             | `500`                                                                                                                                                                                                                                       |
| `max_drip_feed_delay_ms` | Maximum delay between subsequent chunks.                             | `1000`                                                                                                                                                                                                                                      |
| `min_drip_feed_chunks`   | Minimum total chunks to split the response into.                     | `1`                                                                                                                                                                                                                                         |
| `max_drip_feed_chunks`   | Maximum total chunks to split the response into.                     | `20`                                                                                                                                                                                                                                        |
| `headers`                | HTTP headers that the tarpit replies to each request with.           | `{"Cache-Control":"no-store, no-cache","Pragma":"no-cache","Expires":"0","Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';","Content-Type":"text/html; charset=utf-8",}` |

### Statistics Configuration (`stats_config`)

| Key                      | Description                                                                                                 | Default |
|:-------------------------|:------------------------------------------------------------------------------------------------------------|:--------|
| `sync_interval_sec`      | Frequency of flushing modified stats from memory to disk. Also flushed on shutdown/restart.                 | `30`    |
| `forget_threshold`       | Minimum hits required to retain an IP or user-agent record past `forget_delay_hours`. `0` disables.         | `10`    |
| `forget_delay_hours`     | Time without activity before a record below `forget_threshold` is pruned.                                   | `24`    |
| `max_unique_ips`         | Keeps at most this many distinct IPs; oldest by `last_seen` are dropped on each sync. `0` disables.         | `10000` |
| `max_user_agent_bytes`   | Truncates user-agent strings to this many bytes. `0` disables.                                              | `512`   |
| `max_unique_user_agents` | Keeps at most this many distinct user agents; oldest by `last_seen` are dropped on each sync. `0` disables. | `1000`  |

### Log Configuration (`logs_config`)

| Key                     | Description                                                               | Default               |
|:------------------------|:--------------------------------------------------------------------------|:----------------------|
| `filename`              | File to write the log to; rotated backups are kept in the same directory. | `./logs`              |
| `max_size`              | Maximum log file size in megabytes before rotation. `0` means 100.        | `500`                 |
| `max_age`               | Days to retain rotated log files. `0` retains them all.                   | `28`                  |
| `max_backups`           | Number of rotated log files to retain. `0` retains them all.              | `3`                   |
| `local_time`            | Use local time in backup timestamps.                                      | `true`                |
| `compression`           | Backup compression: `none`, `gzip`, or `zstd`.                            | `gzip`                |
| `rotation_interval`     | Maximum duration between rotations, in hours. `0` disables time rotation. | `24`                  |
| `rotate_at_minutes`     | Minutes within the hour (e.g. `[0, 30]`) at which to rotate.              | `[]`                  |
| `rotate_at`             | Clock times (e.g. `["00:00", "12:00"]`) at which to rotate.               | `[]`                  |
| `backup_time_format`    | Time layout used in backup file names.                                    | `2006-01-02-15-04-05` |
| `append_time_after_ext` | Place the timestamp after the file extension.                             | `true`                |
| `file_mode`             | File mode for new log files (decimal; `420` = `0644`). `0` means `0640`.  | `420` (0644)          |

### Template Configuration (`template_config`)

| Key                          | Description                                                                             | Default         |
|:-----------------------------|:----------------------------------------------------------------------------------------|:----------------|
| `markov_enabled`             | Controls whether `markov` functions use the generator. Falls back to `random` if false. | `true`          |
| `markov_separator`           | Separator used by the markov tokenizer.                                                 | `""`            |
| `markov_eoc`                 | End-of-chain marker used by the markov tokenizer.                                       | `""`            |
| `markov_split_regex`         | Regex for splitting tokens in the markov tokenizer.                                     | `""`            |
| `markov_eoc_regex`           | Regex for detecting EOC tokens.                                                         | `""`            |
| `markov_separator_exc_regex` | Regex for tokens that should not have a separator prefix.                               | `""`            |
| `markov_eoc_exc_regex`       | Regex for tokens that should not have an EOC suffix.                                    | `""`            |
| `path_whitelist`             | URL paths considered safe; excluded from random link generation.                        | `[]`            |
| `min_subpaths`               | Minimum number of segments in generated URL paths.                                      | `1`             |
| `max_subpaths`               | Maximum number of segments in generated URL paths.                                      | `5`             |
| `max_json_depth`             | Hard limit on recursion depth for `randomJSON`.                                         | `8`             |
| `max_nest_divs`              | Hard limit on recursion depth for `nestDivs`.                                           | `50`            |
| `max_table_rows`             | Maximum rows for `randomComplexTable`.                                                  | `100`           |
| `max_table_cols`             | Maximum columns for `randomComplexTable`.                                               | `50`            |
| `max_form_fields`            | Maximum fields for `randomForm`.                                                        | `75`            |
| `max_style_rules`            | Maximum complex CSS rules for `randomStyleBlock`.                                       | `200`           |
| `max_css_vars`               | Maximum interdependent CSS variables for `randomCSSVars`.                               | `100`           |
| `max_svg_elements`           | Complexity limit for `randomSVG`.                                                       | `7`             |
| `max_js_content_size`        | Maximum content size (bytes) for `jsInteractiveContent`.                                | `1048576` (1MB) |
| `max_js_waste_cycles`        | Maximum waste loop iterations for `jsInteractiveContent`.                               | `1,000,000`     |

### Threat Configuration (`threat_config`)

Configures the heuristic threat assessment system.

| Key                  | Description                                     | Default |
|:---------------------|:------------------------------------------------|:--------|
| `base_threat`        | Initial score for any request.                  | `0`     |
| `ip_hit_factor`      | Score added per IP hit.                         | `1.0`   |
| `ua_hit_factor`      | Score added per User Agent hit.                 | `0.5`   |
| `ip_hit_rate_factor` | Multiplier for IP hit rate (hits/min).          | `10.0`  |
| `ua_hit_rate_factor` | Multiplier for UA hit rate (hits/min).          | `5.0`   |
| `max_threat`         | Maximum possible threat score.                         | `1000`  |
| `fallback_level`     | Default threat stage index if no threshold is met.     | `0`     |

**Threat Stages (`stages`):**
`stages` is an ordered, variable-length array of stage objects (indexed `0, 1, ...`). On each request, Sarracenia
evaluates every enabled stage and selects the highest stage whose `threshold` is reached. If the matched stage has
`auto_blacklist_ip` or `auto_blacklist_ua` enabled, the offending IP address or User-Agent is immediately added to the
blacklist and the request is short-circuited with `blacklist_status_code`.

| Field               | Description                                                                   | Default |
|:--------------------|:------------------------------------------------------------------------------|:--------|
| `enabled`           | Whether this stage is active during evaluation.                               | `false` |
| `threshold`         | Minimum threat score required to trigger this stage.                          | `0`     |
| `auto_blacklist_ip` | Automatically add the client's IP to the blacklist when this stage triggers.  | `false` |
| `auto_blacklist_ua` | Automatically add the client's User-Agent to the blacklist on trigger.        | `false` |

---

## Fail2Ban Integration

Sarracenia emits structured `WARN` log lines whenever a blacklisted client is blocked or a client is auto-blacklisted
by a threat stage. Example Fail2Ban filter and jail definitions are provided in [`example/fail2ban/`](./example/fail2ban/):

* `example/fail2ban/filter.d/sarracenia.conf` — matches Sarracenia blacklist and auto-blacklist log events.
* `example/fail2ban/jail.d/sarracenia.local` — sample jail pointing at Sarracenia's log file.

Copy both files into `/etc/fail2ban/`, adjust `logpath` and `port` in `sarracenia.local` to match your setup, and
reload Fail2Ban.

---

## API Reference

**Note:** The API is designed for internal use by the dashboard. It does not implement rate limiting. Do not expose the
API port directly to the public internet.

All endpoints require the `sarr-auth` header containing a valid API key.

### Authentication (`/api/auth`)

| Method   | Endpoint              | Scope         | Description                                        |
|:---------|:----------------------|:--------------|:---------------------------------------------------|
| `GET`    | `/api/auth/me`        | *Any*         | Validates current session.                         |
| `GET`    | `/api/auth/keys`      | `auth:manage` | Lists API keys.                                    |
| `POST`   | `/api/auth/keys`      | `auth:manage` | Creates a new key.               |
| `DELETE` | `/api/auth/keys/{id}` | `auth:manage` | Deletes a key.                                     |

### Markov Models (`/api/markov`)

**Do note:** Only one model can be trained at a time. Simultaneous training jobs will result in database
lock errors.

| Method   | Endpoint                             | Scope          | Description                       |
|:---------|:-------------------------------------|:---------------|:----------------------------------|
| `GET`    | `/api/markov/models`                 | `markov:read`  | Lists available models.           |
| `POST`   | `/api/markov/models`                 | `markov:write` | Creates a new model.              |
| `DELETE` | `/api/markov/models/{name}`          | `markov:write` | Deletes a model.                  |
| `POST`   | `/api/markov/models/{name}/train`    | `markov:write` | Trains a model (Text/Plain body). |
| `POST`   | `/api/markov/models/{name}/prune`    | `markov:write` | Prunes model data.                |
| `GET`    | `/api/markov/models/{name}/export`   | `markov:read`  | Exports model as JSON.            |
| `POST`   | `/api/markov/models/{name}/generate` | `markov:read`  | Generates text.                   |
| `POST`   | `/api/markov/import`                 | `markov:write` | Imports a model from JSON.        |
| `POST`   | `/api/markov/vocabulary/prune`       | `markov:write` | Global vocabulary pruning.        |
| `GET`    | `/api/markov/training/status`        | `markov:read`  | Checks training status.           |

### Server Control (`/api/server`)

| Method | Endpoint               | Scope            | Description          |
|:-------|:-----------------------|:-----------------|:---------------------|
| `GET`  | `/api/health`          | *None*           | Health check.        |
| `GET`  | `/api/server/version`  | `stats:read`     | Server version info. |
| `GET`  | `/api/server/config`   | `server:config`  | Get current config.  |
| `PUT`  | `/api/server/config`   | `server:config`  | Update config.       |
| `POST` | `/api/server/restart`  | `server:control` | Restart server.      |
| `POST` | `/api/server/shutdown` | `server:control` | Shutdown server.     |

### Statistics (`/api/stats`)

| Method   | Endpoint                     | Scope            | Description                                                                                                             |
|:---------|:-----------------------------|:-----------------|:------------------------------------------------------------------------------------------------------------------------|
| `GET`    | `/api/stats/summary`         | `stats:read`     | Global request summary and active client counts (supports `?active_within=<sec>`, default `600`).                       |
| `GET`    | `/api/stats/top_ips`         | `stats:read`     | IP stats list (supports `sort`, `dir`, `q`, `active_within`, `limit`, `offset`; returns total count in `X-Total-Count`). |
| `GET`    | `/api/stats/top_user_agents` | `stats:read`     | User Agent stats list (supports `sort`, `dir`, `q`, `active_within`, `limit`, `offset`; returns `X-Total-Count`).       |
| `DELETE` | `/api/stats/all`             | `server:control` | **Reset all statistics.**                                                                                               |

### Templates (`/api/templates`)

| Method   | Endpoint                 | Scope             | Description                 |
|:---------|:-------------------------|:------------------|:----------------------------|
| `GET`    | `/api/templates`         | `templates:read`  | List all templates.         |
| `GET`    | `/api/templates/{name}`  | `templates:read`  | Get template content.       |
| `PUT`    | `/api/templates/{name}`  | `templates:write` | Create/Update template.     |
| `DELETE` | `/api/templates/{name}`  | `templates:write` | Delete template.            |
| `POST`   | `/api/templates/refresh` | `templates:write` | Reload templates from disk. |
| `POST`   | `/api/templates/test`    | `templates:read`  | Test template syntax.       |
| `GET`    | `/api/templates/preview` | `templates:read`  | Render template preview.    |

### Access Lists (`/api/whitelist`, `/api/blacklist`)

Both Whitelist and Blacklist share the `access:read` and `access:write` scopes. Whitelisted clients bypass the tarpit
with a standard `404`; blacklisted clients are cut off immediately before stats recording or tarpit generation using
`server_config.blacklist_status_code` (default `404`).

| Method   | Endpoint                   | Scope          | Description                       |
|:---------|:---------------------------|:---------------|:----------------------------------|
| `GET`    | `/api/whitelist/ip`        | `access:read`  | List whitelisted IPs.             |
| `POST`   | `/api/whitelist/ip`        | `access:write` | Add IP to whitelist.              |
| `DELETE` | `/api/whitelist/ip`        | `access:write` | Remove IP from whitelist.         |
| `GET`    | `/api/whitelist/useragent` | `access:read`  | List whitelisted User Agents.     |
| `POST`   | `/api/whitelist/useragent` | `access:write` | Add User Agent to whitelist.      |
| `DELETE` | `/api/whitelist/useragent` | `access:write` | Remove User Agent from whitelist. |
| `GET`    | `/api/blacklist/ip`        | `access:read`  | List blacklisted IPs.             |
| `POST`   | `/api/blacklist/ip`        | `access:write` | Add IP to blacklist.              |
| `DELETE` | `/api/blacklist/ip`        | `access:write` | Remove IP from blacklist.         |
| `GET`    | `/api/blacklist/useragent` | `access:read`  | List blacklisted User Agents.     |
| `POST`   | `/api/blacklist/useragent` | `access:write` | Add User Agent to blacklist.      |
| `DELETE` | `/api/blacklist/useragent` | `access:write` | Remove User Agent from blacklist. |

---



A special thank you to [Nepenthes](https://zadzmo.org/code/nepenthes/) for the inspiration.

This project is *technically* a fork from the initial version of
[Chunchunmaru](https://github.com/BrandenStoberReal/Chunchunmaru), which I majorly contributed to before the fork there
was made. This is the reason for the similarities in functions for template generation and other project structure.
However, I started from scratch and wrote Sarracenia from the ground up to fit my original vision for the project.

Gemini CLI was used to make the dashboard, as I am not an experienced frontend/html programmer, nor do I plan on being
one. If anyone would like to make their own, improved version, I would be glad to accept it as a replacement.
