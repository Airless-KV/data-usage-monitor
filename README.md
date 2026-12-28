# Data Usage Monitor (`netusage`)

Native **Rust (`ratatui` + `rusqlite` + `AF_PACKET`)** network & usage-pool monitor for **Linux / Hyprland**, styled after `btop++` and `touchscreen-deadzone-filter` (`tdf`).

## Features
- **Usage Pools & Custom Pool Maker (`All-Access`, `GoWATCH`, `GoSHARE`, `GoPLAY`, + custom pools):**
  - Tracks network usage by pool without forcing fixed data caps (defaults to **All-time**, press `t` to cycle `All-time / Today / 24h / 7d / 30d`).
  - Shows `%` share of total traffic and every contributing webpage/service inside each pool (e.g. `GoWATCH` → `YouTube`, `Twitch`, `Netflix`).
  - Interactive **Custom Pool Maker** (`n` in `[3] Usage Pools` or `b` in `[2] Traffic Tree`): name a pool, pick network scope (`*` or a specific Wi-Fi SSID), multi-select from already-observed webpages/domains (with `/` live search), and add custom wildcard rules (`*.openai.com, github.com`).
  - Optional data cap remains hidden under `Edit (e)` unless you explicitly set one.
- **Collapsible `App → Website/Service → Exact Domain` Tree (`[-]`/`[+]`):** Expand any app (`chrome`, `firefox`, `discord`) to see which websites it's using (`YouTube`, `Facebook`), and expand further to inspect exact CDN/host domains (`rr3---sn-....googlevideo.com`, `static.xx.fbcdn.net`).
- **Pinned Domains (`★`) Section:** Pin any exact domain (`p` in the tree or `a` on Dashboard) to keep a live watch on its download/upload speed, today's usage, and all-time total.
- **Fast & Low-Overhead Rust Engine:**
  - Single native binary for both the `ratatui` TUI and the `AF_PACKET` DNS/TLS SNI + `/proc` socket collector daemon.
  - Off-thread background TUI refreshes keep navigation, scrolling, and tab switches instant, backed by a trigger-maintained SQLite rollup table (`traffic_domain_totals`) for millisecond All-time pool queries.
- **Per-Network Usage:** Records Wi-Fi traffic under the active NetworkManager SSID and exposes historical network filters (e.g. phone hotspot vs. home Wi-Fi). Dashboard daily and all-time totals are combined across networks; no network is assumed to be metered or unlimited.
- **Hyprland Floating Translucent Popup:** Toggle anywhere via a hotkey in `kitty` or `alacritty`.

Use `f` in History to cycle through all recorded networks, including networks no longer active. If NetworkManager cannot read a Wi-Fi profile's SSID, the collector identifies it as `Profile: <connection name> (SSID unavailable)`. Existing stored usage keeps its original label because it cannot be reliably reattributed after collection.

## Requirements
- **Rust toolchain** (`cargo` / `rustc` via [rustup](https://rustup.rs) or `pacman -S rust`)
- **System SQLite** (`sqlite` / `libsqlite3` + `pkg-config`)
- Optional: `NetworkManager` (`nmcli`) for Wi-Fi SSID tracking, `libnotify` (`notify-send`) for optional cap/pin alerts

## Quick Start

```bash
# Build release binary and install `netusage` + Hyprland toggle script
./install.sh

# Recommended: also install & start the background App->Domain collector service (uses CAP_NET_RAW, no root UI needed)
./install.sh --with-service

# Launch TUI
netusage
```

To build or test manually:
```bash
cargo test
cargo build --release
```

## CLI Commands
- `netusage [--compact]` — Open the 5-tab interactive TUI (`[1] Dashboard`, `[2] Traffic Tree`, `[3] Usage Pools`, `[4] History`, `[5] Service`)
- `netusage status` — Quick summary of active SSID, live speed, usage pools, and pinned domains
- `netusage pools [--range all|today|24h|7d|30d] [--all]` — Show usage pools and contributing webpages
- `netusage pool create <name> [--ssid '*'] [--domains a.com,*.b.com] [--cap 10GB]` — Create/update a custom usage pool
- `netusage pool delete <name>` — Delete a custom usage pool
- `netusage tree [--range today|24h|7d|30d|all]` — Print the collapsible App → Webpage → Exact Domain tree
- `netusage pin <domain> [--pool GoWATCH]` — Pin an exact domain
- `netusage unpin <domain>` — Unpin a domain
- `netusage export --format csv|json` — Export recorded usage
- `netusage daemon [--no-sniffer]` — Run the background collector daemon

## Key TUI Shortcuts
- `1`–`5` / `Tab` / `Shift+Tab` — Switch tabs (`?` opens full Keyboard Reference, `q` quits)
- Dashboard `[1]`: `w` switch focus, `v` graph mode (Split / Down / Up), `L` toggle Tree/Logs, `c` compact widget mode
- Traffic Tree `[2]`: `Enter`/`Space` expand/collapse, `p` pin domain, `b` assign to pool (or create new pool), `t` timeframe, `/` filter
- Usage Pools `[3]`: `n` Custom Pool Maker, `e` edit pool / optional hidden cap, `v` toggle Webpages vs. Rules, `t` timeframe, `Space` enable/disable, `+` add rule, `x` delete
- History `[4]`: `m` Hourly/Daily/Monthly, `f` filter by Network/Pool/Pin, `e` export CSV
- Service `[5]`: `S`/`T`/`R`/`E` Start/Stop/Restart/Enable systemd collector, `h`/`l`/`0` pan logs horizontally

## Hyprland Popup Setup
See [packaging/hyprland/hyprland.conf.example](packaging/hyprland/hyprland.conf.example) for floating translucent `windowrulev2` and `SUPER + D` hotkey setup.
