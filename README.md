# Data Usage Monitor (`netusage`)

[![Rust](https://img.shields.io/badge/Rust-Native-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Linux](https://img.shields.io/badge/Linux-AF__PACKET%20%2F%20procfs-FCC624?style=for-the-badge&logo=linux&logoColor=black)](#key-features)
[![Storage: SQLite](https://img.shields.io/badge/Storage-SQLite%20WAL-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](#key-features)
[![Hyprland & Wayland](https://img.shields.io/badge/Hyprland-Popup%20Ready-1F2937?style=for-the-badge)](#hyprland-popup-setup)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)

Lightweight, low-latency **Linux** network & usage-pool monitor written in **Rust** (`ratatui` + `rusqlite` + `AF_PACKET`) with a 5-tab TUI, live `2×4` Unicode Braille throughput graphs, and a background `App → Webpage → Exact Domain` collector daemon.

Instead of forcing fixed data caps, `netusage` groups network traffic into **Usage Pools** (such as `All-Access`, `GoWATCH`, `GoSHARE`, `GoPLAY`, or your own custom pools) that count every contributing webpage and domain, with an interactive **Custom Pool Maker** and an optional hidden cap per pool.

---

## Key Features

- **Tiny Native Footprint**: Single stripped Rust binary (`~2 MB`) handling both the `ratatui` TUI and the background `AF_PACKET` + `/proc` collector daemon. Off-thread TUI refreshing and a trigger-maintained SQLite rollup table (`traffic_domain_totals`) keep All-time pool queries in the millisecond range.
- **Usage Pools & Interactive Custom Pool Maker**:
  - Tracks traffic by pool without requiring fixed caps (defaults to **All-time**, with `t` to cycle `All-time / Today / 24h / 7d / 30d`).
  - Displays `%` share of total traffic alongside every contributing webpage/service inside each pool (e.g. `GoWATCH` → `YouTube`, `Twitch`, `Netflix`).
  - **Custom Pool Maker (`n`)**: Create custom pools by choosing a name, network scope (`*` or specific Wi-Fi SSID), multi-selecting from already-observed webpages/domains (with `/` live search), and adding custom domain wildcards (`*.openai.com, github.com`).
  - **Optional Hidden Cap (`e`)**: Keep pools capless by default, or set an optional cap under `Edit` if you want threshold progress and `notify-send` alerts.
- **Collapsible `App → Website/Service → Exact Domain` Tree (`[-]`/`[+]`):**
  - Correlates DNS responses, TLS ClientHello SNI, and `/proc/net` + `/proc/<pid>/fd` sockets to attribute traffic down to exact CDN/host domains (`chrome` → `YouTube` → `rr3---sn-....googlevideo.com`).
- **Pinned Domains (`★`) Watch-List**: Pin any exact domain (`p` in the tree or `a` on Dashboard) for live speed, today's usage, and all-time totals.
- **Per-Network Attribution**: Records Wi-Fi traffic under the active NetworkManager SSID and lets you filter history per network (e.g. phone hotspot vs. home Wi-Fi). If NetworkManager cannot read a Wi-Fi profile's SSID, it is recorded as `Profile: <connection name> (SSID unavailable)`.
- **5-Tab `ratatui` TUI (`netusage`)**:
  1. `[1] Dashboard` — Network & telemetry summary, live `2×4` Braille throughput graph (`v`: Split / ↓ Down / ↑ Up), Usage Pools overview, Pinned Domains (`★`), and Live Traffic Tree / Collector Logs (`L` toggle, `c` compact widget mode).
  2. `[2] Traffic Tree` — Collapsible `App → Webpage → Exact Domain` hierarchy with pin (`p`), pool assignment / quick pool creation (`b`), timeframe cycling (`t`), sort (`s`), and live filter (`/`).
  3. `[3] Usage Pools` — Dual-pane pool manager showing pool totals and share bars on the left, contributing webpages or domain rules (`v`) on the right, plus Custom Pool Maker (`n`) and pool editor (`e`).
  4. `[4] History` — Hourly (`24h`), Daily (`30d`), and Monthly (`12m`) Braille charts & bar tables filterable by All Traffic, Network SSID, Pool, or Pinned Domain (`f`), plus CSV export (`e`).
  5. `[5] Service` — `systemd` collector lifecycle (`S` Start, `T` Stop, `R` Restart, `E` Enable), DNS/SNI capture diagnostics, and auto-tailing `journalctl` logs with vertical scroll and horizontal pan (`h`/`l`/`0`).
- **Hyprland Floating Translucent Popup**: Toggle anywhere via a hotkey in `kitty` or `alacritty`.

---

## Quick Start

Requires the **Rust toolchain** (`cargo` / `rustc`), system **SQLite** (`libsqlite3` + `pkg-config`), and optionally `NetworkManager` (`nmcli`) and `notify-send`.

```bash
git clone https://github.com/Airless-KV/data-usage-monitor.git
cd data-usage-monitor
./install.sh --with-service
```

Launch the 5-tab TUI (or compact floating widget layout):

```bash
netusage
netusage --compact
```

Build or run tests manually:

```bash
cargo test
cargo build --release
```

---

## Common CLI Commands

```bash
# Active SSID, live speed, All-time usage pools, and pinned domains
netusage status

# Usage pools and contributing webpages (all | today | 24h | 7d | 30d)
netusage pools
netusage pools --range today

# Create, update, or delete custom usage pools
netusage pool create Work --domains "*.openai.com,github.com"
netusage pool create Streaming --ssid "HomeWiFi" --domains "*.twitch.tv,vimeo.com"
netusage pool delete Work

# Collapsible App -> Webpage -> Exact Domain tree
netusage tree --range today

# Pin / unpin exact domains and export recorded traffic
netusage pin www.youtube.com --pool GoWATCH
netusage unpin www.youtube.com
netusage export --format csv > usage.csv
netusage export --format json > usage.json

# Run background collector daemon manually
netusage daemon
```

---

## Hyprland Popup Setup

`install.sh` installs the toggle helper to `~/.local/share/netusage/toggle-netusage.sh`. See [packaging/hyprland/hyprland.conf.example](packaging/hyprland/hyprland.conf.example) for floating translucent `windowrulev2` rules and `SUPER + D` keybind setup.

---

## Project Structure

```text
data-usage-monitor/
├── LICENSE                                      # MIT License
├── Cargo.toml                                   # Rust crate manifest
├── Cargo.lock                                   # Locked dependency graph
├── install.sh                                   # Release build, binary & systemd installer
├── README.md                                    # Project documentation
├── packaging/
│   ├── hyprland/
│   │   ├── hyprland.conf.example                # Floating translucent popup window rules & bind
│   │   └── toggle-netusage.sh                   # Hyprland kitty/alacritty toggle helper
│   └── systemd/
│       └── netusage-collector.service           # CAP_NET_RAW background collector unit
└── src/
    ├── main.rs                                  # CLI entrypoint (clap)
    ├── tui.rs                                   # 5-tab ratatui TUI & Custom Pool Maker
    ├── collector.rs                             # AF_PACKET DNS/SNI sniffer & /proc correlator
    ├── store.rs                                 # SQLite WAL store & traffic_domain_totals rollup
    ├── pools.rs                                 # Domain classification, pool model & formatting
    ├── charts.rs                                # 2x4 Unicode Braille graphs & progress bars
    ├── service.rs                               # systemd control, journalctl & /proc sampler
    └── alerts.rs                                # Optional cap/pin notify-send dispatcher
```

---

## License

Licensed under the [MIT License](LICENSE).
