//! CLI entrypoint for `netusage`.

mod alerts;
mod charts;
mod collector;
mod pools;
mod service;
mod store;
mod tui;

use std::io::IsTerminal;
use std::process::ExitCode;

use chrono::{Local, TimeZone};
use clap::{Parser, Subcommand};

use crate::collector::NetworkCollector;
use crate::pools::{format_bytes, format_speed, local_midnight, parse_size_to_bytes};
use crate::service::read_live_stats;
use crate::store::{now_unix, UsageStore};
use crate::tui::{run_tui, TreeRowKind, TuiApp};

#[derive(Parser, Debug)]
#[command(
    name = "netusage",
    version,
    about = "btop++-inspired Rust TUI network & usage pool monitor with App->Webpage->Domain tree"
)]
struct Cli {
    /// Override SQLite DB path
    #[arg(long, global = true)]
    db: Option<String>,

    /// Override live stats JSON path
    #[arg(long, global = true)]
    stats: Option<String>,

    /// Start in compact floating widget layout (ideal for small Hyprland popups)
    #[arg(long, alias = "widget", global = true)]
    compact: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the background collector daemon
    Daemon {
        /// Disable raw DNS/SNI packet capture
        #[arg(long)]
        no_sniffer: bool,
    },
    /// Show active SSID, usage pools, and pinned domains
    Status,
    /// Show usage pools and contributing webpages
    Pools {
        #[arg(long, default_value = "all", value_parser = ["all", "today", "24h", "7d", "30d"])]
        range: String,
        /// Include disabled pools
        #[arg(long)]
        all: bool,
    },
    /// Create or delete custom usage pools
    Pool {
        #[command(subcommand)]
        action: PoolAction,
    },
    /// Print the App -> Webpage -> Exact Domain tree
    Tree {
        #[arg(long, default_value = "today", value_parser = ["today", "24h", "7d", "30d", "all", "cycle"])]
        range: String,
    },
    /// Pin an exact domain to the Dashboard
    Pin {
        /// Exact domain (e.g. www.youtube.com)
        domain: String,
        /// Optional friendly label
        #[arg(long, default_value = "")]
        label: String,
        /// Optional usage pool (e.g. GoWATCH)
        #[arg(long = "pool", alias = "bucket", default_value = "")]
        pool: String,
    },
    /// Unpin a domain
    Unpin { domain: String },
    /// Export recorded traffic as CSV or JSON
    Export {
        #[arg(long, default_value = "csv", value_parser = ["csv", "json"])]
        format: String,
    },
}

#[derive(Subcommand, Debug)]
enum PoolAction {
    /// Create or update a custom usage pool
    Create {
        /// Pool name (e.g. Work, AI, Streaming)
        name: String,
        /// Network SSID scope (default: *)
        #[arg(long, default_value = "*")]
        ssid: String,
        /// Comma-separated domains/wildcards (e.g. *.openai.com,github.com)
        #[arg(long, default_value = "")]
        domains: String,
        /// Optional hidden data cap (e.g. 10GB)
        #[arg(long, default_value = "")]
        cap: String,
    },
    /// Delete a custom usage pool
    Delete { name: String },
}

fn range_to_start_ts(range: &str, now_ts: i64) -> i64 {
    match range {
        "today" => {
            let dt = Local.timestamp_opt(now_ts, 0).single().unwrap_or_else(Local::now);
            local_midnight(dt.date_naive())
        }
        "24h" => now_ts - 86400,
        "7d" => now_ts - 7 * 86400,
        "30d" => now_ts - 30 * 86400,
        _ => 0,
    }
}

fn cmd_status(db: Option<&str>, stats: Option<&str>) -> Result<ExitCode, String> {
    let store = UsageStore::new(db)?;
    let live = read_live_stats(stats);
    let now = now_unix();
    let today_start = range_to_start_ts("today", now);
    let (rx_t, tx_t) = store.get_totals(today_start, Some(now + 60), None)?;

    let ssid = live
        .as_ref()
        .map(|l| if l.primary_ssid.is_empty() { "disconnected" } else { &l.primary_ssid })
        .unwrap_or("disconnected");
    let iface = live
        .as_ref()
        .map(|l| if l.primary_iface.is_empty() { "-" } else { &l.primary_iface })
        .unwrap_or("-");
    println!("SSID      : {ssid} ({iface})");
    if let Some(ref l) = live {
        if !l.stale {
            println!("Live      : ↓ {}  ↑ {}", format_speed(l.rx_bps), format_speed(l.tx_bps));
        } else {
            println!("Live      : collector not running");
        }
    } else {
        println!("Live      : collector not running");
    }
    println!(
        "Today     : {} (↓ {}  ↑ {})",
        format_bytes((rx_t + tx_t) as f64),
        format_bytes(rx_t as f64),
        format_bytes(tx_t as f64)
    );

    println!("\nUsage Pools (All-time):");
    for s in store.get_pool_summaries(0, None, false)? {
        let top_sites: Vec<&str> = s.services.iter().take(3).map(|x| x.service.as_str()).collect();
        let sites_note = if top_sites.is_empty() {
            String::new()
        } else {
            format!("  [{}]", top_sites.join(", "))
        };
        if s.has_cap {
            println!(
                "  - {:<12} {} / {} ({:.1}% cap){sites_note}",
                s.name,
                format_bytes(s.effective_used as f64),
                format_bytes(s.quota_bytes as f64),
                s.cap_pct
            );
        } else {
            println!(
                "  - {:<12} {:>9} ({:4.1}% share, {} sites){sites_note}",
                s.name,
                format_bytes(s.total_bytes as f64),
                s.share_pct,
                s.site_count
            );
        }
    }

    let live_doms = live.as_ref().map(|l| &l.live_domains);
    let pinned = store.get_pinned_stats(today_start, 0, Some(now + 60), live_doms)?;
    if !pinned.is_empty() {
        println!("\nPinned Domains ★:");
        for p in pinned {
            println!(
                "  ★ {:<32} [{}]  Today: {}  App: {}",
                p.domain,
                p.bucket,
                format_bytes(p.today_bytes as f64),
                p.apps
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_pools(db: Option<&str>, range: &str, include_disabled: bool) -> Result<ExitCode, String> {
    let store = UsageStore::new(db)?;
    let now = now_unix();
    let start_ts = range_to_start_ts(range, now);
    let end_ts = if start_ts == 0 { None } else { Some(now + 60) };
    let summaries = store.get_pool_summaries(start_ts, end_ts, include_disabled)?;
    if summaries.is_empty() {
        println!("No usage pools configured.");
        return Ok(ExitCode::SUCCESS);
    }
    println!("Usage Pools [{range}]:");
    for s in summaries {
        let status = if s.enabled { "" } else { " [OFF]" };
        let cap_txt = if s.has_cap {
            format!("  Cap: {} ({:.1}%)", format_bytes(s.quota_bytes as f64), s.cap_pct)
        } else {
            String::new()
        };
        println!(
            "  {}{status} (SSID:{}) — {} ({:.1}% share, ↓{} ↑{}){cap_txt}",
            s.name,
            s.ssid,
            format_bytes(s.total_bytes as f64),
            s.share_pct,
            format_bytes(s.rx_bytes as f64),
            format_bytes(s.tx_bytes as f64)
        );
        for svc in s.services.iter().take(8) {
            println!("      ├─ {:<24} {:>9}", svc.service, format_bytes(svc.total_bytes as f64));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_tree(db: Option<&str>, stats: Option<&str>, range: &str) -> Result<ExitCode, String> {
    let mut app = TuiApp::new(db, stats, false)?;
    let now = now_unix();
    let start_ts = range_to_start_ts(range, now);
    let end_ts = if start_ts == 0 { None } else { Some(now + 60) };
    app.tree_data = app.store.get_tree_data(start_ts, end_ts, None)?;
    let rows = app.flatten_tree_rows();
    if rows.is_empty() {
        println!("No traffic recorded for this range yet.");
        return Ok(ExitCode::SUCCESS);
    }
    for r in rows {
        let star = if r.pinned { "★ " } else { "" };
        let btag = if !r.bucket.is_empty() && r.kind != TreeRowKind::App {
            format!(" [{}]", r.bucket)
        } else {
            String::new()
        };
        let left = format!("{}{}{}{}", r.prefix, star, r.label, btag);
        println!(
            "{:<58} ↓{:>9}  ↑{:>9}  Σ{:>9}",
            left,
            format_bytes(r.rx_bytes as f64),
            format_bytes(r.tx_bytes as f64),
            format_bytes(r.total_bytes as f64)
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run() -> Result<ExitCode, String> {
    let cli = Cli::parse();
    let db = cli.db.as_deref();
    let stats = cli.stats.as_deref();

    match cli.command {
        Some(Commands::Daemon { no_sniffer }) => {
            let mut collector = NetworkCollector::new(db, stats, !no_sniffer)?;
            collector.run_forever();
            Ok(ExitCode::SUCCESS)
        }
        Some(Commands::Status) => cmd_status(db, stats),
        Some(Commands::Pools { range, all }) => cmd_pools(db, &range, all),
        Some(Commands::Pool { action }) => {
            let store = UsageStore::new(db)?;
            match action {
                PoolAction::Create {
                    name,
                    ssid,
                    domains,
                    cap,
                } => {
                    let patterns: Vec<String> = domains
                        .split(',')
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                        .collect();
                    let cap_opt = if cap.trim().is_empty() {
                        None
                    } else {
                        Some(parse_size_to_bytes(&cap)?)
                    };
                    let pool = store.create_or_update_custom_pool(&name, &ssid, &patterns, cap_opt, true)?;
                    println!(
                        "Saved pool '{}' (SSID:{}, {} rule(s) added)",
                        pool.name,
                        pool.ssid,
                        patterns.len()
                    );
                    Ok(ExitCode::SUCCESS)
                }
                PoolAction::Delete { name } => {
                    let removed = store.delete_pool(&name)?;
                    if removed {
                        println!("Deleted pool '{name}'");
                        Ok(ExitCode::SUCCESS)
                    } else {
                        println!("Could not delete pool: {name}");
                        Ok(ExitCode::FAILURE)
                    }
                }
            }
        }
        Some(Commands::Tree { range }) => cmd_tree(db, stats, &range),
        Some(Commands::Pin {
            domain,
            label,
            pool,
        }) => {
            let store = UsageStore::new(db)?;
            store.pin_domain(&domain, &label, &pool, 0)?;
            println!("Pinned ★ {}", domain.trim().to_ascii_lowercase());
            Ok(ExitCode::SUCCESS)
        }
        Some(Commands::Unpin { domain }) => {
            let store = UsageStore::new(db)?;
            let removed = store.unpin_domain(&domain)?;
            if removed {
                println!("Unpinned {domain}");
                Ok(ExitCode::SUCCESS)
            } else {
                println!("Domain not pinned: {domain}");
                Ok(ExitCode::FAILURE)
            }
        }
        Some(Commands::Export { format }) => {
            let store = UsageStore::new(db)?;
            let out = store.export_traffic(&format, 0, None)?;
            print!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        None => {
            if !std::io::stdout().is_terminal() {
                println!("netusage: stdout is not a TTY. Run with --help for CLI subcommands.");
                return Ok(ExitCode::SUCCESS);
            }
            run_tui(db, stats, cli.compact)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("netusage error: {err}");
            ExitCode::FAILURE
        }
    }
}
