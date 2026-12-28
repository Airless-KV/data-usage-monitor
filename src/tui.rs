//! Zero-lag `ratatui` + `crossterm` TUI with 5 tabs, Unicode Braille throughput charts,
//! Usage Pools, interactive Custom Pool Maker, and off-thread SQLite/systemd refreshing.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{Local, TimeZone};
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
    MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::charts::{render_bar, render_braille_area, render_braille_split};
use crate::pools::{format_bytes, format_speed, local_midnight, parse_size_to_bytes, DomainRule, DEFAULT_POOL};
use crate::service::{
    control_service, get_service_logs, get_service_status, read_live_stats, DaemonProcStats,
    LiveStats, ProcResourceSampler, ServiceStatus,
};
use crate::store::{
    build_all_pool_rules_index, expand_tilde, now_unix, AppEntry, PinnedStat, PoolRuleView,
    PoolSummary, SeenSsid, UsageStore,
};

const TABS: &[(usize, &str, &str)] = &[
    (1, "Dashboard", "Dash"),
    (2, "Traffic Tree", "Tree"),
    (3, "Usage Pools", "Pools"),
    (4, "History", "Hist"),
    (5, "Service", "Svc"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeRowKind {
    App,
    Service,
    Domain,
}

#[derive(Debug, Clone)]
pub struct FlatTreeRow {
    pub kind: TreeRowKind,
    pub key: String,
    pub label: String,
    pub prefix: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub live_bps: f64,
    pub bucket: String,
    pub pinned: bool,
    pub domain: String,
    pub service: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryFilter {
    All,
    Ssid(String),
    Pool(String),
    Domain(String),
}

#[derive(Debug, Clone)]
struct RefreshSnapshot {
    service_status: Option<ServiceStatus>,
    pool_summaries: Vec<PoolSummary>,
    today_rx: u64,
    today_tx: u64,
    all_rx: u64,
    all_tx: u64,
    pinned_rows: Vec<PinnedStat>,
    tree_data: Option<Vec<AppEntry>>,
    seen_ssids: Option<Vec<SeenSsid>>,
    domain_rules: Vec<DomainRule>,
    pool_rules_index: BTreeMap<String, Vec<PoolRuleView>>,
    history_series: Option<Vec<(String, u64, u64)>>,
    logs: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
enum InputPurpose {
    PinDomain,
    TreeFilter,
    AddRulePattern { pool_name: String },
    AddRuleService { pool_name: String, pattern: String },
    MakerName { initial_patterns: Vec<String> },
    MakerCustomSsid { pool_name: String, initial_patterns: Vec<String> },
    MakerExtraDomains { pool_name: String, ssid: String, patterns: Vec<String> },
    EditPoolExtraDomains { pool_name: String, ssid: String, enabled: bool },
    EditPoolCustomSsid { pool_name: String },
    EditPoolOptionalCap { pool_name: String },
}

#[derive(Debug, Clone)]
enum ChoicePurpose {
    AssignTreeDomain { domain: String, service: String, pool_names: Vec<String> },
    MakerPickSsid { pool_name: String, initial_patterns: Vec<String>, values: Vec<String> },
    EditPoolMenu { pool_name: String },
    EditPoolPickSsid { pool_name: String, values: Vec<String> },
}

#[derive(Debug, Clone)]
enum MultiSelectPurpose {
    MakerPickDomains { pool_name: String, ssid: String },
    EditPoolAddDomains { pool_name: String, ssid: String, enabled: bool, existing: HashSet<String> },
}

#[derive(Debug, Clone)]
enum ModalState {
    Help {
        scroll: usize,
    },
    Input {
        title: String,
        prompt: String,
        value: String,
        purpose: InputPurpose,
    },
    Choice {
        title: String,
        options: Vec<String>,
        cursor: usize,
        purpose: ChoicePurpose,
    },
    MultiSelect {
        title: String,
        items: Vec<(String, String)>, // (value, display)
        selected: HashSet<String>,
        filter: String,
        filtering: bool,
        cursor: usize,
        scroll: usize,
        purpose: MultiSelectPurpose,
    },
}

#[derive(Default)]
struct LayoutHitboxes {
    tab_boxes: Vec<(usize, Rect)>,
    dash_pinned: Option<Rect>,
    dash_right: Option<Rect>,
    tree_list: Option<Rect>,
    pools_left: Option<Rect>,
    pools_right: Option<Rect>,
}

pub struct TuiApp {
    pub store: UsageStore,
    pub stats_path: Option<String>,
    pub compact: bool,
    pub active_tab: usize,

    pub live_stats: Option<LiveStats>,
    pub service_status: ServiceStatus,
    pub proc_sampler: ProcResourceSampler,
    pub daemon_proc: DaemonProcStats,
    pub logs: Vec<String>,

    pub today_rx: u64,
    pub today_tx: u64,
    pub all_rx: u64,
    pub all_tx: u64,
    pub pool_summaries: Vec<PoolSummary>,
    pub pinned_rows: Vec<PinnedStat>,
    pub tree_data: Vec<AppEntry>,
    pub seen_ssids: Vec<SeenSsid>,
    pub domain_rules: Vec<DomainRule>,
    pub pool_rules_index: BTreeMap<String, Vec<PoolRuleView>>,
    pub history_series: Vec<(String, u64, u64)>,

    // Dashboard state
    pub dash_focus: &'static str, // "pinned" | "tree" | "logs"
    pub dash_pin_cursor: usize,
    pub dash_pin_scroll: usize,
    pub dash_right_mode: &'static str, // "tree" | "logs"
    pub dash_tree_scroll: usize,
    pub dash_graph_mode: &'static str, // "split" | "down" | "up"
    pub dash_log_scroll: usize,
    pub dash_log_hscroll: usize,
    pub dash_log_follow: bool,
    pub dash_log_vis: usize,

    // Tab 2: Traffic Tree state
    pub tree_timeframe: &'static str, // "today" | "24h" | "7d" | "30d" | "all"
    pub tree_sort: &'static str,      // "total" | "name"
    pub tree_filter: String,
    pub tree_collapsed: HashSet<String>,
    pub tree_cursor: usize,
    pub tree_scroll: usize,

    // Tab 3: Usage Pools state
    pub pool_timeframe: &'static str,  // "all" | "today" | "24h" | "7d" | "30d"
    pub pool_focus: &'static str,      // "pools" | "details"
    pub pool_right_mode: &'static str, // "sites" | "rules"
    pub pool_cursor: usize,
    pub pool_scroll: usize,
    pub detail_cursor: usize,
    pub detail_scroll: usize,
    pub rule_cursor: usize,
    pub rule_scroll: usize,

    // Tab 4: History state
    pub hist_granularity: &'static str, // "hourly" | "daily" | "monthly"
    pub hist_filter: HistoryFilter,
    pub hist_scroll: usize,

    // Tab 5: Service state
    pub svc_log_scroll: usize,
    pub svc_log_hscroll: usize,
    pub svc_log_follow: bool,
    pub svc_log_vis: usize,

    // Modal, toast, refresh tracking
    modal: Option<ModalState>,
    toast_msg: String,
    toast_is_err: bool,
    toast_until: Instant,

    last_live_refresh: Instant,
    last_db_refresh: Instant,
    last_svc_refresh: Option<Instant>,
    last_ssid_refresh: Option<Instant>,
    last_log_refresh: Option<Instant>,

    bg_tx: Sender<RefreshSnapshot>,
    bg_rx: Receiver<RefreshSnapshot>,
    bg_busy: Arc<Mutex<bool>>,
    hitboxes: LayoutHitboxes,
}

impl TuiApp {
    pub fn new(db_path: Option<&str>, stats_path: Option<&str>, compact: bool) -> Result<Self, String> {
        let store = UsageStore::new(db_path)?;
        let (bg_tx, bg_rx) = mpsc::channel();
        let past = Instant::now() - Duration::from_secs(60);
        let mut app = Self {
            store,
            stats_path: stats_path.map(|s| s.to_string()),
            compact,
            active_tab: 1,
            live_stats: None,
            service_status: ServiceStatus::default(),
            proc_sampler: ProcResourceSampler::default(),
            daemon_proc: DaemonProcStats::default(),
            logs: Vec::new(),
            today_rx: 0,
            today_tx: 0,
            all_rx: 0,
            all_tx: 0,
            pool_summaries: Vec::new(),
            pinned_rows: Vec::new(),
            tree_data: Vec::new(),
            seen_ssids: Vec::new(),
            domain_rules: Vec::new(),
            pool_rules_index: BTreeMap::new(),
            history_series: Vec::new(),
            dash_focus: "pinned",
            dash_pin_cursor: 0,
            dash_pin_scroll: 0,
            dash_right_mode: "tree",
            dash_tree_scroll: 0,
            dash_graph_mode: "split",
            dash_log_scroll: 0,
            dash_log_hscroll: 0,
            dash_log_follow: true,
            dash_log_vis: 8,
            tree_timeframe: "today",
            tree_sort: "total",
            tree_filter: String::new(),
            tree_collapsed: HashSet::new(),
            tree_cursor: 0,
            tree_scroll: 0,
            pool_timeframe: "all",
            pool_focus: "pools",
            pool_right_mode: "sites",
            pool_cursor: 0,
            pool_scroll: 0,
            detail_cursor: 0,
            detail_scroll: 0,
            rule_cursor: 0,
            rule_scroll: 0,
            hist_granularity: "hourly",
            hist_filter: HistoryFilter::All,
            hist_scroll: 0,
            svc_log_scroll: 0,
            svc_log_hscroll: 0,
            svc_log_follow: true,
            svc_log_vis: 8,
            modal: None,
            toast_msg: String::new(),
            toast_is_err: false,
            toast_until: past,
            last_live_refresh: past,
            last_db_refresh: past,
            last_svc_refresh: None,
            last_ssid_refresh: None,
            last_log_refresh: None,
            bg_tx,
            bg_rx,
            bg_busy: Arc::new(Mutex::new(false)),
            hitboxes: LayoutHitboxes::default(),
        };
        app.refresh_live();
        Ok(app)
    }

    pub fn set_toast(&mut self, msg: impl Into<String>, is_err: bool) {
        self.toast_msg = msg.into();
        self.toast_is_err = is_err;
        self.toast_until = Instant::now() + Duration::from_secs(4);
    }

    pub fn active_ssid(&self) -> String {
        if let Some(ref ls) = self.live_stats {
            if !ls.stale && !ls.primary_ssid.is_empty() {
                return ls.primary_ssid.clone();
            }
        }
        "disconnected".to_string()
    }

    pub fn refresh_live(&mut self) {
        self.live_stats = read_live_stats(self.stats_path.as_deref());
        let pid = self
            .service_status
            .pid
            .or_else(|| self.live_stats.as_ref().and_then(|l| l.pid));
        self.daemon_proc = self.proc_sampler.sample(pid);
        self.last_live_refresh = Instant::now();
    }

    fn window_bounds(timeframe: &str, now_ts: i64) -> (i64, Option<i64>) {
        let now_dt = Local.timestamp_opt(now_ts, 0).single().unwrap_or_else(Local::now);
        let today_start = local_midnight(now_dt.date_naive());
        match timeframe {
            "all" | "cycle" => (0, None),
            "24h" => (now_ts - 86400, Some(now_ts + 60)),
            "7d" => (now_ts - 7 * 86400, Some(now_ts + 60)),
            "30d" => (now_ts - 30 * 86400, Some(now_ts + 60)),
            _ => (today_start, Some(now_ts + 60)),
        }
    }

    pub fn history_filter_options(&self) -> Vec<(String, HistoryFilter)> {
        let mut opts = vec![("All Traffic".to_string(), HistoryFilter::All)];
        let active_net = self.active_ssid();
        let mut names = Vec::new();
        if active_net != "disconnected" {
            names.push(active_net.clone());
        }
        for row in &self.seen_ssids {
            let s = row.ssid.trim();
            if !s.is_empty() && s != "disconnected" && !names.iter().any(|x| x == s) {
                names.push(s.to_string());
            }
        }
        for n in names {
            let tag = if n == active_net { " (active)" } else { "" };
            opts.push((format!("Network: {n}{tag}"), HistoryFilter::Ssid(n)));
        }
        for p in &self.pool_summaries {
            opts.push((format!("Pool: {}", p.name), HistoryFilter::Pool(p.name.clone())));
        }
        for pin in &self.pinned_rows {
            opts.push((format!("Pin: {}", pin.domain), HistoryFilter::Domain(pin.domain.clone())));
        }
        opts
    }

    /// Spawns a non-overlapping background thread to refresh SQLite / systemd data with 0ms UI stall.
    pub fn kick_bg_refresh(&mut self, include_logs: bool, force: bool) {
        {
            let mut busy = self.bg_busy.lock().unwrap();
            if *busy {
                return;
            }
            *busy = true;
        }

        let now_inst = Instant::now();
        let need_svc = force
            || self.last_svc_refresh.map(|t| t.elapsed() >= Duration::from_secs(5)).unwrap_or(true);
        let need_ssids = force
            || self.seen_ssids.is_empty()
            || self.active_tab == 4
            || self.last_ssid_refresh.map(|t| t.elapsed() >= Duration::from_secs(30)).unwrap_or(true);
        let need_tree = force || self.active_tab == 1 || self.active_tab == 2 || self.tree_data.is_empty();
        let need_hist = force || self.active_tab == 4;
        let want_logs = include_logs
            || self.active_tab == 5
            || (self.active_tab == 1 && self.dash_right_mode == "logs");
        let need_logs = want_logs
            && (force
                || include_logs
                || self.last_log_refresh.map(|t| t.elapsed() >= Duration::from_secs(3)).unwrap_or(true));

        if need_svc {
            self.last_svc_refresh = Some(now_inst);
        }
        if need_ssids {
            self.last_ssid_refresh = Some(now_inst);
        }
        if need_logs {
            self.last_log_refresh = Some(now_inst);
        }
        self.last_db_refresh = now_inst;

        let store = self.store.clone();
        let pool_tf = self.pool_timeframe;
        let tree_tf = self.tree_timeframe;
        let hist_gran = self.hist_granularity;
        let hist_filter = self.hist_filter.clone();
        let live_domains = self.live_stats.as_ref().map(|l| l.live_domains.clone());
        let tx = self.bg_tx.clone();
        let busy_arc = Arc::clone(&self.bg_busy);

        thread::Builder::new()
            .name("netusage-tui-bg".to_string())
            .spawn(move || {
                let ts = now_unix();
                let service_status = if need_svc { Some(get_service_status()) } else { None };

                let (p_start, p_end) = Self::window_bounds(pool_tf, ts);
                let pool_summaries = store
                    .get_pool_summaries(p_start, p_end, true)
                    .unwrap_or_default();

                let (today_start, today_end) = Self::window_bounds("today", ts);
                let (today_rx, today_tx) = store.get_totals(today_start, today_end, None).unwrap_or((0, 0));
                let (all_rx, all_tx) = if pool_tf == "all" && pool_summaries.iter().all(|s| s.ssid == "*") {
                    let rx: u64 = pool_summaries.iter().filter(|s| s.enabled).map(|s| s.rx_bytes).sum();
                    let tx: u64 = pool_summaries.iter().filter(|s| s.enabled).map(|s| s.tx_bytes).sum();
                    (rx, tx)
                } else {
                    store.get_totals(0, None, None).unwrap_or((0, 0))
                };

                let pinned_rows = store
                    .get_pinned_stats(today_start, 0, Some(ts + 60), live_domains.as_ref())
                    .unwrap_or_default();

                let tree_data = if need_tree {
                    let (t_start, t_end) = Self::window_bounds(tree_tf, ts);
                    Some(store.get_tree_data(t_start, t_end, None).unwrap_or_default())
                } else {
                    None
                };

                let seen_ssids = if need_ssids {
                    Some(store.list_seen_ssids().unwrap_or_default())
                } else {
                    None
                };

                let domain_rules = store.list_domain_rules().unwrap_or_default();
                let pool_names: Vec<String> = pool_summaries.iter().map(|s| s.name.clone()).collect();
                let pool_rules_index = build_all_pool_rules_index(&pool_names, &domain_rules);

                let history_series = if need_hist {
                    let pts = match hist_gran {
                        "hourly" => 24,
                        "daily" => 30,
                        _ => 12,
                    };
                    let (f_ssid, f_pool, f_dom) = match &hist_filter {
                        HistoryFilter::All => (None, None, None),
                        HistoryFilter::Ssid(s) => (Some(s.as_str()), None, None),
                        HistoryFilter::Pool(p) => (None, Some(p.as_str()), None),
                        HistoryFilter::Domain(d) => (None, None, Some(d.as_str())),
                    };
                    Some(
                        store
                            .get_history_series(hist_gran, pts, f_ssid, f_pool, None, f_dom, Some(ts))
                            .unwrap_or_default(),
                    )
                } else {
                    None
                };

                let logs = if need_logs {
                    Some(get_service_logs(100))
                } else {
                    None
                };

                let snap = RefreshSnapshot {
                    service_status,
                    pool_summaries,
                    today_rx,
                    today_tx,
                    all_rx,
                    all_tx,
                    pinned_rows,
                    tree_data,
                    seen_ssids,
                    domain_rules,
                    pool_rules_index,
                    history_series,
                    logs,
                };
                let _ = tx.send(snap);
                *busy_arc.lock().unwrap() = false;
            })
            .ok();
    }

    pub fn poll_bg_snapshots(&mut self) {
        while let Ok(snap) = self.bg_rx.try_recv() {
            if let Some(st) = snap.service_status {
                self.service_status = st;
            }
            self.pool_summaries = snap.pool_summaries;
            self.today_rx = snap.today_rx;
            self.today_tx = snap.today_tx;
            self.all_rx = snap.all_rx;
            self.all_tx = snap.all_tx;
            self.pinned_rows = snap.pinned_rows;
            if let Some(tree) = snap.tree_data {
                self.tree_data = tree;
            }
            if let Some(ssids) = snap.seen_ssids {
                self.seen_ssids = ssids;
            }
            self.domain_rules = snap.domain_rules;
            self.pool_rules_index = snap.pool_rules_index;
            if let Some(hist) = snap.history_series {
                self.history_series = hist;
            }
            if let Some(logs) = snap.logs {
                self.logs = logs;
            }
            self.clamp_all_cursors();
        }
    }

    fn clamp_all_cursors(&mut self) {
        if self.pinned_rows.is_empty() {
            self.dash_pin_cursor = 0;
            self.dash_pin_scroll = 0;
        } else {
            self.dash_pin_cursor = self.dash_pin_cursor.min(self.pinned_rows.len() - 1);
        }
        if self.pool_summaries.is_empty() {
            self.pool_cursor = 0;
            self.pool_scroll = 0;
        } else {
            self.pool_cursor = self.pool_cursor.min(self.pool_summaries.len() - 1);
        }
    }

    fn selected_pool_name(&self) -> String {
        self.pool_summaries
            .get(self.pool_cursor)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| DEFAULT_POOL.to_string())
    }

    fn selected_pool_rules(&self) -> &[PoolRuleView] {
        let key = self.selected_pool_name().to_ascii_lowercase();
        self.pool_rules_index.get(&key).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn flatten_tree_rows(&self) -> Vec<FlatTreeRow> {
        let q = self.tree_filter.trim().to_ascii_lowercase();
        let mut apps = self.tree_data.clone();
        if self.tree_sort == "name" {
            apps.sort_by(|a, b| a.app.to_ascii_lowercase().cmp(&b.app.to_ascii_lowercase()));
        } else {
            apps.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.app.cmp(&b.app)));
        }
        let live_doms = self.live_stats.as_ref().map(|l| &l.live_domains);
        let mut rows = Vec::new();

        for app_node in apps {
            let mut svcs = app_node.services;
            if self.tree_sort == "name" {
                svcs.sort_by(|a, b| a.service.to_ascii_lowercase().cmp(&b.service.to_ascii_lowercase()));
            } else {
                svcs.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.service.cmp(&b.service)));
            }

            let matched_svcs = if q.is_empty() || app_node.app.to_ascii_lowercase().contains(&q) {
                svcs
            } else {
                let mut m = Vec::new();
                for mut svc in svcs {
                    if svc.service.to_ascii_lowercase().contains(&q)
                        || svc.bucket.to_ascii_lowercase().contains(&q)
                    {
                        m.push(svc);
                    } else {
                        svc.domains.retain(|d| d.domain.to_ascii_lowercase().contains(&q));
                        if !svc.domains.is_empty() {
                            m.push(svc);
                        }
                    }
                }
                if m.is_empty() {
                    continue;
                }
                m
            };

            let app_key = format!("app:{}", app_node.app);
            let app_collapsed = q.is_empty() && self.tree_collapsed.contains(&app_key);
            let app_live: f64 = matched_svcs
                .iter()
                .flat_map(|s| s.domains.iter())
                .map(|d| {
                    live_doms
                        .and_then(|m| m.get(&d.domain))
                        .map(|ld| ld.rx_bps + ld.tx_bps)
                        .unwrap_or(0.0)
                })
                .sum();

            rows.push(FlatTreeRow {
                kind: TreeRowKind::App,
                key: app_key,
                label: app_node.app.clone(),
                prefix: if app_collapsed { "[+]-" } else { "[-]-" }.to_string(),
                rx_bytes: app_node.rx_bytes,
                tx_bytes: app_node.tx_bytes,
                total_bytes: app_node.total_bytes,
                live_bps: app_live,
                bucket: String::new(),
                pinned: false,
                domain: String::new(),
                service: String::new(),
            });
            if app_collapsed {
                continue;
            }

            let n_svcs = matched_svcs.len();
            for (s_idx, mut svc) in matched_svcs.into_iter().enumerate() {
                let is_last_svc = s_idx + 1 == n_svcs;
                let svc_key = format!("svc:{}:{}", app_node.app, svc.service);
                let svc_collapsed = q.is_empty() && self.tree_collapsed.contains(&svc_key);
                let svc_branch = if is_last_svc { " └─" } else { " ├─" };
                let svc_live: f64 = svc
                    .domains
                    .iter()
                    .map(|d| {
                        live_doms
                            .and_then(|m| m.get(&d.domain))
                            .map(|ld| ld.rx_bps + ld.tx_bps)
                            .unwrap_or(0.0)
                    })
                    .sum();
                let first_dom = svc.domains.first().map(|d| d.domain.clone()).unwrap_or_default();

                rows.push(FlatTreeRow {
                    kind: TreeRowKind::Service,
                    key: svc_key,
                    label: svc.service.clone(),
                    prefix: format!("{svc_branch}{}", if svc_collapsed { "[+]-" } else { "[-]-" }),
                    rx_bytes: svc.rx_bytes,
                    tx_bytes: svc.tx_bytes,
                    total_bytes: svc.total_bytes,
                    live_bps: svc_live,
                    bucket: svc.bucket.clone(),
                    pinned: false,
                    domain: first_dom,
                    service: svc.service.clone(),
                });
                if svc_collapsed {
                    continue;
                }

                if self.tree_sort == "name" {
                    svc.domains
                        .sort_by(|a, b| a.domain.to_ascii_lowercase().cmp(&b.domain.to_ascii_lowercase()));
                } else {
                    svc.domains
                        .sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.domain.cmp(&b.domain)));
                }
                let cont = if is_last_svc { "    " } else { " │  " };
                let n_doms = svc.domains.len();
                for (d_idx, dom) in svc.domains.into_iter().enumerate() {
                    let d_branch = if d_idx + 1 == n_doms { "└─ " } else { "├─ " };
                    let d_live = live_doms
                        .and_then(|m| m.get(&dom.domain))
                        .map(|ld| ld.rx_bps + ld.tx_bps)
                        .unwrap_or(0.0);
                    rows.push(FlatTreeRow {
                        kind: TreeRowKind::Domain,
                        key: format!("dom:{}:{}:{}", app_node.app, svc.service, dom.domain),
                        label: dom.domain.clone(),
                        prefix: format!("{cont}{d_branch}"),
                        rx_bytes: dom.rx_bytes,
                        tx_bytes: dom.tx_bytes,
                        total_bytes: dom.total_bytes,
                        live_bps: d_live,
                        bucket: dom.bucket,
                        pinned: dom.pinned,
                        domain: dom.domain,
                        service: svc.service.clone(),
                    });
                }
            }
        }
        rows
    }

    // --- Modal launchers ---

    fn open_custom_pool_maker(&mut self, initial_patterns: Vec<String>) {
        self.modal = Some(ModalState::Input {
            title: "Custom Pool Maker — Step 1/3".to_string(),
            prompt: "Pool name (e.g. Work, AI, Streaming, Downloads):".to_string(),
            value: String::new(),
            purpose: InputPurpose::MakerName { initial_patterns },
        });
    }

    fn open_ssid_picker_for_maker(&mut self, pool_name: String, initial_patterns: Vec<String>) {
        let (labels, values) = self.build_ssid_choices();
        self.modal = Some(ModalState::Choice {
            title: format!("Network Scope for {pool_name}"),
            options: labels,
            cursor: 0,
            purpose: ChoicePurpose::MakerPickSsid {
                pool_name,
                initial_patterns,
                values,
            },
        });
    }

    fn open_domain_multiselect_for_maker(&mut self, pool_name: String, ssid: String, initial_patterns: Vec<String>) {
        let seen = self.store.list_seen_services_and_domains(200).unwrap_or_default();
        if seen.is_empty() {
            self.modal = Some(ModalState::Input {
                title: format!("Custom Domains for {pool_name}"),
                prompt: "Domains/wildcards (comma-separated, e.g. *.openai.com, github.com) or Enter to skip:".to_string(),
                value: initial_patterns.join(", "),
                purpose: InputPurpose::MakerExtraDomains {
                    pool_name,
                    ssid,
                    patterns: Vec::new(),
                },
            });
            return;
        }
        let items: Vec<(String, String)> = seen
            .into_iter()
            .map(|r| {
                let lbl = format!(
                    "{}  ({} · {} · [{}])",
                    r.domain,
                    r.service,
                    format_bytes(r.total_bytes as f64),
                    r.pool
                );
                (r.domain, lbl)
            })
            .collect();
        let pre: HashSet<String> = initial_patterns.into_iter().collect();
        self.modal = Some(ModalState::MultiSelect {
            title: format!("Pick Webpages for {pool_name}"),
            items,
            selected: pre,
            filter: String::new(),
            filtering: false,
            cursor: 0,
            scroll: 0,
            purpose: MultiSelectPurpose::MakerPickDomains { pool_name, ssid },
        });
    }

    fn build_ssid_choices(&self) -> (Vec<String>, Vec<String>) {
        let mut labels = vec!["* (All networks)".to_string()];
        let mut values = vec!["*".to_string()];
        let active = self.active_ssid();
        if active != "disconnected" {
            labels.push(format!("{active} (active)"));
            values.push(active.clone());
        }
        for row in &self.seen_ssids {
            let s = row.ssid.trim();
            if !s.is_empty() && s != "disconnected" && !values.iter().any(|x| x == s) {
                labels.push(s.to_string());
                values.push(s.to_string());
            }
        }
        labels.push("Type custom SSID...".to_string());
        values.push("__custom__".to_string());
        (labels, values)
    }

    // --- Event Handling ---

    fn handle_key(&mut self, code: KeyCode, modifiers: KeyModifiers) -> bool {
        if self.modal.is_some() {
            self.handle_modal_key(code, modifiers);
            return false;
        }

        if matches!(code, KeyCode::Char('q') | KeyCode::Char('Q'))
            || (code == KeyCode::Char('c') && modifiers.contains(KeyModifiers::CONTROL))
        {
            return true;
        }

        match code {
            KeyCode::Char('?') => {
                self.modal = Some(ModalState::Help { scroll: 0 });
                return false;
            }
            KeyCode::Char('1') => {
                self.switch_tab(1);
                return false;
            }
            KeyCode::Char('2') => {
                self.switch_tab(2);
                return false;
            }
            KeyCode::Char('3') => {
                self.switch_tab(3);
                return false;
            }
            KeyCode::Char('4') => {
                self.switch_tab(4);
                return false;
            }
            KeyCode::Char('5') => {
                self.switch_tab(5);
                return false;
            }
            KeyCode::Tab => {
                self.switch_tab((self.active_tab % 5) + 1);
                return false;
            }
            KeyCode::BackTab => {
                self.switch_tab(((self.active_tab + 3) % 5) + 1);
                return false;
            }
            KeyCode::Char('r') => {
                self.refresh_live();
                self.kick_bg_refresh(true, true);
                self.set_toast("Refreshing...", false);
                return false;
            }
            KeyCode::Esc => {
                if self.active_tab == 2 && !self.tree_filter.is_empty() {
                    self.tree_filter.clear();
                    self.tree_cursor = 0;
                    self.tree_scroll = 0;
                    self.set_toast("Cleared tree filter.", false);
                }
                return false;
            }
            _ => {}
        }

        match self.active_tab {
            1 => self.handle_dashboard_key(code),
            2 => self.handle_tree_key(code),
            3 => self.handle_pools_key(code),
            4 => self.handle_history_key(code),
            5 => self.handle_service_key(code),
            _ => {}
        }
        false
    }

    fn switch_tab(&mut self, tab: usize) {
        self.active_tab = tab.clamp(1, 5);
        let inc_logs = self.active_tab == 5 || (self.active_tab == 1 && self.dash_right_mode == "logs");
        self.kick_bg_refresh(inc_logs, false);
    }

    fn scroll_delta(code: KeyCode, page: isize) -> Option<isize> {
        match code {
            KeyCode::Up | KeyCode::Char('k') => Some(-1),
            KeyCode::Down | KeyCode::Char('j') => Some(1),
            KeyCode::PageUp => Some(-page),
            KeyCode::PageDown => Some(page),
            KeyCode::Home => Some(-1_000_000),
            KeyCode::End => Some(1_000_000),
            _ => None,
        }
    }

    fn update_log_scroll(scroll: &mut usize, follow: &mut bool, delta: isize, total: usize, vis: usize) {
        if total <= vis || vis == 0 {
            *scroll = 0;
            *follow = true;
            return;
        }
        let max_off = total - vis;
        let cur = if *follow { max_off } else { (*scroll).min(max_off) };
        let nxt = (cur as isize + delta).clamp(0, max_off as isize) as usize;
        *scroll = nxt;
        *follow = nxt >= max_off;
    }

    fn handle_dashboard_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char('w') | KeyCode::Char('W') => {
                let right = if self.dash_right_mode == "logs" { "logs" } else { "tree" };
                self.dash_focus = if self.dash_focus == "pinned" { right } else { "pinned" };
            }
            KeyCode::Char('L') => {
                self.dash_right_mode = if self.dash_right_mode == "tree" { "logs" } else { "tree" };
                if self.dash_focus != "pinned" {
                    self.dash_focus = self.dash_right_mode;
                }
                self.kick_bg_refresh(self.dash_right_mode == "logs", false);
            }
            KeyCode::Char('v') | KeyCode::Char('V') => {
                self.dash_graph_mode = match self.dash_graph_mode {
                    "split" => "down",
                    "down" => "up",
                    _ => "split",
                };
                self.set_toast(format!("Graph mode: {}", self.dash_graph_mode), false);
            }
            KeyCode::Char('c') | KeyCode::Char('C') => {
                self.compact = !self.compact;
                self.set_toast(
                    format!("Compact widget mode: {}", if self.compact { "ON" } else { "OFF" }),
                    false,
                );
            }
            KeyCode::Char('h') | KeyCode::Char('H') | KeyCode::Char('<') if self.dash_focus == "logs" => {
                self.dash_log_hscroll = self.dash_log_hscroll.saturating_sub(4);
            }
            KeyCode::Char('l') | KeyCode::Char('>') if self.dash_focus == "logs" => {
                self.dash_log_hscroll = self.dash_log_hscroll.saturating_add(4);
            }
            KeyCode::Char('0') if self.dash_focus == "logs" => {
                self.dash_log_hscroll = 0;
            }
            KeyCode::Char('a') => {
                self.modal = Some(ModalState::Input {
                    title: "Pin Exact Domain".to_string(),
                    prompt: "Enter domain to pin (e.g. www.youtube.com):".to_string(),
                    value: String::new(),
                    purpose: InputPurpose::PinDomain,
                });
            }
            KeyCode::Char('p') if !self.pinned_rows.is_empty() => {
                let target = self.pinned_rows[self.dash_pin_cursor].domain.clone();
                if self.store.unpin_domain(&target).unwrap_or(false) {
                    self.kick_bg_refresh(false, true);
                    self.set_toast(format!("Unpinned {target}"), false);
                }
            }
            other => {
                if let Some(delta) = Self::scroll_delta(other, 8) {
                    if self.dash_focus == "logs" {
                        Self::update_log_scroll(
                            &mut self.dash_log_scroll,
                            &mut self.dash_log_follow,
                            delta,
                            self.logs.len(),
                            self.dash_log_vis,
                        );
                    } else if self.dash_focus == "tree" {
                        let rows_len = self.flatten_tree_rows().len();
                        if rows_len > 0 {
                            self.dash_tree_scroll =
                                (self.dash_tree_scroll as isize + delta).clamp(0, (rows_len - 1) as isize) as usize;
                        } else {
                            self.dash_tree_scroll = 0;
                        }
                    } else if !self.pinned_rows.is_empty() {
                        self.dash_pin_cursor = (self.dash_pin_cursor as isize + delta)
                            .clamp(0, (self.pinned_rows.len() - 1) as isize)
                            as usize;
                    }
                }
            }
        }
    }

    fn handle_tree_key(&mut self, code: KeyCode) {
        let rows = self.flatten_tree_rows();
        if let Some(delta) = Self::scroll_delta(code, 8) {
            if !rows.is_empty() {
                self.tree_cursor =
                    (self.tree_cursor as isize + delta).clamp(0, (rows.len() - 1) as isize) as usize;
            }
            return;
        }
        match code {
            KeyCode::Enter | KeyCode::Char(' ') => {
                if let Some(row) = rows.get(self.tree_cursor) {
                    if matches!(row.kind, TreeRowKind::App | TreeRowKind::Service) {
                        if !self.tree_collapsed.remove(&row.key) {
                            self.tree_collapsed.insert(row.key.clone());
                        }
                    }
                }
            }
            KeyCode::Right => {
                if let Some(row) = rows.get(self.tree_cursor) {
                    self.tree_collapsed.remove(&row.key);
                }
            }
            KeyCode::Left => {
                if let Some(row) = rows.get(self.tree_cursor) {
                    if matches!(row.kind, TreeRowKind::App | TreeRowKind::Service) {
                        self.tree_collapsed.insert(row.key.clone());
                    }
                }
            }
            KeyCode::Char('p') => {
                if let Some(row) = rows.get(self.tree_cursor) {
                    if row.domain.is_empty() || row.domain == "uncategorized" {
                        self.set_toast("Select a specific domain or service to pin.", true);
                    } else if self.store.is_pinned(&row.domain).unwrap_or(false) {
                        let _ = self.store.unpin_domain(&row.domain);
                        self.kick_bg_refresh(false, true);
                        self.set_toast(format!("Unpinned {}", row.domain), false);
                    } else {
                        let _ = self.store.pin_domain(&row.domain, &row.service, &row.bucket, 0);
                        self.kick_bg_refresh(false, true);
                        self.set_toast(format!("Pinned ★ {}", row.domain), false);
                    }
                }
            }
            KeyCode::Char('a') => {
                self.modal = Some(ModalState::Input {
                    title: "Pin Exact Domain".to_string(),
                    prompt: "Domain to pin (e.g. rr3---sn.googlevideo.com):".to_string(),
                    value: String::new(),
                    purpose: InputPurpose::PinDomain,
                });
            }
            KeyCode::Char('b') => {
                if let Some(row) = rows.get(self.tree_cursor) {
                    if !row.domain.is_empty() && row.domain != "uncategorized" {
                        let mut pool_names: Vec<String> =
                            self.pool_summaries.iter().map(|p| p.name.clone()).collect();
                        if pool_names.is_empty() {
                            pool_names = vec![
                                DEFAULT_POOL.to_string(),
                                "GoWATCH".to_string(),
                                "GoSHARE".to_string(),
                            ];
                        }
                        let mut opts = pool_names.clone();
                        opts.push("+ Create new custom pool...".to_string());
                        self.modal = Some(ModalState::Choice {
                            title: format!("Assign {} to Usage Pool", row.domain),
                            options: opts,
                            cursor: 0,
                            purpose: ChoicePurpose::AssignTreeDomain {
                                domain: row.domain.clone(),
                                service: row.service.clone(),
                                pool_names,
                            },
                        });
                    }
                }
            }
            KeyCode::Char('t') => {
                self.tree_timeframe = match self.tree_timeframe {
                    "today" => "24h",
                    "24h" => "7d",
                    "7d" => "30d",
                    "30d" => "all",
                    _ => "today",
                };
                self.kick_bg_refresh(false, true);
                self.set_toast(format!("Tree range: {}", tf_label(self.tree_timeframe)), false);
            }
            KeyCode::Char('s') => {
                self.tree_sort = if self.tree_sort == "total" { "name" } else { "total" };
            }
            KeyCode::Char('/') => {
                self.modal = Some(ModalState::Input {
                    title: "Filter Traffic Tree".to_string(),
                    prompt: "Match app, website, or domain:".to_string(),
                    value: self.tree_filter.clone(),
                    purpose: InputPurpose::TreeFilter,
                });
            }
            _ => {}
        }
    }

    fn handle_pools_key(&mut self, code: KeyCode) {
        let sel_name = self.selected_pool_name();
        if let Some(delta) = Self::scroll_delta(code, 6) {
            if self.pool_focus == "pools" && !self.pool_summaries.is_empty() {
                self.pool_cursor = (self.pool_cursor as isize + delta)
                    .clamp(0, (self.pool_summaries.len() - 1) as isize)
                    as usize;
                self.detail_cursor = 0;
                self.detail_scroll = 0;
                self.rule_cursor = 0;
                self.rule_scroll = 0;
            } else if self.pool_focus == "details" {
                if self.pool_right_mode == "rules" {
                    let n = self.selected_pool_rules().len();
                    if n > 0 {
                        self.rule_cursor =
                            (self.rule_cursor as isize + delta).clamp(0, (n - 1) as isize) as usize;
                    }
                } else if let Some(s) = self.pool_summaries.get(self.pool_cursor) {
                    let n = s.services.len();
                    if n > 0 {
                        self.detail_cursor =
                            (self.detail_cursor as isize + delta).clamp(0, (n - 1) as isize) as usize;
                    }
                }
            }
            return;
        }

        match code {
            KeyCode::Char('w') | KeyCode::Char('W') => {
                self.pool_focus = if self.pool_focus == "pools" { "details" } else { "pools" };
            }
            KeyCode::Char('v') | KeyCode::Char('V') => {
                self.pool_right_mode = if self.pool_right_mode == "sites" { "rules" } else { "sites" };
                self.detail_cursor = 0;
                self.detail_scroll = 0;
                self.rule_cursor = 0;
                self.rule_scroll = 0;
                self.set_toast(
                    format!(
                        "Pool view: {}",
                        if self.pool_right_mode == "rules" {
                            "Domain Rules"
                        } else {
                            "Contributing Webpages"
                        }
                    ),
                    false,
                );
            }
            KeyCode::Char('t') => {
                self.pool_timeframe = match self.pool_timeframe {
                    "all" => "today",
                    "today" => "24h",
                    "24h" => "7d",
                    "7d" => "30d",
                    _ => "all",
                };
                self.kick_bg_refresh(false, true);
                self.set_toast(format!("Pool range: {}", tf_label(self.pool_timeframe)), false);
            }
            KeyCode::Char(' ') if self.pool_focus == "pools" => {
                if let Some(s) = self.pool_summaries.get(self.pool_cursor) {
                    let mut p = s.pool.clone();
                    p.enabled = !p.enabled;
                    if let Err(e) = self.store.upsert_pool(&p) {
                        self.set_toast(e, true);
                    } else {
                        self.kick_bg_refresh(false, true);
                        self.set_toast(
                            format!("{}: {}", p.name, if p.enabled { "ENABLED" } else { "DISABLED" }),
                            false,
                        );
                    }
                }
            }
            KeyCode::Char('n') => {
                self.open_custom_pool_maker(Vec::new());
            }
            KeyCode::Char('e') => {
                if let Some(s) = self.pool_summaries.get(self.pool_cursor) {
                    let cap_status = if s.has_cap {
                        format_bytes(s.quota_bytes as f64)
                    } else {
                        "None (capless)".to_string()
                    };
                    self.modal = Some(ModalState::Choice {
                        title: format!("Edit Pool: {}", s.name),
                        options: vec![
                            "Add webpages from observed traffic".to_string(),
                            "Add custom domains / wildcards".to_string(),
                            format!("Change network scope (SSID: {})", s.ssid),
                            format!("Optional data cap (hidden) [{cap_status}]"),
                        ],
                        cursor: 0,
                        purpose: ChoicePurpose::EditPoolMenu {
                            pool_name: s.name.clone(),
                        },
                    });
                }
            }
            KeyCode::Char('+') => {
                self.modal = Some(ModalState::Input {
                    title: format!("Add Domain to {sel_name}"),
                    prompt: "Domain or wildcard (e.g. *.twitch.tv, youtube.com):".to_string(),
                    value: String::new(),
                    purpose: InputPurpose::AddRulePattern { pool_name: sel_name },
                });
            }
            KeyCode::Char('x') => {
                if self.pool_focus == "pools" {
                    if let Some(s) = self.pool_summaries.get(self.pool_cursor) {
                        if s.name.eq_ignore_ascii_case(DEFAULT_POOL) {
                            self.set_toast("Cannot delete default All-Access pool.", true);
                        } else if self.store.delete_pool(&s.name).unwrap_or(false) {
                            let name = s.name.clone();
                            self.kick_bg_refresh(false, true);
                            self.set_toast(format!("Deleted pool: {name}"), false);
                        }
                    }
                } else if self.pool_focus == "details" && self.pool_right_mode == "rules" {
                    let rules = self.selected_pool_rules();
                    if let Some(rule) = rules.get(self.rule_cursor) {
                        if !rule.custom {
                            self.set_toast("Built-in rules cannot be deleted (override with '+').", true);
                        } else {
                            let pat = rule.pattern.clone();
                            let _ = self.store.remove_domain_rule(&pat);
                            self.kick_bg_refresh(false, true);
                            self.set_toast(format!("Removed rule: {pat}"), false);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_history_key(&mut self, code: KeyCode) {
        if let Some(delta) = Self::scroll_delta(code, 8) {
            let max_s = self.history_series.len().saturating_sub(1);
            self.hist_scroll = (self.hist_scroll as isize + delta).clamp(0, max_s as isize) as usize;
            return;
        }
        match code {
            KeyCode::Char('m') => {
                self.hist_granularity = match self.hist_granularity {
                    "hourly" => "daily",
                    "daily" => "monthly",
                    _ => "hourly",
                };
                self.hist_scroll = 0;
                self.kick_bg_refresh(false, true);
            }
            KeyCode::Char('f') => {
                let opts = self.history_filter_options();
                if !opts.is_empty() {
                    let cur_idx = opts
                        .iter()
                        .position(|(_, f)| f == &self.hist_filter)
                        .unwrap_or(0);
                    let nxt = (cur_idx + 1) % opts.len();
                    self.hist_filter = opts[nxt].1.clone();
                    self.hist_scroll = 0;
                    self.kick_bg_refresh(false, true);
                }
            }
            KeyCode::Char('e') => {
                let out_path = expand_tilde(&format!("~/netusage-export-{}.csv", now_unix()));
                match self
                    .store
                    .export_traffic("csv", 0, None)
                    .and_then(|csv| std::fs::write(&out_path, csv).map_err(|e| e.to_string()))
                {
                    Ok(()) => self.set_toast(format!("Exported to {out_path}"), false),
                    Err(e) => self.set_toast(e, true),
                }
            }
            _ => {}
        }
    }

    fn handle_service_key(&mut self, code: KeyCode) {
        if let Some(delta) = Self::scroll_delta(code, 8) {
            Self::update_log_scroll(
                &mut self.svc_log_scroll,
                &mut self.svc_log_follow,
                delta,
                self.logs.len(),
                self.svc_log_vis,
            );
            return;
        }
        match code {
            KeyCode::Char('h') | KeyCode::Char('H') | KeyCode::Char('<') => {
                self.svc_log_hscroll = self.svc_log_hscroll.saturating_sub(4);
            }
            KeyCode::Char('l') | KeyCode::Char('L') | KeyCode::Char('>') => {
                self.svc_log_hscroll = self.svc_log_hscroll.saturating_add(4);
            }
            KeyCode::Char('0') => {
                self.svc_log_hscroll = 0;
            }
            KeyCode::Char('S') => self.do_service_action("start"),
            KeyCode::Char('T') => self.do_service_action("stop"),
            KeyCode::Char('R') => self.do_service_action("restart"),
            KeyCode::Char('E') => self.do_service_action("enable"),
            _ => {}
        }
    }

    fn do_service_action(&mut self, action: &str) {
        let (ok, msg) = control_service(action);
        self.kick_bg_refresh(true, true);
        self.set_toast(msg, !ok);
    }

    fn handle_modal_key(&mut self, code: KeyCode, _modifiers: KeyModifiers) {
        let modal = match self.modal.take() {
            Some(m) => m,
            None => return,
        };

        match modal {
            ModalState::Help { mut scroll } => {
                if let Some(delta) = Self::scroll_delta(code, 6) {
                    scroll = (scroll as isize + delta).max(0) as usize;
                    self.modal = Some(ModalState::Help { scroll });
                }
            }
            ModalState::Input {
                title,
                prompt,
                mut value,
                purpose,
            } => match code {
                KeyCode::Esc => {}
                KeyCode::Enter => {
                    self.submit_input_modal(value.trim().to_string(), purpose);
                }
                KeyCode::Backspace => {
                    value.pop();
                    self.modal = Some(ModalState::Input {
                        title,
                        prompt,
                        value,
                        purpose,
                    });
                }
                KeyCode::Char(c) => {
                    value.push(c);
                    self.modal = Some(ModalState::Input {
                        title,
                        prompt,
                        value,
                        purpose,
                    });
                }
                _ => {
                    self.modal = Some(ModalState::Input {
                        title,
                        prompt,
                        value,
                        purpose,
                    });
                }
            },
            ModalState::Choice {
                title,
                options,
                mut cursor,
                purpose,
            } => match code {
                KeyCode::Esc => {}
                KeyCode::Enter => {
                    self.submit_choice_modal(cursor, purpose);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    if !options.is_empty() {
                        cursor = (cursor + options.len() - 1) % options.len();
                    }
                    self.modal = Some(ModalState::Choice {
                        title,
                        options,
                        cursor,
                        purpose,
                    });
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if !options.is_empty() {
                        cursor = (cursor + 1) % options.len();
                    }
                    self.modal = Some(ModalState::Choice {
                        title,
                        options,
                        cursor,
                        purpose,
                    });
                }
                _ => {
                    self.modal = Some(ModalState::Choice {
                        title,
                        options,
                        cursor,
                        purpose,
                    });
                }
            },
            ModalState::MultiSelect {
                title,
                items,
                mut selected,
                mut filter,
                mut filtering,
                mut cursor,
                mut scroll,
                purpose,
            } => {
                if filtering {
                    match code {
                        KeyCode::Esc | KeyCode::Enter => {
                            filtering = false;
                        }
                        KeyCode::Backspace => {
                            filter.pop();
                            cursor = 0;
                            scroll = 0;
                        }
                        KeyCode::Char(c) => {
                            filter.push(c);
                            cursor = 0;
                            scroll = 0;
                        }
                        _ => {}
                    }
                    self.modal = Some(ModalState::MultiSelect {
                        title,
                        items,
                        selected,
                        filter,
                        filtering,
                        cursor,
                        scroll,
                        purpose,
                    });
                    return;
                }

                let q = filter.trim().to_ascii_lowercase();
                let visible: Vec<&(String, String)> = items
                    .iter()
                    .filter(|(v, l)| {
                        q.is_empty()
                            || v.to_ascii_lowercase().contains(&q)
                            || l.to_ascii_lowercase().contains(&q)
                    })
                    .collect();

                match code {
                    KeyCode::Esc => {
                        if !filter.is_empty() {
                            filter.clear();
                            cursor = 0;
                            scroll = 0;
                            self.modal = Some(ModalState::MultiSelect {
                                title,
                                items,
                                selected,
                                filter,
                                filtering,
                                cursor,
                                scroll,
                                purpose,
                            });
                        } else if let MultiSelectPurpose::MakerPickDomains { pool_name, ssid } = purpose {
                            // Skipping checklist advances to custom domain input
                            self.modal = Some(ModalState::Input {
                                title: format!("Custom Domains for {pool_name}"),
                                prompt: "Domains/wildcards (comma-separated, e.g. *.openai.com, github.com) or Enter to finish:".to_string(),
                                value: String::new(),
                                purpose: InputPurpose::MakerExtraDomains {
                                    pool_name,
                                    ssid,
                                    patterns: Vec::new(),
                                },
                            });
                        }
                    }
                    KeyCode::Enter => {
                        let chosen: Vec<String> = items
                            .iter()
                            .filter(|(v, _)| selected.contains(v))
                            .map(|(v, _)| v.clone())
                            .collect();
                        self.submit_multiselect_modal(chosen, purpose);
                    }
                    KeyCode::Char(' ') => {
                        if let Some((val, _)) = visible.get(cursor) {
                            if !selected.remove(val) {
                                selected.insert(val.clone());
                            }
                        }
                        self.modal = Some(ModalState::MultiSelect {
                            title,
                            items,
                            selected,
                            filter,
                            filtering,
                            cursor,
                            scroll,
                            purpose,
                        });
                    }
                    KeyCode::Char('/') => {
                        self.modal = Some(ModalState::MultiSelect {
                            title,
                            items,
                            selected,
                            filter,
                            filtering: true,
                            cursor,
                            scroll,
                            purpose,
                        });
                    }
                    other => {
                        if let Some(delta) = Self::scroll_delta(other, 8) {
                            if !visible.is_empty() {
                                cursor =
                                    (cursor as isize + delta).clamp(0, (visible.len() - 1) as isize) as usize;
                            }
                        }
                        self.modal = Some(ModalState::MultiSelect {
                            title,
                            items,
                            selected,
                            filter,
                            filtering,
                            cursor,
                            scroll,
                            purpose,
                        });
                    }
                }
            }
        }
    }

    fn submit_input_modal(&mut self, value: String, purpose: InputPurpose) {
        match purpose {
            InputPurpose::PinDomain => {
                if !value.is_empty() {
                    if let Err(e) = self.store.pin_domain(&value, "", "", 0) {
                        self.set_toast(e, true);
                    } else {
                        self.kick_bg_refresh(false, true);
                        self.set_toast(format!("Pinned ★ {}", value.to_ascii_lowercase()), false);
                    }
                }
            }
            InputPurpose::TreeFilter => {
                self.tree_filter = value;
                self.tree_cursor = 0;
                self.tree_scroll = 0;
            }
            InputPurpose::AddRulePattern { pool_name } => {
                if !value.is_empty() {
                    let default_lbl = value.trim_start_matches(['*', '.']).to_string();
                    self.modal = Some(ModalState::Input {
                        title: "Webpage / Service Label".to_string(),
                        prompt: format!("Display label for {value} (in {pool_name}):"),
                        value: default_lbl,
                        purpose: InputPurpose::AddRuleService {
                            pool_name,
                            pattern: value,
                        },
                    });
                }
            }
            InputPurpose::AddRuleService { pool_name, pattern } => {
                let lbl = if value.is_empty() { pattern.clone() } else { value };
                if let Err(e) = self.store.set_domain_rule(&pattern, &lbl, &pool_name, 2) {
                    self.set_toast(e, true);
                } else {
                    self.kick_bg_refresh(false, true);
                    self.set_toast(format!("Added {pattern} -> {pool_name}"), false);
                }
            }
            InputPurpose::MakerName { initial_patterns } => {
                if !value.is_empty() {
                    self.open_ssid_picker_for_maker(value, initial_patterns);
                }
            }
            InputPurpose::MakerCustomSsid {
                pool_name,
                initial_patterns,
            } => {
                let ssid = if value.is_empty() { "*".to_string() } else { value };
                self.open_domain_multiselect_for_maker(pool_name, ssid, initial_patterns);
            }
            InputPurpose::MakerExtraDomains {
                pool_name,
                ssid,
                mut patterns,
            } => {
                for part in value.split(',') {
                    let p = part.trim();
                    if !p.is_empty() && !patterns.iter().any(|x| x.eq_ignore_ascii_case(p)) {
                        patterns.push(p.to_string());
                    }
                }
                match self
                    .store
                    .create_or_update_custom_pool(&pool_name, &ssid, &patterns, Some(0), true)
                {
                    Ok(pool) => {
                        self.kick_bg_refresh(false, true);
                        self.set_toast(
                            format!("Created pool '{}' ({} rule(s))", pool.name, patterns.len()),
                            false,
                        );
                    }
                    Err(e) => self.set_toast(e, true),
                }
            }
            InputPurpose::EditPoolExtraDomains {
                pool_name,
                ssid,
                enabled,
            } => {
                let pats: Vec<String> = value
                    .split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
                if !pats.is_empty() {
                    match self
                        .store
                        .create_or_update_custom_pool(&pool_name, &ssid, &pats, None, enabled)
                    {
                        Ok(_) => {
                            self.kick_bg_refresh(false, true);
                            self.set_toast(format!("Added {} rule(s) to {pool_name}", pats.len()), false);
                        }
                        Err(e) => self.set_toast(e, true),
                    }
                }
            }
            InputPurpose::EditPoolCustomSsid { pool_name } => {
                let ssid = if value.is_empty() { "*".to_string() } else { value };
                if let Some(s) = self.pool_summaries.iter().find(|p| p.name == pool_name) {
                    let mut p = s.pool.clone();
                    p.ssid = ssid.clone();
                    if let Err(e) = self.store.upsert_pool(&p) {
                        self.set_toast(e, true);
                    } else {
                        self.kick_bg_refresh(false, true);
                        self.set_toast(format!("Updated {pool_name} network scope: {ssid}"), false);
                    }
                }
            }
            InputPurpose::EditPoolOptionalCap { pool_name } => {
                let cap_res = if value.is_empty() || value == "0" {
                    Ok(0u64)
                } else {
                    parse_size_to_bytes(&value)
                };
                match cap_res {
                    Ok(q_b) => {
                        if let Some(s) = self.pool_summaries.iter().find(|p| p.name == pool_name) {
                            let mut p = s.pool.clone();
                            p.quota_bytes = q_b;
                            if let Err(e) = self.store.upsert_pool(&p) {
                                self.set_toast(e, true);
                            } else {
                                self.kick_bg_refresh(false, true);
                                let msg = if q_b > 0 {
                                    format!("Set optional cap for {pool_name}: {}", format_bytes(q_b as f64))
                                } else {
                                    format!("Cleared cap for {pool_name} (capless)")
                                };
                                self.set_toast(msg, false);
                            }
                        }
                    }
                    Err(e) => self.set_toast(e, true),
                }
            }
        }
    }

    fn submit_choice_modal(&mut self, idx: usize, purpose: ChoicePurpose) {
        match purpose {
            ChoicePurpose::AssignTreeDomain {
                domain,
                service,
                pool_names,
            } => {
                if idx == pool_names.len() {
                    self.open_custom_pool_maker(vec![domain]);
                } else if let Some(target_pool) = pool_names.get(idx) {
                    let lbl = if service.is_empty() { &domain } else { &service };
                    if let Err(e) = self.store.set_domain_rule(&domain, lbl, target_pool, 1) {
                        self.set_toast(e, true);
                    } else {
                        self.kick_bg_refresh(false, true);
                        self.set_toast(format!("Assigned {domain} -> {target_pool}"), false);
                    }
                }
            }
            ChoicePurpose::MakerPickSsid {
                pool_name,
                initial_patterns,
                values,
            } => {
                if let Some(val) = values.get(idx) {
                    if val == "__custom__" {
                        self.modal = Some(ModalState::Input {
                            title: format!("Network Scope for {pool_name}"),
                            prompt: "Enter network SSID (* for all):".to_string(),
                            value: "*".to_string(),
                            purpose: InputPurpose::MakerCustomSsid {
                                pool_name,
                                initial_patterns,
                            },
                        });
                    } else {
                        self.open_domain_multiselect_for_maker(pool_name, val.clone(), initial_patterns);
                    }
                }
            }
            ChoicePurpose::EditPoolMenu { pool_name } => {
                let pool_summary = match self.pool_summaries.iter().find(|p| p.name == pool_name).cloned() {
                    Some(s) => s,
                    None => return,
                };
                match idx {
                    0 => {
                        let seen = self.store.list_seen_services_and_domains(200).unwrap_or_default();
                        if seen.is_empty() {
                            self.set_toast("No observed domains yet.", true);
                            return;
                        }
                        let existing: HashSet<String> = self
                            .store
                            .list_pool_rules(&pool_name, false)
                            .unwrap_or_default()
                            .into_iter()
                            .map(|r| r.pattern)
                            .collect();
                        let items: Vec<(String, String)> = seen
                            .into_iter()
                            .map(|r| {
                                let lbl = format!(
                                    "{}  ({} · {} · [{}])",
                                    r.domain,
                                    r.service,
                                    format_bytes(r.total_bytes as f64),
                                    r.pool
                                );
                                (r.domain, lbl)
                            })
                            .collect();
                        self.modal = Some(ModalState::MultiSelect {
                            title: format!("Add Webpages to {pool_name}"),
                            items,
                            selected: existing.clone(),
                            filter: String::new(),
                            filtering: false,
                            cursor: 0,
                            scroll: 0,
                            purpose: MultiSelectPurpose::EditPoolAddDomains {
                                pool_name,
                                ssid: pool_summary.ssid,
                                enabled: pool_summary.enabled,
                                existing,
                            },
                        });
                    }
                    1 => {
                        self.modal = Some(ModalState::Input {
                            title: format!("Add Domains to {pool_name}"),
                            prompt: "Domains/wildcards (comma-separated, e.g. *.twitch.tv, vimeo.com):".to_string(),
                            value: String::new(),
                            purpose: InputPurpose::EditPoolExtraDomains {
                                pool_name,
                                ssid: pool_summary.ssid,
                                enabled: pool_summary.enabled,
                            },
                        });
                    }
                    2 => {
                        let (labels, values) = self.build_ssid_choices();
                        self.modal = Some(ModalState::Choice {
                            title: format!("Network Scope ({pool_name})"),
                            options: labels,
                            cursor: 0,
                            purpose: ChoicePurpose::EditPoolPickSsid { pool_name, values },
                        });
                    }
                    3 => {
                        let cur = if pool_summary.has_cap {
                            format_bytes(pool_summary.quota_bytes as f64).replace(' ', "")
                        } else {
                            String::new()
                        };
                        self.modal = Some(ModalState::Input {
                            title: format!("Optional Cap ({pool_name})"),
                            prompt: "Optional data cap (e.g. 8GB, 2GB, or 0/blank for capless):".to_string(),
                            value: cur,
                            purpose: InputPurpose::EditPoolOptionalCap { pool_name },
                        });
                    }
                    _ => {}
                }
            }
            ChoicePurpose::EditPoolPickSsid { pool_name, values } => {
                if let Some(val) = values.get(idx) {
                    if val == "__custom__" {
                        self.modal = Some(ModalState::Input {
                            title: format!("Network Scope ({pool_name})"),
                            prompt: "Enter network SSID (* for all):".to_string(),
                            value: "*".to_string(),
                            purpose: InputPurpose::EditPoolCustomSsid { pool_name },
                        });
                    } else if let Some(s) = self.pool_summaries.iter().find(|p| p.name == pool_name) {
                        let mut p = s.pool.clone();
                        p.ssid = val.clone();
                        if let Err(e) = self.store.upsert_pool(&p) {
                            self.set_toast(e, true);
                        } else {
                            self.kick_bg_refresh(false, true);
                            self.set_toast(format!("Updated {pool_name} network scope: {val}"), false);
                        }
                    }
                }
            }
        }
    }

    fn submit_multiselect_modal(&mut self, chosen: Vec<String>, purpose: MultiSelectPurpose) {
        match purpose {
            MultiSelectPurpose::MakerPickDomains { pool_name, ssid } => {
                self.modal = Some(ModalState::Input {
                    title: format!("Custom Domains for {pool_name}"),
                    prompt: "Extra domains/wildcards (comma-separated) or Enter to finish:".to_string(),
                    value: String::new(),
                    purpose: InputPurpose::MakerExtraDomains {
                        pool_name,
                        ssid,
                        patterns: chosen,
                    },
                });
            }
            MultiSelectPurpose::EditPoolAddDomains {
                pool_name,
                ssid,
                enabled,
                existing,
            } => {
                let added: Vec<String> = chosen
                    .into_iter()
                    .filter(|d| !existing.contains(d))
                    .collect();
                if added.is_empty() {
                    self.set_toast("No new webpages added.", false);
                } else if let Err(e) = self
                    .store
                    .create_or_update_custom_pool(&pool_name, &ssid, &added, None, enabled)
                {
                    self.set_toast(e, true);
                } else {
                    self.kick_bg_refresh(false, true);
                    self.set_toast(format!("Added {} webpage(s) to {pool_name}", added.len()), false);
                }
            }
        }
    }

    fn handle_mouse(&mut self, me: MouseEvent) {
        if self.modal.is_some() {
            match me.kind {
                MouseEventKind::ScrollUp => self.handle_modal_key(KeyCode::Up, KeyModifiers::NONE),
                MouseEventKind::ScrollDown => self.handle_modal_key(KeyCode::Down, KeyModifiers::NONE),
                _ => {}
            }
            return;
        }
        match me.kind {
            MouseEventKind::ScrollUp => {
                self.handle_key(KeyCode::Up, KeyModifiers::NONE);
                return;
            }
            MouseEventKind::ScrollDown => {
                self.handle_key(KeyCode::Down, KeyModifiers::NONE);
                return;
            }
            MouseEventKind::Down(MouseButton::Left) => {}
            _ => return,
        }

        let (mx, my) = (me.column, me.row);
        for &(tnum, rect) in &self.hitboxes.tab_boxes.clone() {
            if rect_contains(rect, mx, my) {
                self.switch_tab(tnum);
                return;
            }
        }

        match self.active_tab {
            1 => {
                if let Some(r) = self.hitboxes.dash_pinned {
                    if rect_contains(r, mx, my) {
                        self.dash_focus = "pinned";
                        if my > r.y && !self.pinned_rows.is_empty() {
                            let idx = self.dash_pin_scroll + (my - r.y - 1) as usize;
                            if idx < self.pinned_rows.len() {
                                self.dash_pin_cursor = idx;
                            }
                        }
                        return;
                    }
                }
                if let Some(r) = self.hitboxes.dash_right {
                    if rect_contains(r, mx, my) {
                        self.dash_focus = if self.dash_right_mode == "logs" { "logs" } else { "tree" };
                    }
                }
            }
            2 => {
                if let Some(r) = self.hitboxes.tree_list {
                    if rect_contains(r, mx, my) && my >= r.y {
                        let idx = self.tree_scroll + (my - r.y) as usize;
                        let rows_len = self.flatten_tree_rows().len();
                        if idx < rows_len {
                            self.tree_cursor = idx;
                        }
                    }
                }
            }
            3 => {
                if let Some(r) = self.hitboxes.pools_left {
                    if rect_contains(r, mx, my) {
                        self.pool_focus = "pools";
                        if my > r.y {
                            let idx = self.pool_scroll + ((my - r.y - 1) as usize / 3);
                            if idx < self.pool_summaries.len() {
                                self.pool_cursor = idx;
                                self.detail_cursor = 0;
                                self.detail_scroll = 0;
                                self.rule_cursor = 0;
                                self.rule_scroll = 0;
                            }
                        }
                        return;
                    }
                }
                if let Some(r) = self.hitboxes.pools_right {
                    if rect_contains(r, mx, my) {
                        self.pool_focus = "details";
                        if my > r.y {
                            let off = (my - r.y - 1) as usize;
                            if self.pool_right_mode == "rules" {
                                let idx = self.rule_scroll + off;
                                if idx < self.selected_pool_rules().len() {
                                    self.rule_cursor = idx;
                                }
                            } else if let Some(s) = self.pool_summaries.get(self.pool_cursor) {
                                let idx = self.detail_scroll + off;
                                if idx < s.services.len() {
                                    self.detail_cursor = idx;
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // --- Rendering ---

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        if area.height < 8 || area.width < 34 {
            f.render_widget(
                Paragraph::new("Terminal too small (need >= 34x8)").style(Style::default().fg(Color::Yellow)),
                area,
            );
            return;
        }

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1), // header
                Constraint::Length(1), // tabs
                Constraint::Min(4),    // body
                Constraint::Length(1), // toast
                Constraint::Length(1), // footer
            ])
            .split(area);

        self.draw_header(f, chunks[0]);
        self.draw_tab_bar(f, chunks[1]);

        match self.active_tab {
            1 => self.draw_dashboard(f, chunks[2]),
            2 => self.draw_tree_tab(f, chunks[2]),
            3 => self.draw_pools_tab(f, chunks[2]),
            4 => self.draw_history_tab(f, chunks[2]),
            5 => self.draw_service_tab(f, chunks[2]),
            _ => {}
        }

        self.draw_toast(f, chunks[3]);
        self.draw_footer(f, chunks[4]);

        if let Some(modal) = self.modal.clone() {
            self.draw_modal(f, area, &modal);
        }
    }

    fn draw_header(&self, f: &mut Frame, area: Rect) {
        let w = area.width as usize;
        let ssid = self.active_ssid();
        let svc = self.service_status.active.to_ascii_uppercase();
        let sni = if self.live_stats.as_ref().map(|l| l.sniffer_active).unwrap_or(false) {
            "SNI:ON"
        } else {
            "IFACE-ONLY"
        };
        let left_full = " netusage  Data Usage & Pool Monitor";
        let right_full = format!(" NET:{ssid} │ SVC:{svc} │ {sni} ");
        let (left, right) = if left_full.chars().count() + right_full.chars().count() + 1 <= w {
            (left_full.to_string(), right_full)
        } else {
            let short_l = " netusage".to_string();
            let avail = w.saturating_sub(short_l.chars().count() + 1);
            (short_l, trunc(&format!(" NET:{ssid} │ {svc} │ {sni} "), avail))
        };
        let pad = w.saturating_sub(left.chars().count() + right.chars().count());
        let line = Line::from(vec![
            Span::styled(left, Style::default().fg(Color::White).bg(Color::Blue).add_modifier(Modifier::BOLD)),
            Span::styled(" ".repeat(pad), Style::default().bg(Color::Blue)),
            Span::styled(right, Style::default().fg(Color::White).bg(Color::Blue).add_modifier(Modifier::BOLD)),
        ]);
        f.render_widget(Paragraph::new(line), area);
    }

    fn draw_tab_bar(&mut self, f: &mut Frame, area: Rect) {
        let use_compact = area.width < 74 || self.compact;
        let mut spans = vec![Span::raw(" ")];
        self.hitboxes.tab_boxes.clear();
        let mut x = area.x + 1;
        for &(num, full, short) in TABS {
            let lbl = format!(" [{num}] {} ", if use_compact { short } else { full });
            let len = lbl.chars().count() as u16;
            let style = if num == self.active_tab {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Cyan)
            };
            self.hitboxes.tab_boxes.push((num, Rect::new(x, area.y, len, 1)));
            spans.push(Span::styled(lbl, style));
            spans.push(Span::raw(" "));
            x = x.saturating_add(len + 1);
        }
        f.render_widget(Paragraph::new(Line::from(spans)), area);
    }

    fn draw_toast(&self, f: &mut Frame, area: Rect) {
        if !self.toast_msg.is_empty() && Instant::now() < self.toast_until {
            let style = if self.toast_is_err {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
            };
            f.render_widget(Paragraph::new(format!(" {} ", self.toast_msg)).style(style), area);
        }
    }

    fn draw_footer(&self, f: &mut Frame, area: Rect) {
        let pairs: Vec<(&str, &str, bool)> = match self.active_tab {
            1 if self.dash_focus == "logs" => vec![
                ("1-5", "Tabs", true),
                ("Up/Dn", "Scroll", true),
                ("h/l", "Pan", true),
                ("0", "Reset", true),
                ("w", "Focus", true),
                ("L", "Tree/Log", false),
                ("v", "Graph", false),
                ("c", "Compact", false),
                ("?", "Help", true),
                ("q", "Quit", true),
            ],
            1 => vec![
                ("1-5", "Tabs", true),
                ("Up/Dn", "Scroll", true),
                ("w", "Focus", true),
                ("v", "Graph", false),
                ("L", "Tree/Log", false),
                ("a", "Pin", false),
                ("p", "Unpin", false),
                ("c", "Compact", false),
                ("r", "Refresh", false),
                ("?", "Help", true),
                ("q", "Quit", true),
            ],
            2 => vec![
                ("1-5", "Tabs", true),
                ("Up/Dn", "Move", true),
                ("Spc", "Toggle", false),
                ("p", "Pin", false),
                ("a", "AddPin", false),
                ("b", "Pool", false),
                ("t", "Range", false),
                ("s", "Sort", false),
                ("/", "Filter", false),
                ("?", "Help", true),
                ("q", "Quit", true),
            ],
            3 if self.pool_focus == "pools" => vec![
                ("1-5", "Tabs", true),
                ("Up/Dn", "Move", true),
                ("w", "Focus", true),
                ("Spc", "Toggle", false),
                ("n", "NewPool", false),
                ("e", "Edit", false),
                ("+", "AddSite", false),
                ("v", "Sites/Rules", false),
                ("t", "Range", false),
                ("x", "Del", false),
                ("?", "Help", true),
                ("q", "Quit", true),
            ],
            3 => vec![
                ("1-5", "Tabs", true),
                ("Up/Dn", "Move", true),
                ("w", "Focus", true),
                ("v", "Sites/Rules", false),
                ("+", "AddRule", false),
                ("x", "DelRule", false),
                ("t", "Range", false),
                ("?", "Help", true),
                ("q", "Quit", true),
            ],
            4 => vec![
                ("1-5", "Tabs", true),
                ("Up/Dn", "Scroll", true),
                ("m", "Mode", false),
                ("f", "Filter", false),
                ("e", "Export", false),
                ("?", "Help", true),
                ("q", "Quit", true),
            ],
            _ => vec![
                ("1-5", "Tabs", true),
                ("Up/Dn", "Scroll", true),
                ("h/l", "Pan", true),
                ("0", "Reset", true),
                ("S", "Start", false),
                ("T", "Stop", false),
                ("R", "Restart", false),
                ("E", "Enable", false),
                ("r", "Refresh", false),
                ("?", "Help", true),
                ("q", "Quit", true),
            ],
        };

        let bg = Color::DarkGray;
        let mut spans = vec![Span::styled(" ", Style::default().bg(bg))];
        let mut used = 1usize;
        let max_w = area.width as usize;
        for (k, lbl, is_nav) in pairs {
            let need = k.len() + 1 + lbl.len() + 2;
            if used + need > max_w {
                break;
            }
            let k_col = if is_nav { Color::Yellow } else { Color::Cyan };
            spans.push(Span::styled(
                k,
                Style::default().fg(k_col).bg(bg).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(format!(":{lbl}  "), Style::default().fg(Color::White).bg(bg)));
            used += need;
        }
        if used < max_w {
            spans.push(Span::styled(" ".repeat(max_w - used), Style::default().bg(bg)));
        }
        f.render_widget(Paragraph::new(Line::from(spans)), area);
    }

    fn draw_dashboard(&mut self, f: &mut Frame, area: Rect) {
        self.hitboxes.dash_pinned = None;
        self.hitboxes.dash_right = None;

        if area.width < 80 {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(7),
                    Constraint::Length(6),
                    Constraint::Length(6),
                    Constraint::Min(4),
                ])
                .split(area);
            self.draw_telemetry_box(f, rows[0]);
            self.draw_throughput_box(f, rows[1]);
            self.draw_pools_summary_box(f, rows[2]);
            if self.dash_focus == "pinned" {
                self.hitboxes.dash_pinned = Some(rows[3]);
                self.draw_pinned_box(f, rows[3]);
            } else {
                self.hitboxes.dash_right = Some(rows[3]);
                self.draw_dash_right_box(f, rows[3]);
            }
            return;
        }

        let top_h = if area.height < 20 || self.compact { 7 } else { 9 };
        let vsplit = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(top_h), Constraint::Min(6)])
            .split(area);

        let top_cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(vsplit[0]);
        self.draw_telemetry_box(f, top_cols[0]);
        self.draw_throughput_box(f, top_cols[1]);

        let bot_cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(vsplit[1]);

        let left_bot = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
            .split(bot_cols[0]);
        self.draw_pools_summary_box(f, left_bot[0]);
        self.hitboxes.dash_pinned = Some(left_bot[1]);
        self.draw_pinned_box(f, left_bot[1]);

        self.hitboxes.dash_right = Some(bot_cols[1]);
        self.draw_dash_right_box(f, bot_cols[1]);
    }

    fn draw_telemetry_box(&self, f: &mut Frame, area: Rect) {
        let block = Block::default()
            .title(" Network & Telemetry ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan));
        let inner = block.inner(area);
        f.render_widget(block, area);

        let ls = self.live_stats.as_ref();
        let stale_tag = if ls.map(|l| l.stale).unwrap_or(true) { " (stale)" } else { "" };
        let rx_bps = ls.map(|l| l.rx_bps).unwrap_or(0.0);
        let tx_bps = ls.map(|l| l.tx_bps).unwrap_or(0.0);
        let iface = ls
            .map(|l| if l.primary_iface.is_empty() { "-" } else { l.primary_iface.as_str() })
            .unwrap_or("-");
        let ssid = self.active_ssid();
        let daemon_line = match (self.daemon_proc.rss_mb, self.daemon_proc.cpu_pct) {
            (Some(rss), Some(cpu)) => format!("{} | {:.1} MB | {:.1}% CPU", self.service_status.active, rss, cpu),
            _ => format!(
                "{} ({})",
                self.service_status.active,
                if ls.map(|l| l.sniffer_active).unwrap_or(false) { "SNI ON" } else { "iface" }
            ),
        };
        let col_color = if ls.map(|l| !l.stale).unwrap_or(false) {
            Color::Green
        } else {
            Color::Yellow
        };

        let lines = vec![
            Line::from(vec![
                Span::styled("Network    : ", Style::default().add_modifier(Modifier::BOLD)),
                Span::styled(
                    format!("{ssid} ({iface}){stale_tag}"),
                    Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Live Speed : ", Style::default().add_modifier(Modifier::BOLD)),
                Span::styled(
                    format!("↓ {}   ↑ {}", format_speed(rx_bps), format_speed(tx_bps)),
                    Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Today (all): ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(format!(
                    "{} (↓{} ↑{})",
                    format_bytes((self.today_rx + self.today_tx) as f64),
                    format_bytes(self.today_rx as f64),
                    format_bytes(self.today_tx as f64)
                )),
            ]),
            Line::from(vec![
                Span::styled("All-time   : ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(format_bytes((self.all_rx + self.all_tx) as f64)),
            ]),
            Line::from(vec![
                Span::styled("Collector  : ", Style::default().add_modifier(Modifier::BOLD)),
                Span::styled(daemon_line, Style::default().fg(col_color)),
            ]),
            Line::from(vec![
                Span::styled("Capture    : ", Style::default().add_modifier(Modifier::BOLD)),
                Span::styled(
                    format!(
                        "DNS:{}  SNI:{}  ({})",
                        ls.map(|l| l.dns_hits).unwrap_or(0),
                        ls.map(|l| l.sni_hits).unwrap_or(0),
                        self.store.db_path
                    ),
                    Style::default().fg(Color::DarkGray),
                ),
            ]),
        ];
        f.render_widget(Paragraph::new(lines), inner);
    }

    fn draw_throughput_box(&self, f: &mut Frame, area: Rect) {
        let mode_lbl = match self.dash_graph_mode {
            "down" => "↓ Down",
            "up" => "↑ Up",
            _ => "Split",
        };
        let block = Block::default()
            .title(format!(" Live Throughput [{mode_lbl} · v:Mode] "))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan));
        let inner = block.inner(area);
        f.render_widget(block, area);
        if inner.height == 0 || inner.width < 8 {
            return;
        }

        let ls = self.live_stats.as_ref();
        let rx_bps = ls.map(|l| l.rx_bps).unwrap_or(0.0);
        let tx_bps = ls.map(|l| l.tx_bps).unwrap_or(0.0);
        let rx_vals: Vec<f64> = ls
            .map(|l| l.speed_history.iter().map(|s| s.rx_bps).collect())
            .unwrap_or_default();
        let tx_vals: Vec<f64> = ls
            .map(|l| l.speed_history.iter().map(|s| s.tx_bps).collect())
            .unwrap_or_default();

        let graph_rows_avail = (inner.height as usize).saturating_sub(1).max(1);
        let peak_bps = match self.dash_graph_mode {
            "down" => rx_vals.iter().copied().fold(1024.0_f64, f64::max),
            "up" => tx_vals.iter().copied().fold(1024.0_f64, f64::max),
            _ => rx_vals
                .iter()
                .chain(tx_vals.iter())
                .copied()
                .fold(1024.0_f64, f64::max),
        };

        let show_axis = inner.width >= 32 && graph_rows_avail >= 2;
        let axis_w = if show_axis { 11 } else { 0 };
        let graph_w = (inner.width as usize).saturating_sub(axis_w).max(6);

        let mut lines = Vec::new();
        if self.dash_graph_mode == "split" && graph_rows_avail >= 2 {
            let (rx_rows, tx_rows) = render_braille_split(&rx_vals, &tx_vals, graph_w, graph_rows_avail, Some(peak_bps));
            for (i, r) in rx_rows.iter().enumerate() {
                let mut spans = Vec::new();
                if show_axis {
                    let lbl = if i == 0 {
                        trunc(&format_speed(peak_bps), 9)
                    } else {
                        String::new()
                    };
                    spans.push(Span::styled(format!("{lbl:>9} │"), Style::default().fg(Color::DarkGray)));
                }
                spans.push(Span::styled(r.clone(), Style::default().fg(Color::Green)));
                lines.push(Line::from(spans));
            }
            for (i, r) in tx_rows.iter().enumerate() {
                let mut spans = Vec::new();
                if show_axis {
                    let lbl = if i == 0 {
                        "0".to_string()
                    } else if i + 1 == tx_rows.len() {
                        trunc(&format_speed(peak_bps), 9)
                    } else {
                        String::new()
                    };
                    spans.push(Span::styled(format!("{lbl:>9} │"), Style::default().fg(Color::DarkGray)));
                }
                spans.push(Span::styled(r.clone(), Style::default().fg(Color::Magenta)));
                lines.push(Line::from(spans));
            }
        } else {
            let vals = if self.dash_graph_mode == "up" { &tx_vals } else { &rx_vals };
            let col = if self.dash_graph_mode == "up" { Color::Magenta } else { Color::Green };
            let rows = render_braille_area(vals, graph_w, graph_rows_avail, Some(peak_bps), false);
            for (i, r) in rows.iter().enumerate() {
                let mut spans = Vec::new();
                if show_axis {
                    let lbl = if i == 0 {
                        trunc(&format_speed(peak_bps), 9)
                    } else if i + 1 == rows.len() {
                        "0".to_string()
                    } else {
                        String::new()
                    };
                    spans.push(Span::styled(format!("{lbl:>9} │"), Style::default().fg(Color::DarkGray)));
                }
                spans.push(Span::styled(r.clone(), Style::default().fg(col)));
                lines.push(Line::from(spans));
            }
        }

        if inner.height >= 2 {
            lines.push(Line::from(Span::styled(
                format!(
                    "↓ {}  ↑ {} | Peak: {} | 60s",
                    format_speed(rx_bps),
                    format_speed(tx_bps),
                    format_speed(peak_bps)
                ),
                Style::default().fg(Color::DarkGray),
            )));
        }
        f.render_widget(Paragraph::new(lines), inner);
    }

    fn draw_pools_summary_box(&self, f: &mut Frame, area: Rect) {
        let enabled: Vec<&PoolSummary> = self.pool_summaries.iter().filter(|s| s.enabled).collect();
        let tf_lbl = tf_label(self.pool_timeframe);
        let block = Block::default()
            .title(format!(" Usage Pools ({}) [{tf_lbl}] ", enabled.len()))
            .title_bottom(Line::from(" [3] Pools & Custom Maker ").right_aligned())
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan));
        let inner = block.inner(area);
        f.render_widget(block, area);

        if enabled.is_empty() {
            f.render_widget(
                Paragraph::new("No enabled pools. Press [3] to create one.")
                    .style(Style::default().fg(Color::DarkGray)),
                inner,
            );
            return;
        }

        let w = inner.width as usize;
        let vis = inner.height as usize;
        let bar_w = w.saturating_sub(36).clamp(6, 14);
        let mut lines = Vec::new();
        for s in enabled.into_iter().take(vis) {
            let (txt, style) = if s.has_cap {
                let bar = render_bar(s.cap_pct, bar_w);
                let line = format!(
                    "{:<11} {} {:4.0}% {}/{}",
                    trunc(&s.name, 11),
                    bar,
                    s.cap_pct,
                    format_bytes(s.effective_used as f64),
                    format_bytes(s.quota_bytes as f64)
                );
                (line, pct_style(s.cap_pct))
            } else {
                let bar = render_bar(s.share_pct, bar_w);
                let sites_tag = if w >= 52 {
                    format!(" ({} sites)", s.site_count)
                } else {
                    String::new()
                };
                let line = format!(
                    "{:<11} {} {:4.0}% {}{}",
                    trunc(&s.name, 11),
                    bar,
                    s.share_pct,
                    format_bytes(s.total_bytes as f64),
                    sites_tag
                );
                let st = if s.total_bytes > 0 {
                    Style::default().fg(Color::Green)
                } else {
                    Style::default().fg(Color::DarkGray)
                };
                (line, st)
            };
            lines.push(Line::from(Span::styled(trunc(&txt, w), style)));
        }
        f.render_widget(Paragraph::new(lines), inner);
    }

    fn draw_pinned_box(&mut self, f: &mut Frame, area: Rect) {
        let focused = self.dash_focus == "pinned";
        let total = self.pinned_rows.len();
        let vis = area.height.saturating_sub(2).max(1) as usize;
        self.dash_pin_scroll = clamp_scroll(self.dash_pin_cursor, self.dash_pin_scroll, total, vis);

        let pos = if total > vis {
            format!(" [{}-{}/{}]", self.dash_pin_scroll + 1, (self.dash_pin_scroll + vis).min(total), total)
        } else {
            String::new()
        };
        let border = if focused {
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        let footer = if focused { " Focused · a:Pin  p:Unpin " } else { " w:Focus " };
        let block = Block::default()
            .title(format!(" Pinned Domains ★ ({total}){pos} "))
            .title_bottom(Line::from(footer).right_aligned())
            .borders(Borders::ALL)
            .border_style(border);
        let inner = block.inner(area);
        f.render_widget(block, area);

        if self.pinned_rows.is_empty() {
            f.render_widget(
                Paragraph::new("No pinned domains. Press [a] or pin from [2] Tree.")
                    .style(Style::default().fg(Color::DarkGray)),
                inner,
            );
            return;
        }

        let w = inner.width as usize;
        let mut lines = Vec::new();
        for (i, p) in self.pinned_rows.iter().enumerate().skip(self.dash_pin_scroll).take(vis) {
            let sel = focused && i == self.dash_pin_cursor;
            let live_d = p.live_rx_bps + p.live_tx_bps;
            let spd = if live_d > 0.0 {
                format!("↓{}", format_speed(live_d))
            } else {
                "idle".to_string()
            };
            let right = format!("[{}] {} {}", p.bucket, spd, format_bytes(p.today_bytes as f64));
            let line = if right.chars().count() + 8 <= w {
                let avail = w - right.chars().count() - 1;
                format!("{:<avail$} {right}", trunc(&format!("★ {}", p.domain), avail))
            } else {
                trunc(&format!("★ {} {right}", p.domain), w)
            };
            let style = if sel {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Yellow)
            };
            lines.push(Line::from(Span::styled(line, style)));
        }
        f.render_widget(Paragraph::new(lines), inner);
    }

    fn draw_dash_right_box(&mut self, f: &mut Frame, area: Rect) {
        let vis = area.height.saturating_sub(2).max(1) as usize;
        if self.dash_right_mode == "logs" {
            let focused = self.dash_focus == "logs";
            self.dash_log_vis = vis;
            let total = self.logs.len();
            if self.dash_log_follow {
                self.dash_log_scroll = total.saturating_sub(vis);
            } else {
                self.dash_log_scroll = self.dash_log_scroll.min(total.saturating_sub(vis));
            }
            let tail = if self.dash_log_follow { "TAIL" } else { "PAUSED" };
            let border = if focused {
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            let block = Block::default()
                .title(format!(" Collector Logs [{tail}] [L:Tree] "))
                .title_bottom(Line::from(if focused { " h/l:Pan · 0:Reset · Up/Dn:Scroll " } else { " w:Focus Logs " }).right_aligned())
                .borders(Borders::ALL)
                .border_style(border);
            let inner = block.inner(area);
            f.render_widget(block, area);

            let w = inner.width as usize;
            let lines: Vec<Line> = self
                .logs
                .iter()
                .skip(self.dash_log_scroll)
                .take(vis)
                .map(|ln| {
                    Line::from(Span::styled(
                        slice_hscroll(ln, self.dash_log_hscroll, w),
                        Style::default().fg(Color::DarkGray),
                    ))
                })
                .collect();
            f.render_widget(Paragraph::new(lines), inner);
            return;
        }

        let focused = self.dash_focus == "tree";
        let rows = self.flatten_tree_rows();
        let total = rows.len();
        self.dash_tree_scroll = clamp_scroll(self.dash_tree_scroll, self.dash_tree_scroll, total, vis);
        let border = if focused {
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        let block = Block::default()
            .title(" Live Traffic Tree Preview [2:Expand  L:Logs] ")
            .title_bottom(Line::from(if focused { " Focused · Up/Dn:Scroll " } else { " w:Focus " }).right_aligned())
            .borders(Borders::ALL)
            .border_style(border);
        let inner = block.inner(area);
        f.render_widget(block, area);

        if rows.is_empty() {
            f.render_widget(
                Paragraph::new("Waiting for network traffic...").style(Style::default().fg(Color::DarkGray)),
                inner,
            );
            return;
        }

        let w = inner.width as usize;
        let mut lines = Vec::new();
        for r in rows.iter().skip(self.dash_tree_scroll).take(vis) {
            let star = if r.pinned { "★ " } else { "" };
            let btag = if r.kind == TreeRowKind::Service && !r.bucket.is_empty() {
                format!(" [{}]", r.bucket)
            } else {
                String::new()
            };
            let left = format!("{}{}{}{}", r.prefix, star, r.label, btag);
            let right = format_bytes(r.total_bytes as f64);
            let avail = w.saturating_sub(right.len() + 1).max(6);
            let txt = format!("{:<avail$} {right}", trunc(&left, avail));
            let style = if r.pinned {
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
            } else {
                match r.kind {
                    TreeRowKind::App => Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                    TreeRowKind::Service => Style::default().fg(Color::Cyan),
                    TreeRowKind::Domain => Style::default(),
                }
            };
            lines.push(Line::from(Span::styled(txt, style)));
        }
        f.render_widget(Paragraph::new(lines), inner);
    }

    fn draw_tree_tab(&mut self, f: &mut Frame, area: Rect) {
        let rows = self.flatten_tree_rows();
        let tf = tf_label(self.tree_timeframe);
        let filt = if self.tree_filter.is_empty() {
            String::new()
        } else {
            format!(" | Filter:'{}'", self.tree_filter)
        };
        let block = Block::default()
            .title(format!(
                " Traffic Tree [{tf}] (Sort:{}{filt}) — App → Webpage → Exact Domain ",
                self.tree_sort
            ))
            .title_bottom(Line::from(" Enter/Spc:Toggle  p:Pin  b:Assign Pool ").right_aligned())
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let inner = block.inner(area);
        f.render_widget(block, area);
        if inner.height < 2 {
            return;
        }

        let w = inner.width as usize;
        let hdr = if w >= 80 {
            let lw = w.saturating_sub(41);
            format!("{:<lw$} {:>10} {:>9} {:>9} {:>9}", "Hierarchy (App / Service / Domain)", "Live", "Down", "Up", "Total")
        } else if w >= 56 {
            let lw = w.saturating_sub(22);
            format!("{:<lw$} {:>10} {:>9}", "Hierarchy (App / Service / Domain)", "Live", "Total")
        } else {
            let lw = w.saturating_sub(11);
            format!("{:<lw$} {:>9}", "Hierarchy", "Total")
        };
        f.render_widget(
            Paragraph::new(hdr).style(Style::default().add_modifier(Modifier::BOLD)),
            Rect::new(inner.x, inner.y, inner.width, 1),
        );

        let list_area = Rect::new(inner.x, inner.y + 1, inner.width, inner.height - 1);
        self.hitboxes.tree_list = Some(list_area);
        if rows.is_empty() {
            f.render_widget(
                Paragraph::new("No traffic recorded in this window yet.").style(Style::default().fg(Color::DarkGray)),
                list_area,
            );
            return;
        }

        let vis = list_area.height as usize;
        self.tree_cursor = self.tree_cursor.min(rows.len() - 1);
        self.tree_scroll = clamp_scroll(self.tree_cursor, self.tree_scroll, rows.len(), vis);

        let mut lines = Vec::new();
        for (idx, r) in rows.iter().enumerate().skip(self.tree_scroll).take(vis) {
            let sel = idx == self.tree_cursor;
            let star = if r.pinned { "★ " } else { "" };
            let btag = if !r.bucket.is_empty() && r.kind != TreeRowKind::App {
                format!(" [{}]", r.bucket)
            } else {
                String::new()
            };
            let left = format!("{}{}{}{}", r.prefix, star, r.label, btag);
            let live_s = if r.live_bps > 0.0 {
                format_speed(r.live_bps)
            } else {
                "-".to_string()
            };
            let line = if w >= 80 {
                let lw = w.saturating_sub(41).max(8);
                format!(
                    "{:<lw$} {:>10} {:>9} {:>9} {:>9}",
                    trunc(&left, lw),
                    live_s,
                    format_bytes(r.rx_bytes as f64),
                    format_bytes(r.tx_bytes as f64),
                    format_bytes(r.total_bytes as f64)
                )
            } else if w >= 56 {
                let lw = w.saturating_sub(22).max(8);
                format!("{:<lw$} {:>10} {:>9}", trunc(&left, lw), live_s, format_bytes(r.total_bytes as f64))
            } else {
                let lw = w.saturating_sub(11).max(6);
                format!("{:<lw$} {:>9}", trunc(&left, lw), format_bytes(r.total_bytes as f64))
            };
            let style = if sel {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else if r.pinned {
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
            } else {
                match r.kind {
                    TreeRowKind::App => Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                    TreeRowKind::Service => Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                    TreeRowKind::Domain => Style::default(),
                }
            };
            lines.push(Line::from(Span::styled(line, style)));
        }
        f.render_widget(Paragraph::new(lines), list_area);
    }

    fn draw_pools_tab(&mut self, f: &mut Frame, area: Rect) {
        let panes = if area.width < 68 {
            Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
                .split(area)
        } else {
            Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
                .split(area)
        };
        let (left_area, right_area) = (panes[0], panes[1]);
        self.hitboxes.pools_left = Some(left_area);
        self.hitboxes.pools_right = Some(right_area);

        // Left: Usage Pools list
        let p_focus = self.pool_focus == "pools";
        let n_pools = self.pool_summaries.len();
        let inner_h = left_area.height.saturating_sub(2) as usize;
        let vis_pools = (inner_h + 1).max(1) / 3;
        let vis_pools = vis_pools.max(1);
        if n_pools > 0 {
            self.pool_cursor = self.pool_cursor.min(n_pools - 1);
            self.pool_scroll = clamp_scroll(self.pool_cursor, self.pool_scroll, n_pools, vis_pools);
        }
        let tf = tf_label(self.pool_timeframe);
        let pos = if n_pools > 0 {
            format!(" [{}/{}]", self.pool_cursor + 1, n_pools)
        } else {
            String::new()
        };
        let left_block = Block::default()
            .title(format!(" Usage Pools ({n_pools}) [{tf}]{pos} "))
            .title_bottom(
                Line::from(if p_focus {
                    " Focused · n:NewPool  e:Edit  Spc:On/Off  t:Range "
                } else {
                    " w:Focus Pools "
                })
                .right_aligned(),
            )
            .borders(Borders::ALL)
            .border_style(if p_focus {
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            });
        let left_inner = left_block.inner(left_area);
        f.render_widget(left_block, left_area);

        let lw = left_inner.width as usize;
        let mut left_lines = Vec::new();
        for (idx, s) in self
            .pool_summaries
            .iter()
            .enumerate()
            .skip(self.pool_scroll)
            .take(vis_pools)
        {
            let sel = p_focus && idx == self.pool_cursor;
            let st = if s.enabled { "ON" } else { "OFF" };
            let site_lbl = if s.site_count == 1 {
                "1 site".to_string()
            } else {
                format!("{} sites", s.site_count)
            };
            let line1 = format!("{} [{st}]  SSID:{}  ({site_lbl})", s.name, s.ssid);
            let bar_w = lw.saturating_sub(34).clamp(5, 10);
            let (line2, style2) = if s.has_cap {
                let bar = render_bar(s.cap_pct, bar_w);
                let l = format!(
                    "  {} {} / {} ({:.0}% cap)",
                    bar,
                    format_bytes(s.effective_used as f64),
                    format_bytes(s.quota_bytes as f64),
                    s.cap_pct
                );
                let st2 = if s.enabled { pct_style(s.cap_pct) } else { Style::default().fg(Color::DarkGray) };
                (l, st2)
            } else {
                let bar = render_bar(s.share_pct, bar_w);
                let l = format!(
                    "  {} {} ({:.0}%)  ↓{} ↑{}",
                    bar,
                    format_bytes(s.total_bytes as f64),
                    s.share_pct,
                    format_bytes(s.rx_bytes as f64),
                    format_bytes(s.tx_bytes as f64)
                );
                let st2 = if s.enabled && s.total_bytes > 0 {
                    Style::default().fg(Color::Green)
                } else {
                    Style::default().fg(Color::DarkGray)
                };
                (l, st2)
            };
            let style1 = if sel {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else if s.enabled {
                Style::default().add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            let l1_padded = if sel {
                format!("{:<lw$}", trunc(&line1, lw))
            } else {
                trunc(&line1, lw)
            };
            left_lines.push(Line::from(Span::styled(l1_padded, style1)));
            left_lines.push(Line::from(Span::styled(trunc(&line2, lw), style2)));
            left_lines.push(Line::raw(""));
        }
        f.render_widget(Paragraph::new(left_lines), left_inner);

        // Right: Contributing Webpages (default) or Rules in selected pool
        let r_focus = !p_focus;
        let sel_pool_name = self.selected_pool_name();
        let r_vis = right_area.height.saturating_sub(2).max(1) as usize;
        let rw = right_area.width.saturating_sub(2) as usize;

        if self.pool_right_mode == "rules" {
            let rules = self.selected_pool_rules().to_vec();
            let n = rules.len();
            if n > 0 {
                self.rule_cursor = self.rule_cursor.min(n - 1);
                self.rule_scroll = clamp_scroll(self.rule_cursor, self.rule_scroll, n, r_vis);
            }
            let pos = if n > 0 { format!(" [{}/{}]", self.rule_cursor + 1, n) } else { String::new() };
            let rblock = Block::default()
                .title(format!(" Rules in {sel_pool_name} ({n}){pos} [v:Sites] "))
                .title_bottom(
                    Line::from(if r_focus {
                        " Focused · +:Add  x:Del Custom  v:Sites "
                    } else {
                        " w:Focus  v:Sites "
                    })
                    .right_aligned(),
                )
                .borders(Borders::ALL)
                .border_style(if r_focus {
                    Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::DarkGray)
                });
            let rinner = rblock.inner(right_area);
            f.render_widget(rblock, right_area);

            if rules.is_empty() {
                let hint = if sel_pool_name == DEFAULT_POOL {
                    "Catches all unmatched traffic."
                } else {
                    "Press [+] to add domains or [e] to edit pool."
                };
                f.render_widget(
                    Paragraph::new(vec![
                        Line::from(Span::styled(
                            format!("No explicit rules in {sel_pool_name}."),
                            Style::default().fg(Color::DarkGray),
                        )),
                        Line::from(Span::styled(hint, Style::default().fg(Color::DarkGray))),
                    ]),
                    rinner,
                );
            } else {
                let pat_w = (rw / 2).clamp(10, 24);
                let lines: Vec<Line> = rules
                    .iter()
                    .enumerate()
                    .skip(self.rule_scroll)
                    .take(r_vis)
                    .map(|(i, rule)| {
                        let sel = r_focus && i == self.rule_cursor;
                        let tag = if rule.custom { "[custom]" } else { "[built-in]" };
                        let txt = format!("{:<pat_w$} -> {} {tag}", trunc(&rule.pattern, pat_w), rule.service);
                        let st = if sel {
                            Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                        } else if rule.custom {
                            Style::default().fg(Color::Cyan)
                        } else {
                            Style::default().fg(Color::DarkGray)
                        };
                        let s = if sel { format!("{:<rw$}", trunc(&txt, rw)) } else { trunc(&txt, rw) };
                        Line::from(Span::styled(s, st))
                    })
                    .collect();
                f.render_widget(Paragraph::new(lines), rinner);
            }
        } else {
            let svcs = self
                .pool_summaries
                .get(self.pool_cursor)
                .map(|s| s.services.clone())
                .unwrap_or_default();
            let n = svcs.len();
            if n > 0 {
                self.detail_cursor = self.detail_cursor.min(n - 1);
                self.detail_scroll = clamp_scroll(self.detail_cursor, self.detail_scroll, n, r_vis);
            }
            let pos = if n > 0 { format!(" [{}/{}]", self.detail_cursor + 1, n) } else { String::new() };
            let rblock = Block::default()
                .title(format!(" Webpages in {sel_pool_name} ({n}){pos} [v:Rules] "))
                .title_bottom(
                    Line::from(if r_focus {
                        " Focused · +:Add Site  v:Rules  t:Range "
                    } else {
                        " w:Focus  v:Rules "
                    })
                    .right_aligned(),
                )
                .borders(Borders::ALL)
                .border_style(if r_focus {
                    Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::DarkGray)
                });
            let rinner = rblock.inner(right_area);
            f.render_widget(rblock, right_area);

            if svcs.is_empty() {
                f.render_widget(
                    Paragraph::new(vec![
                        Line::from(Span::styled(
                            format!("No webpages recorded in {sel_pool_name} ({tf})."),
                            Style::default().fg(Color::DarkGray),
                        )),
                        Line::from(Span::styled(
                            "Press [+] to add domains, [n] for Custom Pool Maker, or [v] for Rules.",
                            Style::default().fg(Color::DarkGray),
                        )),
                    ]),
                    rinner,
                );
            } else {
                let lines: Vec<Line> = svcs
                    .iter()
                    .enumerate()
                    .skip(self.detail_scroll)
                    .take(r_vis)
                    .map(|(i, svc)| {
                        let sel = r_focus && i == self.detail_cursor;
                        let dom_tag = if svc.domains.len() > 1 {
                            format!(" ({}d)", svc.domains.len())
                        } else {
                            String::new()
                        };
                        let right = if rw >= 40 {
                            format!(
                                "{:>9} ↓{:>8}",
                                format_bytes(svc.total_bytes as f64),
                                format_bytes(svc.rx_bytes as f64)
                            )
                        } else {
                            format!("{:>9}", format_bytes(svc.total_bytes as f64))
                        };
                        let avail = rw.saturating_sub(right.chars().count() + 1).max(8);
                        let left = trunc(&format!("{}{dom_tag}", svc.service), avail);
                        let line = format!("{:<avail$} {right}", left);
                        let st = if sel {
                            Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                        } else if i == 0 {
                            Style::default().fg(Color::Green)
                        } else {
                            Style::default()
                        };
                        Line::from(Span::styled(line, st))
                    })
                    .collect();
                f.render_widget(Paragraph::new(lines), rinner);
            }
        }
    }

    fn draw_history_tab(&mut self, f: &mut Frame, area: Rect) {
        let opts = self.history_filter_options();
        let fname = opts
            .iter()
            .find(|(_, flt)| flt == &self.hist_filter)
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| "All Traffic".to_string());
        let block = Block::default()
            .title(format!(
                " History [{}] — Filter: {fname} ",
                self.hist_granularity.to_ascii_uppercase()
            ))
            .title_bottom(Line::from(" m:Mode (Hourly/Daily/Monthly)  f:Filter  e:Export CSV ").right_aligned())
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let inner = block.inner(area);
        f.render_widget(block, area);

        if self.history_series.is_empty() {
            f.render_widget(
                Paragraph::new("No history data yet.").style(Style::default().fg(Color::DarkGray)),
                inner,
            );
            return;
        }

        let chart_h = ((inner.height as usize) / 3).clamp(3, 8);
        let totals: Vec<f64> = self.history_series.iter().map(|(_, rx, tx)| (*rx + *tx) as f64).collect();
        let peak = totals.iter().copied().fold(1024.0_f64, f64::max);
        let braille_rows = render_braille_area(&totals, (inner.width as usize).saturating_sub(2).max(10), chart_h, Some(peak), false);

        let mut lines: Vec<Line> = braille_rows
            .into_iter()
            .map(|r| Line::from(Span::styled(r, Style::default().fg(Color::Cyan))))
            .collect();
        lines.push(Line::raw(""));

        let vis = (inner.height as usize).saturating_sub(chart_h + 1).max(1);
        self.hist_scroll = self.hist_scroll.min(self.history_series.len().saturating_sub(vis));
        let w = inner.width as usize;
        let bar_w = w.saturating_sub(44).max(4);
        for (lbl, rx, tx) in self.history_series.iter().skip(self.hist_scroll).take(vis) {
            let tot = *rx + *tx;
            let pct = if peak > 0.0 { (tot as f64 / peak) * 100.0 } else { 0.0 };
            let txt = if w >= 56 {
                format!(
                    "{:<6} ↓{:>9}  ↑{:>9}  Σ{:>9}  {}",
                    lbl,
                    format_bytes(*rx as f64),
                    format_bytes(*tx as f64),
                    format_bytes(tot as f64),
                    render_bar(pct, bar_w)
                )
            } else {
                format!("{:<5} Σ{:>9} {}", lbl, format_bytes(tot as f64), render_bar(pct, w.saturating_sub(20).max(4)))
            };
            let st = if tot > 0 {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            lines.push(Line::from(Span::styled(trunc(&txt, w), st)));
        }
        f.render_widget(Paragraph::new(lines), inner);
    }

    fn draw_service_tab(&mut self, f: &mut Frame, area: Rect) {
        let top_h = (area.height / 2).clamp(6, 10);
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(top_h), Constraint::Min(4)])
            .split(area);

        let top_block = Block::default()
            .title(" Collector Service & Capture Diagnostics ")
            .title_bottom(Line::from(" S:Start  T:Stop  R:Restart  E:Enable ").right_aligned())
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan));
        let top_inner = top_block.inner(split[0]);
        f.render_widget(top_block, split[0]);

        let ls = self.live_stats.as_ref();
        let sni_txt = if ls.map(|l| l.sniffer_active).unwrap_or(false) {
            "ACTIVE (capturing DNS + TLS SNI + /proc apps)".to_string()
        } else {
            format!(
                "OFF — {}",
                ls.map(|l| l.sniffer_error.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("run collector service with CAP_NET_RAW for App->Domain tree")
            )
        };
        let diag_lines = vec![
            Line::raw(format!(
                "Unit       : {} ({}) | Active: {} | Enabled: {}",
                self.service_status.unit,
                self.service_status.scope,
                self.service_status.active,
                self.service_status.enabled
            )),
            Line::raw(format!(
                "Database   : {} ({})",
                self.store.db_path,
                if self.store.can_write() { "writable" } else { "read-only" }
            )),
            Line::raw(format!("Packet SNI : {sni_txt}")),
            Line::raw(format!(
                "Counters   : DNS answers cached={} | TLS SNI captured={}",
                ls.map(|l| l.dns_hits).unwrap_or(0),
                ls.map(|l| l.sni_hits).unwrap_or(0)
            )),
            Line::raw("Hyprland   : bind = SUPER, D, exec, ~/.local/share/netusage/toggle-netusage.sh"),
            Line::raw("Engine     : Native Rust (ratatui + rusqlite + AF_PACKET)"),
        ];
        f.render_widget(Paragraph::new(diag_lines), top_inner);

        let vis = split[1].height.saturating_sub(2).max(1) as usize;
        self.svc_log_vis = vis;
        let total = self.logs.len();
        if self.svc_log_follow {
            self.svc_log_scroll = total.saturating_sub(vis);
        } else {
            self.svc_log_scroll = self.svc_log_scroll.min(total.saturating_sub(vis));
        }
        let tail = if self.svc_log_follow { "TAIL" } else { "PAUSED" };
        let bot_block = Block::default()
            .title(format!(" Service Logs (journalctl) [{tail}] "))
            .title_bottom(Line::from(" h/l:Pan · 0:Reset · Up/Dn/Home/End:Scroll ").right_aligned())
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let bot_inner = bot_block.inner(split[1]);
        f.render_widget(bot_block, split[1]);

        let bw = bot_inner.width as usize;
        let log_lines: Vec<Line> = self
            .logs
            .iter()
            .skip(self.svc_log_scroll)
            .take(vis)
            .map(|ln| {
                Line::from(Span::styled(
                    slice_hscroll(ln, self.svc_log_hscroll, bw),
                    Style::default().fg(Color::DarkGray),
                ))
            })
            .collect();
        f.render_widget(Paragraph::new(log_lines), bot_inner);
    }

    fn draw_modal(&self, f: &mut Frame, area: Rect, modal: &ModalState) {
        match modal {
            ModalState::Help { scroll } => {
                let raw = help_lines();
                let rect = centered_rect(area, 78.min(area.width.saturating_sub(4)), (raw.len() as u16 + 2).min(area.height.saturating_sub(2)));
                f.render_widget(Clear, rect);
                let block = Block::default()
                    .title(" netusage Keyboard Reference ")
                    .title_bottom(Line::from(" Up/Dn:Scroll · Any key:Close ").right_aligned())
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
                let inner = block.inner(rect);
                f.render_widget(block, rect);
                let vis = inner.height as usize;
                let lines: Vec<Line> = raw
                    .iter()
                    .skip((*scroll).min(raw.len().saturating_sub(vis)))
                    .take(vis)
                    .map(|l| {
                        let is_hdr = l.ends_with(':') && !l.starts_with(' ');
                        if is_hdr {
                            Line::from(Span::styled(*l, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
                        } else {
                            Line::raw(*l)
                        }
                    })
                    .collect();
                f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
            }
            ModalState::Input {
                title,
                prompt,
                value,
                ..
            } => {
                let w = ((prompt.len() as u16 + 8).max(52)).min(area.width.saturating_sub(4));
                let rect = centered_rect(area, w, 7);
                f.render_widget(Clear, rect);
                let block = Block::default()
                    .title(format!(" {title} "))
                    .title_bottom(Line::from(" Enter:Confirm   Esc:Cancel ").right_aligned())
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
                let inner = block.inner(rect);
                f.render_widget(block, rect);
                let iw = inner.width as usize;
                let field_txt = format!("{value}_");
                let shown = if field_txt.chars().count() > iw {
                    field_txt.chars().skip(field_txt.chars().count() - iw).collect()
                } else {
                    format!("{field_txt:<iw$}")
                };
                let lines = vec![
                    Line::raw(""),
                    Line::from(Span::styled(trunc(prompt, iw), Style::default().add_modifier(Modifier::BOLD))),
                    Line::from(Span::styled(shown, Style::default().fg(Color::Black).bg(Color::Cyan))),
                ];
                f.render_widget(Paragraph::new(lines), inner);
            }
            ModalState::Choice {
                title,
                options,
                cursor,
                ..
            } => {
                let max_opt = options.iter().map(|s| s.len()).max().unwrap_or(24) as u16;
                let w = (max_opt + 10).max(46).min(area.width.saturating_sub(4));
                let h = (options.len() as u16 + 4).min(area.height.saturating_sub(4)).max(6);
                let rect = centered_rect(area, w, h);
                f.render_widget(Clear, rect);
                let block = Block::default()
                    .title(format!(" {title} "))
                    .title_bottom(Line::from(" Up/Dn:Select  Enter:OK  Esc:Cancel ").right_aligned())
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
                let inner = block.inner(rect);
                f.render_widget(block, rect);
                let vis = inner.height as usize;
                let scroll = clamp_scroll(*cursor, 0, options.len(), vis);
                let iw = inner.width as usize;
                let lines: Vec<Line> = options
                    .iter()
                    .enumerate()
                    .skip(scroll)
                    .take(vis)
                    .map(|(i, opt)| {
                        let sel = i == *cursor;
                        let prefix = if sel { "▶ " } else { "  " };
                        let txt = format!("{:<iw$}", trunc(&format!("{prefix}{opt}"), iw));
                        let st = if sel {
                            Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        };
                        Line::from(Span::styled(txt, st))
                    })
                    .collect();
                f.render_widget(Paragraph::new(lines), inner);
            }
            ModalState::MultiSelect {
                title,
                items,
                selected,
                filter,
                filtering,
                cursor,
                scroll,
                ..
            } => {
                let w = area.width.saturating_sub(8).max(44).min(area.width.saturating_sub(2));
                let h = (items.len() as u16 + 5).min(area.height.saturating_sub(4)).max(8);
                let rect = centered_rect(area, w, h);
                f.render_widget(Clear, rect);
                let q = filter.trim().to_ascii_lowercase();
                let visible: Vec<&(String, String)> = items
                    .iter()
                    .filter(|(v, l)| {
                        q.is_empty()
                            || v.to_ascii_lowercase().contains(&q)
                            || l.to_ascii_lowercase().contains(&q)
                    })
                    .collect();

                let mut t = format!(" {title} ({} selected) ", selected.len());
                if *filtering {
                    t.push_str(&format!("[/{filter}_] "));
                } else if !q.is_empty() {
                    t.push_str(&format!("[/{q}] "));
                }
                let foot = if *filtering {
                    " Type to filter · Enter/Esc:Done filtering "
                } else {
                    " Spc:Toggle  /:Filter  Enter:Done  Esc:Skip "
                };
                let block = Block::default()
                    .title(t)
                    .title_bottom(Line::from(foot).right_aligned())
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
                let inner = block.inner(rect);
                f.render_widget(block, rect);

                let vis = inner.height as usize;
                let iw = inner.width as usize;
                if visible.is_empty() {
                    f.render_widget(
                        Paragraph::new("No matching domains/webpages.").style(Style::default().fg(Color::DarkGray)),
                        inner,
                    );
                } else {
                    let eff_scroll = clamp_scroll(*cursor, *scroll, visible.len(), vis);
                    let lines: Vec<Line> = visible
                        .iter()
                        .enumerate()
                        .skip(eff_scroll)
                        .take(vis)
                        .map(|(i, (val, lbl))| {
                            let is_sel = selected.contains(val);
                            let mark = if is_sel { "[x]" } else { "[ ]" };
                            let txt = format!("{:<iw$}", trunc(&format!("{mark} {lbl}"), iw));
                            let st = if i == *cursor {
                                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                            } else if is_sel {
                                Style::default().fg(Color::Green)
                            } else {
                                Style::default()
                            };
                            Line::from(Span::styled(txt, st))
                        })
                        .collect();
                    f.render_widget(Paragraph::new(lines), inner);
                }
            }
        }
    }
}

pub fn run_tui(db_path: Option<&str>, stats_path: Option<&str>, compact: bool) -> Result<(), String> {
    let mut app = TuiApp::new(db_path, stats_path, compact)?;
    app.kick_bg_refresh(false, true);

    enable_raw_mode().map_err(|e| format!("enable_raw_mode: {e}"))?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)
        .map_err(|e| format!("terminal enter failed: {e}"))?;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(|e| format!("terminal init: {e}"))?;

    let run_res = (|| -> Result<(), String> {
        loop {
            app.poll_bg_snapshots();
            if app.last_live_refresh.elapsed() >= Duration::from_secs(1) {
                app.refresh_live();
            }
            if app.last_db_refresh.elapsed() >= Duration::from_secs(3) {
                app.kick_bg_refresh(false, false);
            }

            terminal
                .draw(|f| app.draw(f))
                .map_err(|e| format!("draw error: {e}"))?;

            if event::poll(Duration::from_millis(50)).map_err(|e| format!("poll error: {e}"))? {
                match event::read().map_err(|e| format!("read event: {e}"))? {
                    Event::Key(ke) if ke.kind == KeyEventKind::Press => {
                        if app.handle_key(ke.code, ke.modifiers) {
                            break;
                        }
                    }
                    Event::Mouse(me) => app.handle_mouse(me),
                    Event::Resize(_, _) => {}
                    _ => {}
                }
            }
        }
        Ok(())
    })();

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableMouseCapture);
    let _ = terminal.show_cursor();
    run_res
}

// --- Pure UI helpers ---

fn tf_label(tf: &str) -> &'static str {
    match tf {
        "all" | "cycle" => "All-time",
        "today" => "Today",
        "24h" => "24h",
        "7d" => "7d",
        "30d" => "30d",
        _ => "All-time",
    }
}

fn pct_style(pct: f64) -> Style {
    if pct >= 90.0 {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else if pct >= 75.0 {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
    }
}

fn clamp_scroll(cursor: usize, scroll: usize, total: usize, visible: usize) -> usize {
    if total <= visible || visible == 0 {
        return 0;
    }
    let max_off = total - visible;
    let mut s = scroll.min(max_off);
    if cursor < s {
        s = cursor;
    } else if cursor >= s + visible {
        s = cursor + 1 - visible;
    }
    s.min(max_off)
}

fn trunc(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let mut out: String = text.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn slice_hscroll(line: &str, hscroll: usize, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let chars: Vec<char> = line.chars().collect();
    if chars.len() <= width {
        return line.to_string();
    }
    let max_off = chars.len() - width;
    let off = hscroll.min(max_off);
    let mut seg: Vec<char> = chars[off..off + width].to_vec();
    if off > 0 && !seg.is_empty() {
        seg[0] = '…';
    }
    if off + width < chars.len() && !seg.is_empty() {
        let last = seg.len() - 1;
        seg[last] = '…';
    }
    seg.into_iter().collect()
}

fn centered_rect(area: Rect, w: u16, h: u16) -> Rect {
    let bw = w.min(area.width);
    let bh = h.min(area.height);
    let x = area.x + area.width.saturating_sub(bw) / 2;
    let y = area.y + area.height.saturating_sub(bh) / 2;
    Rect::new(x, y, bw, bh)
}

fn rect_contains(r: Rect, x: u16, y: u16) -> bool {
    x >= r.x && x < r.x.saturating_add(r.width) && y >= r.y && y < r.y.saturating_add(r.height)
}

fn help_lines() -> Vec<&'static str> {
    vec![
        "Global:",
        "  1-5, Tab, Shift+Tab    Switch tabs (Dashboard, Tree, Pools, History, Service)",
        "  Up/Dn, PgUp/PgDn, Hm   Scroll lists, trees, logs, and history",
        "  h, l (<, >), 0         Pan focused logs horizontally (0 resets to col 0)",
        "  Mouse                  Click tabs/panes/rows, wheel scroll",
        "  ?, r, q                Toggle help modal, Force refresh, Quit cleanly",
        "",
        "Dashboard [1]:",
        "  w, L                   Switch focus (Pinned / Tree / Logs), Toggle Tree/Logs",
        "  v, c                   Cycle graph (Split / Down / Up), Toggle Compact widget",
        "  a, p                   Pin exact domain, Unpin selected",
        "",
        "Traffic Tree [2]:",
        "  Enter, Space, L/R      Collapse or expand App / Service node",
        "  p, a, b                Pin domain, Add manual pin, Assign to pool / New pool",
        "  t, s, /, Esc           Timeframe (Today/24h/7d/30d/All), Sort, Filter, Clear",
        "",
        "Usage Pools [3]:",
        "  w, v, t                Focus Pools/Details, Toggle Webpages/Rules, Timeframe",
        "  n, e, Space, x         Custom Pool Maker, Edit pool (hidden cap), On/Off, Del",
        "  +                      Add custom domain/wildcard rule to selected pool",
        "",
        "History [4]:",
        "  m, f, e                Hourly/Daily/Monthly, Cycle filter, Export CSV",
        "",
        "Service [5]:",
        "  S, T, R, E             Start, Stop, Restart, Enable systemd collector unit",
    ]
}
