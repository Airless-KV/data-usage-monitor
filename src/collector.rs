//! Native Rust Linux network collector:
//! - `/sys/class/net` monotonic counters
//! - NetworkManager Wi-Fi SSID resolution (`nmcli`)
//! - Raw `AF_PACKET` DNS + TLS ClientHello SNI sniffer
//! - `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` socket-to-app correlator

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CStr;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::alerts::{evaluate_and_dispatch_alerts, send_desktop_notification};
use crate::pools::classify_domain;
use crate::service::{LiveDomainStats, LiveStats, SpeedSample};
use crate::store::{resolve_stats_path, UsageStore};

// --- Packet Parsers (DNS + TLS ClientHello SNI + IPv4/IPv6 TCP/UDP) ---

fn decode_dns_name(buf: &[u8], mut offset: usize) -> (String, usize) {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut orig_next = offset;
    let mut seen = HashSet::new();
    let len = buf.len();

    while offset < len {
        if !seen.insert(offset) {
            break;
        }
        let ln = buf[offset] as usize;
        if ln == 0 {
            if !jumped {
                orig_next = offset + 1;
            }
            break;
        }
        if (ln & 0xC0) == 0xC0 {
            if offset + 1 >= len {
                break;
            }
            let ptr = ((ln & 0x3F) << 8) | (buf[offset + 1] as usize);
            if !jumped {
                orig_next = offset + 2;
            }
            offset = ptr;
            jumped = true;
            continue;
        }
        if ln > 63 || offset + 1 + ln > len {
            break;
        }
        let part = String::from_utf8_lossy(&buf[offset + 1..offset + 1 + ln]).to_ascii_lowercase();
        if !part.is_empty() {
            labels.push(part);
        }
        offset += 1 + ln;
    }

    (labels.join("."), orig_next)
}

/// Parses a DNS UDP response payload into `(question_domain, [(ip_str, ttl_sec), ...])`.
pub fn parse_dns_response(payload: &[u8]) -> (String, Vec<(String, u64)>) {
    if payload.len() < 12 {
        return (String::new(), Vec::new());
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let ancount = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    if (flags & 0x8000) == 0 || ancount == 0 {
        return (String::new(), Vec::new());
    }

    let mut offset = 12usize;
    let mut qname = String::new();
    for i in 0..qdcount.min(8) {
        let (name, next_off) = decode_dns_name(payload, offset);
        offset = next_off;
        if i == 0 {
            qname = name;
        }
        if offset + 4 > payload.len() {
            return (qname, Vec::new());
        }
        offset += 4;
    }

    let mut results = Vec::new();
    for _ in 0..ancount.min(64) {
        if offset >= payload.len() {
            break;
        }
        let (ans_name, next_off) = decode_dns_name(payload, offset);
        offset = next_off;
        if offset + 10 > payload.len() {
            break;
        }
        let rtype = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let rclass = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]);
        let ttl = u32::from_be_bytes([
            payload[offset + 4],
            payload[offset + 5],
            payload[offset + 6],
            payload[offset + 7],
        ]) as u64;
        let rdlen = u16::from_be_bytes([payload[offset + 8], payload[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > payload.len() {
            break;
        }
        let rdata = &payload[offset..offset + rdlen];
        offset += rdlen;
        if rclass != 1 {
            continue;
        }
        let clamped_ttl = ttl.clamp(30, 86400);
        if rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
            results.push((ip.to_string(), clamped_ttl));
        } else if rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            let ip = Ipv6Addr::from(octets);
            results.push((ip.to_string(), clamped_ttl));
        } else if qname.is_empty() && !ans_name.is_empty() {
            qname = ans_name;
        }
    }

    (qname, results)
}

/// Extracts the TLS SNI hostname from a TCP TLS ClientHello payload, or `None`.
pub fn parse_tls_client_hello_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 43 {
        return None;
    }
    if payload[0] != 0x16 || payload[5] != 0x01 {
        return None;
    }
    let mut pos = 9 + 2 + 32; // handshake hdr + client_version + random
    if pos >= payload.len() {
        return None;
    }
    let sid_len = payload[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= payload.len() {
        return None;
    }
    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let end = payload.len().min(pos + ext_total);

    while pos + 4 <= end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
            let mut s_pos = pos + 2;
            let s_end = (pos + ext_len).min(s_pos + list_len);
            while s_pos + 3 <= s_end {
                let name_type = payload[s_pos];
                let name_len = u16::from_be_bytes([payload[s_pos + 1], payload[s_pos + 2]]) as usize;
                s_pos += 3;
                if s_pos + name_len > s_end {
                    break;
                }
                if name_type == 0 {
                    let sni = String::from_utf8_lossy(&payload[s_pos..s_pos + name_len])
                        .trim()
                        .to_ascii_lowercase();
                    if !sni.is_empty() {
                        return Some(sni);
                    }
                }
                s_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

#[derive(Debug, Clone)]
pub struct ParsedPacket<'a> {
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub proto: &'static str,
    pub total_len: u64,
    pub l4_payload: &'a [u8],
}

/// Parses an Ethernet (or raw IP) frame into IPv4/IPv6 TCP/UDP metadata + L4 payload slice.
pub fn parse_ip_packet(raw: &[u8], has_eth: bool) -> Option<ParsedPacket<'_>> {
    let mut offset = 0usize;
    if has_eth {
        if raw.len() < 14 {
            return None;
        }
        let mut eth_type = u16::from_be_bytes([raw[12], raw[13]]);
        offset = 14;
        if eth_type == 0x8100 && raw.len() >= 18 {
            eth_type = u16::from_be_bytes([raw[16], raw[17]]);
            offset = 18;
        }
        if eth_type != 0x0800 && eth_type != 0x86DD {
            return None;
        }
    }
    if offset >= raw.len() {
        return None;
    }

    let ver = raw[offset] >> 4;
    let (src_ip, dst_ip, proto_num, total_len, l4_off) = if ver == 4 {
        if raw.len() < offset + 20 {
            return None;
        }
        let ihl = ((raw[offset] & 0x0F) as usize) * 4;
        if ihl < 20 || raw.len() < offset + ihl {
            return None;
        }
        let tlen = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]) as u64;
        let proto = raw[offset + 9];
        let sip = Ipv4Addr::new(raw[offset + 12], raw[offset + 13], raw[offset + 14], raw[offset + 15]);
        let dip = Ipv4Addr::new(raw[offset + 16], raw[offset + 17], raw[offset + 18], raw[offset + 19]);
        (sip.to_string(), dip.to_string(), proto, tlen, offset + ihl)
    } else if ver == 6 {
        if raw.len() < offset + 40 {
            return None;
        }
        let plen = u16::from_be_bytes([raw[offset + 4], raw[offset + 5]]) as u64;
        let proto = raw[offset + 6];
        let mut s_oct = [0u8; 16];
        let mut d_oct = [0u8; 16];
        s_oct.copy_from_slice(&raw[offset + 8..offset + 24]);
        d_oct.copy_from_slice(&raw[offset + 24..offset + 40]);
        (
            Ipv6Addr::from(s_oct).to_string(),
            Ipv6Addr::from(d_oct).to_string(),
            proto,
            40 + plen,
            offset + 40,
        )
    } else {
        return None;
    };

    if proto_num == 6 {
        if raw.len() < l4_off + 20 {
            return None;
        }
        let src_port = u16::from_be_bytes([raw[l4_off], raw[l4_off + 1]]);
        let dst_port = u16::from_be_bytes([raw[l4_off + 2], raw[l4_off + 3]]);
        let data_off = (((raw[l4_off + 12] >> 4) as usize) * 4).max(20);
        let l4_payload = if l4_off + data_off <= raw.len() {
            &raw[l4_off + data_off..]
        } else {
            &[]
        };
        return Some(ParsedPacket {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            proto: "tcp",
            total_len,
            l4_payload,
        });
    }

    if proto_num == 17 {
        if raw.len() < l4_off + 8 {
            return None;
        }
        let src_port = u16::from_be_bytes([raw[l4_off], raw[l4_off + 1]]);
        let dst_port = u16::from_be_bytes([raw[l4_off + 2], raw[l4_off + 3]]);
        let l4_payload = &raw[l4_off + 8..];
        return Some(ParsedPacket {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            proto: "udp",
            total_len,
            l4_payload,
        });
    }

    None
}

// --- `/proc` Socket-to-App Correlator ---

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn decode_proc_ip_port(hex_addr: &str, is_v6: bool) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let raw = decode_hex_bytes(ip_hex)?;
    if !is_v6 {
        if raw.len() != 4 {
            return None;
        }
        let ip = Ipv4Addr::new(raw[3], raw[2], raw[1], raw[0]);
        return Some((ip.to_string(), port));
    }
    if raw.len() != 16 {
        return None;
    }
    let mut octets = [0u8; 16];
    for w in 0..4 {
        let base = w * 4;
        octets[base] = raw[base + 3];
        octets[base + 1] = raw[base + 2];
        octets[base + 2] = raw[base + 1];
        octets[base + 3] = raw[base];
    }
    let ip6 = Ipv6Addr::from(octets);
    if let Some(v4) = ip6.to_ipv4_mapped() {
        return Some((v4.to_string(), port));
    }
    Some((ip6.to_string(), port))
}

fn normalize_app_name(pid: &str) -> String {
    if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
        if let Some(s) = exe.to_str() {
            let trimmed = s.split(' ').next().unwrap_or(s);
            if let Some(base) = Path::new(trimmed).file_name().and_then(|n| n.to_str()) {
                return match base {
                    "google-chrome" | "chrome" => "chrome".to_string(),
                    "firefox" | "firefox-bin" => "firefox".to_string(),
                    "chromium" | "chromium-browser" => "chromium".to_string(),
                    other if !other.is_empty() => other.to_string(),
                    _ => "unknown".to_string(),
                };
            }
        }
    }
    if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
        let c = comm.trim();
        if !c.is_empty() {
            return c.to_string();
        }
    }
    "unknown".to_string()
}

type SocketTuple = (&'static str, u16, String, u16);

#[derive(Default)]
struct SocketMaps {
    tuple_to_app: HashMap<SocketTuple, String>,
    lport_to_app: HashMap<(&'static str, u16), String>,
}

pub struct ProcSocketMapper {
    maps: Mutex<SocketMaps>,
    last_refresh: Mutex<Option<Instant>>,
}

impl Default for ProcSocketMapper {
    fn default() -> Self {
        Self {
            maps: Mutex::new(SocketMaps::default()),
            last_refresh: Mutex::new(None),
        }
    }
}

impl ProcSocketMapper {
    pub fn refresh(&self, force: bool) {
        {
            let mut last = self.last_refresh.lock().unwrap();
            if !force {
                if let Some(t) = *last {
                    if t.elapsed() < Duration::from_millis(1500) {
                        return;
                    }
                }
            }
            *last = Some(Instant::now());
        }

        let mut inode_to_tuples: HashMap<String, Vec<SocketTuple>> = HashMap::new();
        for &(fname, proto, is_v6) in &[
            ("/proc/net/tcp", "tcp", false),
            ("/proc/net/tcp6", "tcp", true),
            ("/proc/net/udp", "udp", false),
            ("/proc/net/udp6", "udp", true),
        ] {
            let content = match fs::read_to_string(fname) {
                Ok(c) => c,
                Err(_) => continue,
            };
            for line in content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 10 {
                    continue;
                }
                let inode = cols[9];
                if inode == "0" {
                    continue;
                }
                if let (Some((_, lport)), Some((rip, rport))) =
                    (decode_proc_ip_port(cols[1], is_v6), decode_proc_ip_port(cols[2], is_v6))
                {
                    inode_to_tuples
                        .entry(inode.to_string())
                        .or_default()
                        .push((proto, lport, rip, rport));
                }
            }
        }
        if inode_to_tuples.is_empty() {
            return;
        }

        let mut tuple_map = HashMap::new();
        let mut lport_map = HashMap::new();
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let pid = match name.to_str() {
                    Some(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s,
                    _ => continue,
                };
                let fd_dir = format!("/proc/{pid}/fd");
                let fds = match fs::read_dir(&fd_dir) {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                let mut app_name: Option<String> = None;
                for fd_ent in fds.flatten() {
                    let target = match fs::read_link(fd_ent.path()) {
                        Ok(t) => t,
                        Err(_) => continue,
                    };
                    let t_str = match target.to_str() {
                        Some(s) => s,
                        None => continue,
                    };
                    let inode = match t_str.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                        Some(i) => i,
                        None => continue,
                    };
                    if let Some(tuples) = inode_to_tuples.get(inode) {
                        let app = app_name.get_or_insert_with(|| normalize_app_name(pid)).clone();
                        for tup in tuples {
                            tuple_map.insert(tup.clone(), app.clone());
                            lport_map.insert((tup.0, tup.1), app.clone());
                        }
                    }
                }
            }
        }

        let mut maps = self.maps.lock().unwrap();
        maps.tuple_to_app = tuple_map;
        maps.lport_to_app = lport_map;
    }

    pub fn lookup(&self, proto: &'static str, local_port: u16, remote_ip: &str, remote_port: u16) -> String {
        let maps = self.maps.lock().unwrap();
        if let Some(hit) = maps
            .tuple_to_app
            .get(&(proto, local_port, remote_ip.to_string(), remote_port))
        {
            return hit.clone();
        }
        maps.lport_to_app
            .get(&(proto, local_port))
            .cloned()
            .unwrap_or_else(|| "system".to_string())
    }
}

// --- NetworkManager & Sysfs Interface Discovery ---

pub fn read_sysfs_interfaces() -> HashMap<String, (u64, u64, String)> {
    let mut out = HashMap::new();
    let entries = match fs::read_dir("/sys/class/net") {
        Ok(e) => e,
        Err(_) => return out,
    };
    for ent in entries.flatten() {
        let iface = match ent.file_name().into_string() {
            Ok(s) => s,
            Err(_) => continue,
        };
        if iface == "lo" || iface.starts_with("p2p-dev-") {
            continue;
        }
        let base = Path::new("/sys/class/net").join(&iface);
        let rx = fs::read_to_string(base.join("statistics/rx_bytes"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let tx = fs::read_to_string(base.join("statistics/tx_bytes"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        if let (Some(rx), Some(tx)) = (rx, tx) {
            let state = fs::read_to_string(base.join("operstate"))
                .map(|s| {
                    let st = s.trim();
                    if st.is_empty() { "unknown".to_string() } else { st.to_string() }
                })
                .unwrap_or_else(|_| "unknown".to_string());
            out.insert(iface, (rx, tx, state));
        }
    }
    out
}

pub fn split_nmcli_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            field.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ':' {
            fields.push(std::mem::take(&mut field));
        } else {
            field.push(ch);
        }
    }
    if escaped {
        field.push('\\');
    }
    fields.push(field);
    fields
}

pub fn query_nm_connections() -> HashMap<String, (String, String)> {
    let out = match Command::new("nmcli")
        .args(["-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "dev"])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        _ => return HashMap::new(),
    };
    let mut mapping = HashMap::new();
    for line in out.lines() {
        let parts = split_nmcli_row(line);
        if parts.len() < 4 {
            continue;
        }
        let (dev, dtype, state, conn) = (&parts[0], &parts[1], &parts[2], &parts[3]);
        if dev.is_empty() || dev == "lo" {
            continue;
        }
        if state.starts_with("connected") && !conn.is_empty() {
            let mut network_name = conn.clone();
            if dtype.eq_ignore_ascii_case("wifi") || dtype.eq_ignore_ascii_case("802-11-wireless") {
                network_name = format!("Profile: {conn} (SSID unavailable)");
                if let Ok(ssid_out) = Command::new("nmcli")
                    .args(["-g", "802-11-wireless.ssid", "connection", "show", "id", conn])
                    .output()
                {
                    if ssid_out.status.success() {
                        let s = String::from_utf8_lossy(&ssid_out.stdout).trim().to_string();
                        if !s.is_empty() {
                            network_name = s;
                        }
                    }
                }
            }
            mapping.insert(dev.clone(), (network_name, dtype.clone()));
        }
    }
    mapping
}

pub fn get_local_ips() -> HashSet<String> {
    let mut ips = HashSet::new();
    ips.insert("127.0.0.1".to_string());
    ips.insert("::1".to_string());
    if let Ok(out) = Command::new("ip").args(["-o", "addr", "show"]).output() {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                for (i, &tok) in cols.iter().enumerate() {
                    if (tok == "inet" || tok == "inet6") && i + 1 < cols.len() {
                        if let Some(ip_str) = cols[i + 1].split('/').next() {
                            if ip_str.parse::<IpAddr>().is_ok() {
                                ips.insert(ip_str.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    ips
}

fn ifindex_to_name(ifindex: u32, cache: &mut HashMap<u32, String>) -> String {
    if let Some(name) = cache.get(&ifindex) {
        return name.clone();
    }
    let mut buf = [0u8; libc::IF_NAMESIZE];
    let name = unsafe {
        let ptr = libc::if_indextoname(ifindex, buf.as_mut_ptr() as *mut libc::c_char);
        if ptr.is_null() {
            "unknown".to_string()
        } else {
            CStr::from_ptr(ptr).to_string_lossy().to_string()
        }
    };
    cache.insert(ifindex, name.clone());
    name
}

// --- Collector Daemon ---

struct SharedSnifferState {
    ip_domain_cache: HashMap<String, (String, f64)>,
    flow_domain_cache: HashMap<SocketTuple, String>,
    pending_flow_bytes: HashMap<(String, String, String), (u64, u64)>,
    local_ips: HashSet<String>,
}

pub struct NetworkCollector {
    pub store: UsageStore,
    pub stats_path: String,
    pub enable_sniffer: bool,
    sock_mapper: Arc<ProcSocketMapper>,
    stop: Arc<AtomicBool>,
    shared: Arc<Mutex<SharedSnifferState>>,
    pub sniffer_active: bool,
    pub sniffer_error: String,
    dns_hits: Arc<AtomicU64>,
    sni_hits: Arc<AtomicU64>,
    speed_history: VecDeque<SpeedSample>,
    nm_cache: HashMap<String, (String, String)>,
    nm_last: f64,
    last_alert_ts: f64,
}

impl NetworkCollector {
    pub fn new(
        db_path: Option<&str>,
        stats_path: Option<&str>,
        enable_sniffer: bool,
    ) -> Result<Self, String> {
        let store = UsageStore::new(db_path)?;
        let stats_p = resolve_stats_path(stats_path);
        let local_ips = get_local_ips();
        Ok(Self {
            store,
            stats_path: stats_p,
            enable_sniffer,
            sock_mapper: Arc::new(ProcSocketMapper::default()),
            stop: Arc::new(AtomicBool::new(false)),
            shared: Arc::new(Mutex::new(SharedSnifferState {
                ip_domain_cache: HashMap::new(),
                flow_domain_cache: HashMap::new(),
                pending_flow_bytes: HashMap::new(),
                local_ips,
            })),
            sniffer_active: false,
            sniffer_error: String::new(),
            dns_hits: Arc::new(AtomicU64::new(0)),
            sni_hits: Arc::new(AtomicU64::new(0)),
            speed_history: VecDeque::with_capacity(60),
            nm_cache: HashMap::new(),
            nm_last: 0.0,
            last_alert_ts: 0.0,
        })
    }

    fn start_sniffer(&mut self) -> Option<thread::JoinHandle<()>> {
        if !self.enable_sniffer {
            return None;
        }
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW,
                (0x0003u16).to_be() as libc::c_int,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            self.sniffer_active = false;
            self.sniffer_error = if err.raw_os_error() == Some(libc::EPERM)
                || err.raw_os_error() == Some(libc::EACCES)
            {
                "No CAP_NET_RAW/root (interface-only fallback)".to_string()
            } else {
                err.to_string()
            };
            return None;
        }

        // 500ms receive timeout so thread notices stop signal cleanly
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 500_000,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        self.sniffer_active = true;
        self.sniffer_error.clear();

        let stop = Arc::clone(&self.stop);
        let shared = Arc::clone(&self.shared);
        let sock_mapper = Arc::clone(&self.sock_mapper);
        let dns_hits = Arc::clone(&self.dns_hits);
        let sni_hits = Arc::clone(&self.sni_hits);

        let handle = thread::Builder::new()
            .name("netusage-sniffer".to_string())
            .spawn(move || {
                let mut buf = vec![0u8; 65535];
                let mut if_cache: HashMap<u32, String> = HashMap::new();
                while !stop.load(Ordering::Relaxed) {
                    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                    let mut addr_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                    let n = unsafe {
                        libc::recvfrom(
                            fd,
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                            0,
                            &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                            &mut addr_len,
                        )
                    };
                    if n <= 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EAGAIN)
                            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                            || err.raw_os_error() == Some(libc::EINTR)
                        {
                            continue;
                        }
                        break;
                    }

                    let iface = ifindex_to_name(sll.sll_ifindex as u32, &mut if_cache);
                    if iface == "lo" {
                        continue;
                    }

                    let parsed = match parse_ip_packet(&buf[..n as usize], true) {
                        Some(p) => p,
                        None => continue,
                    };

                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs_f64())
                        .unwrap_or(0.0);

                    // DNS response tracking
                    if parsed.proto == "udp" && parsed.src_port == 53 && !parsed.l4_payload.is_empty() {
                        let (qname, answers) = parse_dns_response(parsed.l4_payload);
                        if !qname.is_empty() && !answers.is_empty() {
                            dns_hits.fetch_add(1, Ordering::Relaxed);
                            let mut st = shared.lock().unwrap();
                            for (ans_ip, ttl) in answers {
                                st.ip_domain_cache.insert(ans_ip, (qname.clone(), now + ttl as f64));
                            }
                        }
                    }

                    // Direction check
                    let (is_rx, lport, rip, rport) = {
                        let st = shared.lock().unwrap();
                        let dst_local = st.local_ips.contains(&parsed.dst_ip);
                        let src_local = st.local_ips.contains(&parsed.src_ip);
                        if dst_local && !src_local {
                            (true, parsed.dst_port, parsed.src_ip.clone(), parsed.src_port)
                        } else if src_local && !dst_local {
                            (false, parsed.src_port, parsed.dst_ip.clone(), parsed.dst_port)
                        } else {
                            continue;
                        }
                    };

                    let flow_key: SocketTuple = (parsed.proto, lport, rip.clone(), rport);

                    // TLS ClientHello SNI tracking on outgoing TLS handshakes
                    if !is_rx && parsed.proto == "tcp" && rport == 443 && !parsed.l4_payload.is_empty() {
                        if let Some(sni) = parse_tls_client_hello_sni(parsed.l4_payload) {
                            sni_hits.fetch_add(1, Ordering::Relaxed);
                            let mut st = shared.lock().unwrap();
                            st.flow_domain_cache.insert(flow_key.clone(), sni.clone());
                            st.ip_domain_cache.insert(rip.clone(), (sni, now + 600.0));
                        }
                    }

                    let app_name = sock_mapper.lookup(parsed.proto, lport, &rip, rport);
                    let mut st = shared.lock().unwrap();
                    let dom = st
                        .flow_domain_cache
                        .get(&flow_key)
                        .cloned()
                        .or_else(|| {
                            st.ip_domain_cache
                                .get(&rip)
                                .and_then(|(d, exp)| if *exp >= now { Some(d.clone()) } else { None })
                        })
                        .unwrap_or_else(|| "uncategorized".to_string());

                    let slot = st
                        .pending_flow_bytes
                        .entry((iface, app_name, dom))
                        .or_insert((0, 0));
                    if is_rx {
                        slot.0 += parsed.total_len;
                    } else {
                        slot.1 += parsed.total_len;
                    }

                    // Periodic memory cap for long-running daemon
                    if st.flow_domain_cache.len() > 8192 {
                        st.flow_domain_cache.clear();
                    }
                    if st.ip_domain_cache.len() > 8192 {
                        st.ip_domain_cache.retain(|_, (_, exp)| *exp >= now);
                    }
                }
                unsafe {
                    libc::close(fd);
                }
            })
            .ok();

        handle
    }

    fn write_live_stats(&self, payload: &LiveStats) {
        let p = Path::new(&self.stats_path);
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let tmp = format!("{}.tmp", self.stats_path);
        if let Ok(json_str) = serde_json::to_string(payload) {
            if fs::write(&tmp, json_str).is_ok() {
                if fs::rename(&tmp, &self.stats_path).is_ok() && unsafe { libc::geteuid() } == 0 {
                    let _ = fs::set_permissions(&self.stats_path, fs::Permissions::from_mode(0o644));
                }
            }
        }
    }

    pub fn step(&mut self, now_ts: Option<f64>) -> Result<LiveStats, String> {
        let ts = now_ts.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0)
        });
        if (ts - self.nm_last) >= 2.0 {
            self.nm_cache = query_nm_connections();
            let ips = get_local_ips();
            self.shared.lock().unwrap().local_ips = ips;
            self.nm_last = ts;
        }
        self.sock_mapper.refresh(false);

        let ifaces = read_sysfs_interfaces();
        let flow_snapshot: HashMap<(String, String, String), (u64, u64)> = {
            let mut st = self.shared.lock().unwrap();
            std::mem::take(&mut st.pending_flow_bytes)
        };

        let mut records_by_iface: HashMap<String, Vec<(String, String, u64, u64)>> = HashMap::new();
        let mut captured_totals: HashMap<String, (u64, u64)> = HashMap::new();
        let mut live_domains_acc: HashMap<String, (f64, f64, HashSet<String>, String)> = HashMap::new();
        let rules = self.store.list_domain_rules().unwrap_or_default();

        for ((f_iface, app_name, dom), (rx_b, tx_b)) in flow_snapshot {
            records_by_iface
                .entry(f_iface.clone())
                .or_default()
                .push((app_name.clone(), dom.clone(), rx_b, tx_b));
            let ct = captured_totals.entry(f_iface).or_insert((0, 0));
            ct.0 += rx_b;
            ct.1 += tx_b;
            if dom != "uncategorized" {
                let bucket = classify_domain(&dom, &rules).1;
                let ent = live_domains_acc
                    .entry(dom)
                    .or_insert_with(|| (0.0, 0.0, HashSet::new(), bucket));
                ent.0 += rx_b as f64;
                ent.1 += tx_b as f64;
                ent.2.insert(app_name);
            }
        }

        let mut total_rx_bps = 0.0;
        let mut total_tx_bps = 0.0;
        let mut primary_iface = String::new();
        let mut primary_ssid = "disconnected".to_string();
        let mut primary_type = "none".to_string();

        let mut sorted_ifaces: Vec<_> = ifaces.into_iter().collect();
        sorted_ifaces.sort_by(|a, b| a.0.cmp(&b.0));

        for (iface, (curr_rx, curr_tx, state)) in sorted_ifaces {
            let (dx_rx, dx_tx) =
                self.store
                    .update_interface_counter(&iface, curr_rx, curr_tx, Some(ts as i64))?;
            total_rx_bps += dx_rx as f64;
            total_tx_bps += dx_tx as f64;

            let (ssid, dtype) = self.nm_cache.get(&iface).cloned().unwrap_or_else(|| {
                (
                    if state == "up" {
                        iface.clone()
                    } else {
                        "disconnected".to_string()
                    },
                    "unknown".to_string(),
                )
            });

            if state == "up" && (primary_iface.is_empty() || ssid != "disconnected") {
                primary_iface = iface.clone();
                primary_ssid = ssid.clone();
                primary_type = dtype;
            }

            let (cap_rx, cap_tx) = captured_totals.get(&iface).copied().unwrap_or((0, 0));
            let rem_rx = dx_rx.saturating_sub(cap_rx);
            let rem_tx = dx_tx.saturating_sub(cap_tx);
            let mut recs = records_by_iface.remove(&iface).unwrap_or_default();
            if rem_rx > 0 || rem_tx > 0 {
                recs.push(("system".to_string(), "uncategorized".to_string(), rem_rx, rem_tx));
            }
            if !recs.is_empty() {
                self.store.record_traffic(ts as i64, &ssid, &iface, &recs)?;
            }
        }

        if self.speed_history.len() == 60 {
            self.speed_history.pop_front();
        }
        self.speed_history.push_back(SpeedSample {
            ts: ts as i64,
            rx_bps: total_rx_bps,
            tx_bps: total_tx_bps,
        });

        let mut live_domains = HashMap::new();
        for (dom, (rx, tx, apps_set, bucket)) in live_domains_acc {
            let mut apps_vec: Vec<_> = apps_set.into_iter().collect();
            apps_vec.sort();
            live_domains.insert(
                dom,
                LiveDomainStats {
                    rx_bps: rx,
                    tx_bps: tx,
                    apps: apps_vec.join(","),
                    bucket,
                },
            );
        }

        let payload = LiveStats {
            timestamp: ts,
            pid: Some(std::process::id()),
            primary_iface,
            primary_ssid,
            primary_type,
            rx_bps: total_rx_bps,
            tx_bps: total_tx_bps,
            speed_history: self.speed_history.iter().cloned().collect(),
            live_domains,
            sniffer_active: self.sniffer_active,
            sniffer_error: self.sniffer_error.clone(),
            dns_hits: self.dns_hits.load(Ordering::Relaxed),
            sni_hits: self.sni_hits.load(Ordering::Relaxed),
            stale: false,
        };
        self.write_live_stats(&payload);

        if (ts - self.last_alert_ts) >= 10.0 {
            let _ = evaluate_and_dispatch_alerts(&self.store, Some(ts as i64), send_desktop_notification);
            self.last_alert_ts = ts;
        }

        Ok(payload)
    }

    pub fn run_forever(&mut self) {
        let stop_flag = Arc::clone(&self.stop);
        let _ = ctrlc::set_handler(move || {
            stop_flag.store(true, Ordering::SeqCst);
        });

        let sniffer_handle = self.start_sniffer();
        println!(
            "[collector] Started (db={}, sniffer={})",
            self.store.db_path,
            if self.sniffer_active {
                "ON".to_string()
            } else {
                format!("OFF: {}", self.sniffer_error)
            }
        );

        while !self.stop.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            if let Err(e) = self.step(None) {
                eprintln!("[collector] Tick error: {e}");
            }
            let elapsed = t0.elapsed();
            if elapsed < Duration::from_secs(1) {
                let mut remaining = Duration::from_secs(1) - elapsed;
                while remaining > Duration::ZERO && !self.stop.load(Ordering::Relaxed) {
                    let slp = remaining.min(Duration::from_millis(100));
                    thread::sleep(slp);
                    remaining = remaining.saturating_sub(slp);
                }
            }
        }
        if let Some(h) = sniffer_handle {
            let _ = h.join();
        }
        println!("[collector] Stopped cleanly.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dns_response(domain: &str, ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&0x8180u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        for part in domain.split('.') {
            pkt.push(part.len() as u8);
            pkt.extend_from_slice(part.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0xC00Cu16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&ip);
        pkt
    }

    fn build_tls_client_hello(hostname: &str) -> Vec<u8> {
        let hb = hostname.as_bytes();
        let mut sni_entry = vec![0u8];
        sni_entry.extend_from_slice(&(hb.len() as u16).to_be_bytes());
        sni_entry.extend_from_slice(hb);
        let mut sni_list = Vec::new();
        sni_list.extend_from_slice(&(sni_entry.len() as u16).to_be_bytes());
        sni_list.extend_from_slice(&sni_entry);
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0u16.to_be_bytes());
        sni_ext.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(&sni_list);
        let mut exts = Vec::new();
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[1u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&exts);

        let blen = body.len() as u32;
        let mut hs = vec![1u8, ((blen >> 16) & 0xFF) as u8, ((blen >> 8) & 0xFF) as u8, (blen & 0xFF) as u8];
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16u8, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn test_dns_and_sni_and_nmcli_parsers() {
        let dns = build_dns_response("rr3---sn.googlevideo.com", [142, 250, 199, 78], 300);
        let (qname, answers) = parse_dns_response(&dns);
        assert_eq!(qname, "rr3---sn.googlevideo.com");
        assert_eq!(answers, vec![("142.250.199.78".to_string(), 300)]);

        let hello = build_tls_client_hello("www.facebook.com");
        assert_eq!(parse_tls_client_hello_sni(&hello).as_deref(), Some("www.facebook.com"));

        assert_eq!(
            split_nmcli_row("wlan0:wifi:connected:Phone\\: hotspot"),
            vec!["wlan0", "wifi", "connected", "Phone: hotspot"]
        );
    }
}
