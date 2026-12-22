//! dns — 域名粒度出口白名单 + DNS 劫持审计 + DoH/DoT 缓解（M3 W11 / M3-Q8，ADR-20）。
//!
//! 机制（ADR-20 / ADR-21 / FR-3.2b / FR-3.4）：
//!   - 每沙箱 netns 内由节点级 resolver 监听 `172.16.0.1:5353`（UDP+TCP）；nftfw 的
//!     `set_dns_redirect` 把沙箱内所有 53 流量 DNAT 到该 resolver（DNS 劫持）。
//!   - resolver 只放行白名单域名（裸域匹配自身+子域；`*.example.com` 只匹配子域；`*` 全放行），
//!     非白名单回 REFUSED；允许域名的 A 解析结果经 [`SetTracker`] 做差量，动态写/撤沙箱
//!     nft `dns4` 集合（[`nftfw::Sandbox::add_dns_ip`] / `remove_dns_ip`），与 allow 规则咬合。
//!   - 所有 DNS 查询写入审计（[`crate::audit::record_dns`]），allow/deny/allow-empty/error
//!     四类 decision，可查（FR-3.4）。
//!   - DoH/DoT 缓解：由 nftfw 的 `set_dns_redirect` 默认拒绝知名公共 DoH 端点 TCP/443
//!     （[`DEFAULT_DOH_IPS`]）与 DoT 853；本模块只负责提供端点列表与调用入口。
//!
//! 已知限制（ADR-20，须文档化）：共享 CDN IP 会放大放行范围；DoH 缓解不完全（未列名的
//! DoH 端点仍可能绕过）；TTL/CDN 漂移由 resolver 持续重解析消化（[`SetTracker`] 负责过期与
//! 引用计数，避免多域共享 IP 时提前撤销）。
//!
//! 纯逻辑（域名归一/白名单匹配/集合差量/DNS wire 编解码）不依赖特权，可单测；
//! [`reconcile`] 与 [`DnsResolver::start`] 需 root（netns/nft/ip）。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sl_store::{SqliteStore, Store};

use crate::nftfw;

/// 每个 sandbox netns 内 resolver 固定监听端口（netns 隔离，各实例互不冲突）。
pub const RESOLVER_PORT: u16 = 5353;

/// 与 `netlive::GW_IP` 对齐（netlive 里为私有常量，此处按约定重写为同值）。
const GW_IP: &str = "172.16.0.1";

/// 知名公共 DoH 端点 IPv4 列表（ADR-20：默认拒绝这些 IP 的 TCP/443）。
pub const DEFAULT_DOH_IPS: &[&str] = &[
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
    "76.76.2.0", "76.76.10.0", "185.222.222.222", "45.11.45.11",
];

/// DNS resolver 配置（每沙箱一份）。
#[derive(Clone)]
pub struct DnsCfg {
    pub sandbox_id: String,
    pub netns: String,              // 具名 netns，如 "sl-ab12cd"
    pub table: String,              // per-sandbox nft table 名
    pub root: bool,                 // 是否 root 直呼 nft
    pub hook_forward: bool,         // 与 nftfw::FwCfg 一致
    pub allow_domains: Vec<String>, // 白名单（裸域匹配自身+子域；"*.example.com" 只匹配子域；"*" 全放行）
    /// 测试/对账用覆盖解析表：domain -> IPv4 列表（优先于真实上游解析，免外网依赖）
    pub overrides: BTreeMap<String, Vec<String>>,
    pub upstream: Option<String>, // 可选上游 DNS "ip:port"；缺省 SL_DNS_UPSTREAM 或 /etc/resolv.conf 或 1.1.1.1:53
    pub store: Option<Arc<dyn Store>>, // DNS 审计写入
    pub audit_actor: Option<String>, // 显式 actor；缺省按 store 里 sandbox/<id>/project 查，再缺省 "-"
}

// ============================================================================
// 1. 纯逻辑：域名归一、白名单匹配、动态 IP 集合差量
// ============================================================================

/// 域名归一：去首尾空白、转小写、去尾部点。
pub fn normalize_domain(s: &str) -> String {
    s.trim().to_ascii_lowercase().trim_end_matches('.').to_string()
}

/// 判断 host 是否命中白名单。
///   - allow 含 `"*"` → 全放行
///   - 裸域 `example.com` 匹配自身及任意子域
///   - `*.example.com`（或 `.example.com`）只匹配子域，不匹配 apex
///   - 大小写/尾点不敏感
pub fn domain_allowed(host: &str, allow: &[String]) -> bool {
    let host = normalize_domain(host);
    if host.is_empty() {
        return allow.iter().any(|p| normalize_domain(p) == "*");
    }
    for raw in allow {
        let pat = normalize_domain(raw);
        if pat.is_empty() {
            continue;
        }
        if pat == "*" {
            return true;
        }
        if let Some(suffix) = pat.strip_prefix("*.").or_else(|| pat.strip_prefix('.')) {
            // 只匹配子域：host 须以 ".<suffix>" 结尾（apex 本身不匹配）
            if !suffix.is_empty() && host.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if host == pat || host.ends_with(&format!(".{pat}")) {
            return true;
        }
    }
    false
}

/// 动态 IP 集合跟踪器：维护 `domain -> (IP 列表, 过期时间)` 与已下发 IP 集合。
/// 支持 TTL 过期与 CDN/TTL 漂移；同一 IP 被多个未过期 domain 引用时不会提前撤销。
pub struct SetTracker {
    /// domain（归一后） -> (解析到的 IPv4 列表, 过期 unix 秒)
    entries: HashMap<String, (Vec<Ipv4Addr>, u64)>,
    /// 已下发到 nft 的 IP 集合（计算差量用）
    published: BTreeSet<Ipv4Addr>,
}

impl SetTracker {
    pub fn new() -> Self {
        SetTracker { entries: HashMap::new(), published: BTreeSet::new() }
    }

    /// 刷新某域名的解析结果，返回 (需 add 到 nft 的 IP, 需从 nft remove 的 IP)。
    pub fn refresh(
        &mut self,
        domain: &str,
        ips: Vec<Ipv4Addr>,
        ttl_secs: u64,
        now: u64,
    ) -> (Vec<Ipv4Addr>, Vec<Ipv4Addr>) {
        let key = normalize_domain(domain);
        // ① 清理已过期条目（expires_at <= now）
        self.entries.retain(|_, (_, exp)| *exp > now);
        // ② 去重后写入/覆盖该域名的结果
        let mut uniq: Vec<Ipv4Addr> = Vec::new();
        for ip in ips {
            if !uniq.contains(&ip) {
                uniq.push(ip);
            }
        }
        let expires_at = now.saturating_add(ttl_secs);
        if expires_at > now {
            self.entries.insert(key, (uniq, expires_at));
        } else {
            self.entries.remove(&key);
        }
        // ③ 所有未过期 domain 的 IP 并集（引用计数语义）
        let desired = self.desired_set(now);
        // ④ 与已下发集合做差量
        let adds: Vec<Ipv4Addr> = desired.difference(&self.published).copied().collect();
        let removes: Vec<Ipv4Addr> = self.published.difference(&desired).copied().collect();
        self.published = desired;
        (adds, removes)
    }

    /// 后台定时清理：回收已过期域名，返回 (需 add, 需 remove)（通常 add 为空）。
    pub fn sweep(&mut self, now: u64) -> (Vec<Ipv4Addr>, Vec<Ipv4Addr>) {
        self.entries.retain(|_, (_, exp)| *exp > now);
        let desired = self.desired_set(now);
        let adds: Vec<Ipv4Addr> = desired.difference(&self.published).copied().collect();
        let removes: Vec<Ipv4Addr> = self.published.difference(&desired).copied().collect();
        self.published = desired;
        (adds, removes)
    }

    fn desired_set(&self, now: u64) -> BTreeSet<Ipv4Addr> {
        let mut desired: BTreeSet<Ipv4Addr> = BTreeSet::new();
        for (list, exp) in self.entries.values() {
            if *exp > now {
                for ip in list {
                    desired.insert(*ip);
                }
            }
        }
        desired
    }
}

impl Default for SetTracker {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// 2. DNS wire 协议（手写，无新依赖）
// ============================================================================

/// 解析出的 DNS 查询（仅 header + 第一个 question）。
pub struct DnsQuery {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    #[allow(dead_code)]
    pub qclass: u16,
    /// 原始 question 字节（供响应原样回填）
    pub question_bytes: Vec<u8>,
}

/// 解析 DNS 查询报文：header + 第一个 question（QNAME 标签 / QTYPE / QCLASS）。
pub fn parse_query(buf: &[u8]) -> Result<DnsQuery, String> {
    if buf.len() < 12 {
        return Err("DNS 查询过短（<12 字节）".into());
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount == 0 {
        return Err("DNS 查询无 question".into());
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        if pos >= buf.len() {
            return Err("DNS QNAME 截断".into());
        }
        let len = buf[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 != 0 {
            return Err("DNS 查询 QNAME 不支持压缩指针".into());
        }
        if len > 63 {
            return Err("DNS label 超长".into());
        }
        pos += 1;
        if pos + len > buf.len() {
            return Err("DNS label 截断".into());
        }
        let label = std::str::from_utf8(&buf[pos..pos + len])
            .map_err(|_| "DNS label 非法 UTF-8".to_string())?;
        labels.push(label.to_string());
        pos += len;
        if labels.len() > 128 {
            return Err("DNS QNAME 过长".into());
        }
    }
    if pos + 4 > buf.len() {
        return Err("DNS question 截断（QTYPE/QCLASS）".into());
    }
    let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    let qclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
    pos += 4;
    Ok(DnsQuery {
        id,
        flags,
        qname: labels.join("."),
        qtype,
        qclass,
        question_bytes: buf[12..pos].to_vec(),
    })
}

/// 构造 DNS 响应：QR=1、保留 RD、RA=1、RCODE；question 原样回填；
/// answer 使用 0xC00C 压缩指针，type A(1)、class IN(1)、TTL、rdlength=4、4 字节 IPv4。
fn build_response(q: &DnsQuery, rcode: u8, answers: &[(Ipv4Addr, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + q.question_bytes.len() + answers.len() * 16);
    // header
    out.extend_from_slice(&q.id.to_be_bytes());
    let flags: u16 = 0x8000 // QR=1（响应）
        | (q.flags & 0x0100) // 保留 RD 位
        | 0x0080 // RA=1
        | (rcode as u16 & 0x000F);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    // question 原样
    out.extend_from_slice(&q.question_bytes);
    // answers
    for (ip, ttl) in answers {
        out.extend_from_slice(&[0xC0, 0x0C]); // name 指针 → offset 12
        out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&ttl.to_be_bytes()); // TTL
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        out.extend_from_slice(&ip.octets());
    }
    out
}

/// 跳过 DNS 报文中的名字（支持标签与 0xC0 压缩指针），返回名字之后的偏移。
fn skip_name(buf: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut hops = 0usize;
    loop {
        if pos >= buf.len() {
            return Err("DNS 名字截断".into());
        }
        let b = buf[pos];
        match b & 0xC0 {
            0x00 => {
                if b == 0 {
                    return Ok(pos + 1);
                }
                let len = b as usize;
                if len > 63 {
                    return Err("DNS label 超长".into());
                }
                pos += 1 + len;
                if pos > buf.len() {
                    return Err("DNS label 截断".into());
                }
            }
            0xC0 => {
                if pos + 2 > buf.len() {
                    return Err("DNS 压缩指针截断".into());
                }
                // 名字在指针处终止，指针占 2 字节
                return Ok(pos + 2);
            }
            _ => return Err("DNS 非法标签位".into()),
        }
        hops += 1;
        if hops > 128 {
            return Err("DNS 名字过长".into());
        }
    }
}

/// 解析后的 DNS 响应（rcode + 去重 A 记录）。
struct ParsedResponse {
    id: u16,
    rcode: u8,
    answers: Vec<Ipv4Addr>,
}

/// 解析 DNS 响应：跳过 question 与 CNAME 等非 A 记录，收集所有 A 记录（正确处理压缩名）。
fn parse_response(buf: &[u8]) -> Result<ParsedResponse, String> {
    if buf.len() < 12 {
        return Err("DNS 响应过短".into());
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_name(buf, pos)?;
        if pos + 4 > buf.len() {
            return Err("DNS question 截断".into());
        }
        pos += 4;
    }
    let mut answers: Vec<Ipv4Addr> = Vec::new();
    for _ in 0..ancount {
        pos = skip_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return Err("DNS answer 截断".into());
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            return Err("DNS rdata 截断".into());
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            if !answers.contains(&ip) {
                answers.push(ip);
            }
        }
        pos += rdlen;
    }
    Ok(ParsedResponse { id, rcode, answers })
}

// ============================================================================
// 3. 上游解析与探针
// ============================================================================

static QUERY_SEQ: AtomicU16 = AtomicU16::new(0);

/// 生成 DNS 查询 ID（时间纳秒 + 原子计数，免 rand 依赖）。
fn query_id() -> u16 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let seq = QUERY_SEQ.fetch_add(1, Ordering::Relaxed) as u32;
    ((nanos ^ seq.wrapping_mul(0x9e37)) & 0xFFFF) as u16
}

/// 构造标准 A 查询报文（RD=1，QTYPE=A，QCLASS=IN）。
fn build_a_query(id: u16, domain: &str) -> Result<Vec<u8>, String> {
    let d = normalize_domain(domain);
    if d.is_empty() {
        return Err("域名为空".into());
    }
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in d.split('.') {
        if label.is_empty() {
            return Err(format!("域名含空标签: {domain}"));
        }
        if label.len() > 63 {
            return Err(format!("域名标签超长: {label}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Ok(out)
}

/// 解析上游地址（"ip:port"；缺端口补 :53）。
fn parse_upstream_addr(upstream: &str) -> Result<SocketAddr, String> {
    use std::net::ToSocketAddrs;
    let s = upstream.trim();
    if s.is_empty() {
        return Err("上游 DNS 地址为空".into());
    }
    let with_port = if s.parse::<Ipv6Addr>().is_ok() {
        format!("[{s}]:53")
    } else if s.contains(':') {
        s.to_string()
    } else {
        format!("{s}:53")
    };
    with_port
        .to_socket_addrs()
        .map_err(|e| format!("解析上游地址 {upstream} 失败: {e}"))?
        .next()
        .ok_or_else(|| format!("上游地址 {upstream} 无可用结果"))
}

/// 默认上游：SL_DNS_UPSTREAM → /etc/resolv.conf 第一个 nameserver（补 :53）→ 1.1.1.1:53。
fn default_upstream() -> String {
    if let Ok(v) = std::env::var("SL_DNS_UPSTREAM") {
        let v = v.trim().to_string();
        if !v.is_empty() {
            if v.parse::<Ipv6Addr>().is_ok() {
                return format!("[{v}]:53");
            }
            return if v.contains(':') { v } else { format!("{v}:53") };
        }
    }
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.trim();
            let mut it = line.split_whitespace();
            if it.next() == Some("nameserver") {
                if let Some(ip) = it.next() {
                    if !ip.is_empty() {
                        if ip.parse::<Ipv6Addr>().is_ok() {
                            return format!("[{ip}]:53");
                        }
                        return format!("{ip}:53");
                    }
                }
            }
        }
    }
    "1.1.1.1:53".to_string()
}

/// 向 `upstream`（"ip:port"）发 UDP DNS A 查询（RD=1，2 秒超时），返回去重 IPv4 列表。
pub fn resolve_a(domain: &str, upstream: &str) -> Result<Vec<Ipv4Addr>, String> {
    let server = parse_upstream_addr(upstream)?;
    let id = query_id();
    let q = build_a_query(id, domain)?;
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("bind 上游 UDP 失败: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| format!("设上游读超时失败: {e}"))?;
    sock.send_to(&q, server).map_err(|e| format!("发送上游查询失败: {e}"))?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).map_err(|e| format!("等上游响应失败: {e}"))?;
    let resp = parse_response(&buf[..n])?;
    if resp.id != id {
        return Err(format!("上游响应 id 不匹配（期望 {id}，得 {}）", resp.id));
    }
    if resp.rcode != 0 {
        return Err(format!("上游返回 rcode={}", resp.rcode));
    }
    Ok(resp.answers)
}

/// 隐藏子命令探针（被 `ip netns exec` 拉起）：向 server 发 UDP A 查询并打印结果。
/// 打印一行 `rcode=<n> ips=<ip,ip>`；退出码：
///   rcode==0 且有 A 记录 → 0；rcode==0 无记录 → 4；REFUSED(5) → 3；其它/网络错 → 1；参数错 → 2。
pub fn dns_probe(server: &str, domain: &str) -> i32 {
    let server_addr = match parse_upstream_addr(server) {
        Ok(a) => a,
        Err(_) => return 2,
    };
    let id = query_id();
    let q = match build_a_query(id, domain) {
        Ok(q) => q,
        Err(_) => return 2,
    };
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return 1,
    };
    if sock.set_read_timeout(Some(Duration::from_secs(2))).is_err() {
        return 1;
    }
    if sock.send_to(&q, server_addr).is_err() {
        return 1;
    }
    let mut buf = [0u8; 4096];
    let n = match sock.recv_from(&mut buf) {
        Ok((n, _)) => n,
        Err(_) => return 1,
    };
    let resp = match parse_response(&buf[..n]) {
        Ok(r) => r,
        Err(_) => return 1,
    };
    if resp.id != id {
        return 1;
    }
    let ips: Vec<String> = resp.answers.iter().map(|ip| ip.to_string()).collect();
    println!("rcode={} ips={}", resp.rcode, ips.join(","));
    if resp.rcode == 5 {
        3
    } else if resp.rcode == 0 {
        if ips.is_empty() {
            4
        } else {
            0
        }
    } else {
        1
    }
}

// ============================================================================
// 4. 解析器服务
// ============================================================================

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        6 => "SOA".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        65 => "HTTPS".to_string(),
        other => format!("TYPE{other}"),
    }
}

/// 在目标 netns 内执行绑定闭包，完成后无条件切回原 netns。
fn bind_in_netns<T>(netns: &str, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let orig = std::fs::File::open("/proc/self/ns/net")
        .map_err(|e| format!("打开当前 netns 失败: {e}"))?;
    let path = format!("/var/run/netns/{netns}");
    let target = std::fs::File::open(&path)
        .map_err(|e| format!("打开 netns {path} 失败: {e}"))?;
    if unsafe { libc::setns(target.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(format!("setns 进入 {netns} 失败: {}", std::io::Error::last_os_error()));
    }
    let out = f();
    if unsafe { libc::setns(orig.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        let back_err = std::io::Error::last_os_error();
        return match out {
            Ok(_) => Err(format!("setns 切回原 netns 失败: {back_err}")),
            Err(e) => Err(format!("{e}（且 setns 切回原 netns 失败: {back_err}）")),
        };
    }
    out
}

fn resolve_actor(cfg: &DnsCfg, store: &dyn Store) -> String {
    if let Some(a) = &cfg.audit_actor {
        if !a.is_empty() {
            return a.clone();
        }
    }
    if let Ok(Some(kv)) = store.get(&format!("sandbox/{}/project", cfg.sandbox_id)) {
        let p = String::from_utf8_lossy(&kv.value).trim().to_string();
        if !p.is_empty() {
            return p;
        }
    }
    "-".to_string()
}

/// 写一条 DNS 审计（失败只记 stderr，不阻断 DNS 应答）。
fn audit_query(
    cfg: &DnsCfg,
    domain: &str,
    qtype: &str,
    decision: &str,
    ips: &[String],
    code: u16,
) {
    let Some(store) = cfg.store.as_ref() else {
        return;
    };
    let actor = resolve_actor(cfg, store.as_ref());
    if let Err(e) = crate::audit::record_dns(
        store.as_ref(),
        &actor,
        &cfg.sandbox_id,
        domain,
        qtype,
        decision,
        ips,
        code,
    ) {
        eprintln!("[dns] 写审计失败: {e}");
    }
}

fn parse_ip_list(v: &[String]) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    for s in v {
        if let Ok(ip) = s.trim().parse::<Ipv4Addr>() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// 查 overrides（key 按归一后匹配）；命中返回 Some(IP 列表)。
fn override_ips(cfg: &DnsCfg, domain: &str) -> Option<Vec<Ipv4Addr>> {
    let d = normalize_domain(domain);
    if let Some(v) = cfg.overrides.get(&d) {
        return Some(parse_ip_list(v));
    }
    for (k, v) in &cfg.overrides {
        if normalize_domain(k) == d {
            return Some(parse_ip_list(v));
        }
    }
    None
}

/// 处理单条 DNS 查询：白名单判定 → 解析/覆盖 → 更新 nft 动态 IP 集合 → 审计 → 构造响应。
fn handle_query(
    cfg: &DnsCfg,
    sb: &nftfw::Sandbox,
    tracker: &Mutex<SetTracker>,
    req: &[u8],
) -> Option<Vec<u8>> {
    let q = parse_query(req).ok()?;
    let domain = normalize_domain(&q.qname);
    let qtype = qtype_name(q.qtype);

    // ① 白名单判定：不允许 → REFUSED + 审计 deny
    if !domain_allowed(&domain, &cfg.allow_domains) {
        audit_query(cfg, &domain, &qtype, "deny", &[], 403);
        return Some(build_response(&q, 5, &[]));
    }

    // ② 非 A 查询（如 AAAA）：NOERROR 空答案，避免 IPv6 绕过白名单
    if q.qtype != 1 {
        audit_query(cfg, &domain, &qtype, "allow-empty", &[], 200);
        return Some(build_response(&q, 0, &[]));
    }

    // ③ A 查询：优先 overrides，否则真实上游解析
    let resolved = match override_ips(cfg, &domain) {
        Some(ips) => Ok(ips),
        None => {
            let upstream = cfg.upstream.as_deref().unwrap_or("1.1.1.1:53");
            resolve_a(&domain, upstream)
        }
    };

    match resolved {
        Err(e) => {
            eprintln!("[dns] 解析 {domain} 失败: {e}");
            audit_query(cfg, &domain, &qtype, "error", &[], 502);
            Some(build_response(&q, 2, &[])) // SERVFAIL
        }
        Ok(ips) => {
            let now = now_unix();
            let ttl = 60u64;
            {
                let mut tr = tracker.lock().unwrap();
                let (adds, removes) = tr.refresh(&domain, ips.clone(), ttl, now);
                for ip in &adds {
                    if let Err(e) = sb.add_dns_ip(&ip.to_string()) {
                        eprintln!("[dns] add_dns_ip {ip} 失败: {e}");
                    }
                }
                for ip in &removes {
                    let _ = sb.remove_dns_ip(&ip.to_string());
                }
            }
            let answers: Vec<(Ipv4Addr, u32)> = ips.iter().map(|ip| (*ip, ttl as u32)).collect();
            let ip_strs: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
            audit_query(cfg, &domain, &qtype, "allow", &ip_strs, 200);
            Some(build_response(&q, 0, &answers))
        }
    }
}

/// 节点级 DNS resolver（每沙箱 netns 内监听 `172.16.0.1:5353`，UDP + TCP）。
pub struct DnsResolver {
    #[allow(dead_code)]
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl DnsResolver {
    /// 启动 resolver：临时切入 netns 绑定 UDP/TCP → 切回原 netns → 起收发线程。
    pub fn start(cfg: DnsCfg) -> Result<DnsResolver, String> {
        let addr: SocketAddr = format!("{GW_IP}:{RESOLVER_PORT}")
            .parse()
            .map_err(|e| format!("解析 resolver 监听地址失败: {e}"))?;

        // 在目标 netns 内绑定 UDP + TCP，绑定完立即切回（无论成败）
        let (udp, tcp) = bind_in_netns(&cfg.netns, || {
            let udp = UdpSocket::bind(addr).map_err(|e| format!("bind UDP {addr} 失败: {e}"))?;
            let tcp = TcpListener::bind(addr).map_err(|e| format!("bind TCP {addr} 失败: {e}"))?;
            Ok((udp, tcp))
        })?;

        udp.set_read_timeout(Some(Duration::from_millis(200)))
            .map_err(|e| format!("设 UDP 读超时失败: {e}"))?;
        tcp.set_nonblocking(true)
            .map_err(|e| format!("设 TCP 监听非阻塞失败: {e}"))?;

        // nft 句柄：attach 只构造句柄（不 ensure；table 由调用方保证已建）
        let sb = nftfw::Sandbox::attach(&nftfw::FwCfg {
            table: cfg.table.clone(),
            root: cfg.root,
            netns: Some(cfg.netns.clone()),
            hook_forward: cfg.hook_forward,
        });

        let mut cfg = cfg;
        if cfg.upstream.is_none() {
            cfg.upstream = Some(default_upstream());
        }

        let stop = Arc::new(AtomicBool::new(false));
        let tracker = Arc::new(Mutex::new(SetTracker::new()));

        // UDP 循环
        let cfg_udp = cfg.clone();
        let sb_udp = sb.clone();
        let stop_udp = stop.clone();
        let tracker_udp = tracker.clone();
        let h_udp = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop_udp.load(Ordering::Relaxed) {
                match udp.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        if let Some(resp) = handle_query(&cfg_udp, &sb_udp, &tracker_udp, &buf[..n]) {
                            let _ = udp.send_to(&resp, peer);
                        }
                    }
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
        });

        // 后台定时 sweep：即使不再有 DNS 查询，过期条目也会按 TTL 从 nft dns4 集合回收。
        let sb_sweep = sb.clone();
        let stop_sweep = stop.clone();
        let tracker_sweep = tracker.clone();
        let h_sweep = thread::spawn(move || {
            while !stop_sweep.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(500));
                let now = now_unix();
                let removes = {
                    let mut tr = tracker_sweep.lock().unwrap();
                    tr.sweep(now).1
                };
                for ip in removes {
                    let _ = sb_sweep.remove_dns_ip(&ip.to_string());
                }
            }
        });

        // TCP 循环（2 字节长度前缀 + 报文，回写 2 字节长度 + 响应）
        let cfg_tcp = cfg;
        let sb_tcp = sb;
        let stop_tcp = stop.clone();
        let tracker_tcp = tracker;
        let h_tcp = thread::spawn(move || {
            while !stop_tcp.load(Ordering::Relaxed) {
                match tcp.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut lenb = [0u8; 2];
                        if stream.read_exact(&mut lenb).is_ok() {
                            let n = u16::from_be_bytes(lenb) as usize;
                            let mut req = vec![0u8; n];
                            if stream.read_exact(&mut req).is_ok() {
                                if let Some(resp) = handle_query(&cfg_tcp, &sb_tcp, &tracker_tcp, &req) {
                                    if let Ok(l) = u16::try_from(resp.len()) {
                                        let _ = stream.write_all(&l.to_be_bytes());
                                        let _ = stream.write_all(&resp);
                                    }
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(50)),
                }
            }
        });

        Ok(DnsResolver { addr, stop, handles: vec![h_udp, h_tcp, h_sweep] })
    }

    /// 停止 resolver：置 stop 标志并 join 两个线程。
    pub fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles {
            let _ = h.join();
        }
    }
}

// ============================================================================
// 5. 对账（M3-Q8，root-only）
// ============================================================================

/// 在 netns 内批量绑定 TCP 监听器（流量证明用）。
fn bind_tcp_listeners_in_netns(netns: &str, targets: &[(&str, u16)]) -> Result<Vec<TcpListener>, String> {
    bind_in_netns(netns, || {
        let mut out = Vec::new();
        for (ip, port) in targets {
            let addr: SocketAddr = format!("{ip}:{port}")
                .parse()
                .map_err(|e| format!("解析监听地址 {ip}:{port} 失败: {e}"))?;
            let l = TcpListener::bind(addr)
                .map_err(|e| format!("在 netns {netns} bind {addr} 失败: {e}"))?;
            out.push(l);
        }
        Ok(out)
    })
}

/// netns 内流量证明监听器组（accept 即完成握手，随即 drop）。
struct ProofListeners {
    stop: Arc<AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl ProofListeners {
    fn start(netns: &str) -> Result<ProofListeners, String> {
        let targets: [(&str, u16); 4] = [
            ("127.0.0.1", 18080), // 允许域解析结果
            ("127.0.0.2", 18081), // 被拒域解析结果（不应可达）
            ("127.0.0.1", 853),   // DoT 端口（规则应 drop）
            ("127.0.0.3", 443),   // DoH 端点（规则应 drop）
        ];
        let listeners = bind_tcp_listeners_in_netns(netns, &targets)?;
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for l in listeners {
            l.set_nonblocking(true)
                .map_err(|e| format!("设证明监听器非阻塞失败: {e}"))?;
            let stop = stop.clone();
            handles.push(thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match l.accept() {
                        Ok((_s, _)) => {}
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(20)),
                    }
                }
            }));
        }
        Ok(ProofListeners { stop, handles })
    }

    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles {
            let _ = h.join();
        }
    }
}

/// 从 netns 内跑 `--dns-probe`，返回 (退出码, stdout)。
fn probe_dns_from_ns(
    ns: &str,
    exe: &str,
    server: &str,
    domain: &str,
) -> Result<(Option<i32>, String), String> {
    let out = Command::new("ip")
        .args(["netns", "exec", ns, exe, "--dns-probe", server, domain])
        .output()
        .map_err(|e| format!("起 DNS 探针失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok((out.status.code(), stdout))
}

/// 从 netns 内跑 `--fw-probe`，true=连上（退出 0），false=被拒/超时（退出 1）。
fn probe_fw_from_ns(ns: &str, exe: &str, target: &str) -> Result<bool, String> {
    let st = Command::new("ip")
        .args(["netns", "exec", ns, exe, "--fw-probe", target])
        .status()
        .map_err(|e| format!("起 fw 探针失败: {e}"))?;
    Ok(st.success())
}

struct DnsOutcome {
    allowed_resolve_ok: bool,
    hijack_ok: bool,
    denied_refused_ok: bool,
    dynamic_allow_ok: bool,
    denied_traffic_blocked: bool,
    dot_blocked: bool,
    doh_blocked: bool,
    audit_ok: bool,
    ruleset_ok: bool,
    teardown_clean: bool,
}

/// M3-Q8 对账（需 root）：建 live 拓扑 + output 门禁 + resolver + 流量证明监听器，
/// 验证「白名单域可解析 / 任意 53 被劫持 / 非白名单 REFUSED / 动态放行 / 未解析域阻断 /
/// DoT/DoH 阻断 / 审计可查 / nft 规则可审计 / 销毁无残留」。
pub fn reconcile(json: bool) -> Result<(), String> {
    let root = unsafe { libc::geteuid() } == 0;
    if !root {
        return Err(
            "dns_allowlist 对账需 root：具名 netns/nft/setns 依赖 root 特权；CI 以 root 直呼跑".into(),
        );
    }
    let ns = "sl-dnstest";
    let table = "sl_fw_dnstest";
    let uplink = crate::netlive::detect_uplink(true).unwrap_or_else(|| "lo".into());
    let net = crate::netlive::LiveNet::up("dnsrecon", ns, &uplink, true)?;
    if !json {
        eprintln!("[dns] M3-Q8 对账：netns={ns} table={table} resolver={GW_IP}:{RESOLVER_PORT} uplink={uplink}");
    }
    let exe = std::env::current_exe()
        .map_err(|e| format!("取自身路径失败: {e}"))?
        .to_string_lossy()
        .to_string();

    let mut sb: Option<nftfw::Sandbox> = None;
    let mut resolver: Option<DnsResolver> = None;
    let mut proofs: Option<ProofListeners> = None;

    let outcome = (|| -> Result<DnsOutcome, String> {
        // ① 门禁（output hook：探针进程自身出站）
        let gate = crate::netlive::gate_up(ns, table, true, /*hook_forward=*/ false)?;
        sb = Some(gate);
        let gate_ref = sb.as_ref().unwrap();

        // ② DNS 重定向 + DoH/DoT 缓解规则（先于 resolver 启动，确保 dns4 集合就位）
        gate_ref.set_dns_redirect(GW_IP, RESOLVER_PORT, &["127.0.0.3".to_string()])?;

        // ③ 内存 store + resolver（白名单 allowed.example，overrides 免外网）
        let store: Arc<dyn Store> =
            Arc::new(SqliteStore::open_in_memory().map_err(|e| format!("建内存 store 失败: {e}"))?);
        let mut overrides: BTreeMap<String, Vec<String>> = BTreeMap::new();
        overrides.insert("allowed.example".into(), vec!["127.0.0.1".into()]);
        overrides.insert("denied.example".into(), vec!["127.0.0.2".into()]);
        let dcfg = DnsCfg {
            sandbox_id: "dnsrecon".into(),
            netns: ns.into(),
            table: table.into(),
            root: true,
            hook_forward: false,
            allow_domains: vec!["allowed.example".into()],
            overrides,
            upstream: None,
            store: Some(store.clone()),
            audit_actor: None,
        };
        resolver = Some(DnsResolver::start(dcfg)?);

        // ④ netns 内流量证明监听器
        proofs = Some(ProofListeners::start(ns)?);

        // ⑤ 探针 1：白名单域经 resolver 解析 → 127.0.0.1
        let (code, out) = probe_dns_from_ns(ns, &exe, &format!("{GW_IP}:53"), "allowed.example")?;
        let allowed_resolve_ok = code == Some(0) && out.contains("127.0.0.1");
        if !json {
            eprintln!("[dns]   ① 白名单解析 allowed.example：exit={code:?} out={out:?} → {allowed_resolve_ok}");
        }

        // ⑥ 探针 2：任意 53 目标（1.1.1.1:53）被 DNAT 到 resolver（DNS 劫持）
        let (code, out) = probe_dns_from_ns(ns, &exe, "1.1.1.1:53", "allowed.example")?;
        let hijack_ok = code == Some(0) && out.contains("127.0.0.1");
        if !json {
            eprintln!("[dns]   ② DNS 劫持 1.1.1.1:53 → resolver：exit={code:?} out={out:?} → {hijack_ok}");
        }

        // ⑦ 探针 3：非白名单域 → REFUSED（退出 3，rcode=5）
        let (code, out) = probe_dns_from_ns(ns, &exe, &format!("{GW_IP}:53"), "denied.example")?;
        let denied_refused_ok = code == Some(3) && out.contains("rcode=5");
        if !json {
            eprintln!("[dns]   ③ 非白名单 denied.example：exit={code:?} out={out:?} → {denied_refused_ok}");
        }

        // ⑧ 探针 4：允许域解析结果（dns4 动态放行）→ 连上 127.0.0.1:18080
        let dynamic_allow_ok = probe_fw_from_ns(ns, &exe, "127.0.0.1:18080")?;
        if !json {
            eprintln!("[dns]   ④ 动态放行 127.0.0.1:18080 → {dynamic_allow_ok}");
        }

        // ⑨ 探针 5：未解析域流量（127.0.0.2:18081）→ 默认 drop
        let denied_connected = probe_fw_from_ns(ns, &exe, "127.0.0.2:18081")?;
        let denied_traffic_blocked = !denied_connected;
        if !json {
            eprintln!("[dns]   ⑤ 未解析域流量 127.0.0.2:18081：connected={denied_connected} → {denied_traffic_blocked}");
        }

        // ⑩ 探针 6：DoT 853 → drop
        let dot_connected = probe_fw_from_ns(ns, &exe, "127.0.0.1:853")?;
        let dot_blocked = !dot_connected;
        if !json {
            eprintln!("[dns]   ⑥ DoT 127.0.0.1:853：connected={dot_connected} → {dot_blocked}");
        }

        // ⑪ 探针 7：DoH 端点 443 → drop
        let doh_connected = probe_fw_from_ns(ns, &exe, "127.0.0.3:443")?;
        let doh_blocked = !doh_connected;
        if !json {
            eprintln!("[dns]   ⑦ DoH 127.0.0.3:443：connected={doh_connected} → {doh_blocked}");
        }

        // ⑫ 审计：allowed.example 与 denied.example 的 dns_query 条目可查
        let entries = crate::audit::list(store.as_ref()).map_err(|e| format!("读审计失败: {e}"))?;
        let has_allowed = entries.iter().any(|e| {
            e.contains("allowed.example")
                && e.contains("dns_query")
                && e.contains("\"decision\":\"allow\"")
        });
        let has_denied = entries.iter().any(|e| {
            e.contains("denied.example")
                && e.contains("dns_query")
                && e.contains("\"decision\":\"deny\"")
        });
        let audit_ok = has_allowed && has_denied;
        if !json {
            eprintln!("[dns]   ⑧ 审计：allowed={has_allowed} denied={has_denied}（{} 条）→ {audit_ok}", entries.len());
        }

        // ⑬ nft 规则文本：含 dns4 与 127.0.0.1，不含被拒域解析结果 127.0.0.2
        let ruleset = gate_ref.list_ruleset()?;
        let ruleset_ok = ruleset.contains("dns4")
            && ruleset.contains("127.0.0.1")
            && !ruleset.contains("127.0.0.2");
        if !json {
            eprintln!("[dns]   ⑨ nft 规则：dns4+127.0.0.1 且无 127.0.0.2 → {ruleset_ok}");
        }

        Ok(DnsOutcome {
            allowed_resolve_ok,
            hijack_ok,
            denied_refused_ok,
            dynamic_allow_ok,
            denied_traffic_blocked,
            dot_blocked,
            doh_blocked,
            audit_ok,
            ruleset_ok,
            teardown_clean: false, // 收尾后回填
        })
    })();

    // 收尾：无论成败都停止线程、拆门禁、拆拓扑（幂等）
    if let Some(p) = proofs.take() {
        p.stop();
    }
    if let Some(r) = resolver.take() {
        r.stop();
    }
    let mut sb_gone = true;
    if let Some(g) = sb.as_ref() {
        let _ = g.teardown();
        sb_gone = !g.exists();
    }
    net.down();
    let teardown_clean = sb_gone && net.is_clean();
    if !json {
        eprintln!("[dns]   ⑩ 销毁：resolver+门禁+netns+veth+NAT → teardown_clean={teardown_clean}");
    }

    let mut o = outcome?;
    o.teardown_clean = teardown_clean;
    let pass = o.allowed_resolve_ok
        && o.hijack_ok
        && o.denied_refused_ok
        && o.dynamic_allow_ok
        && o.denied_traffic_blocked
        && o.dot_blocked
        && o.doh_blocked
        && o.audit_ok
        && o.ruleset_ok
        && o.teardown_clean;

    if json {
        println!(
            r#"{{"metric":"dns_allowlist","allowed_resolve_ok":{},"hijack_ok":{},"denied_refused_ok":{},"dynamic_allow_ok":{},"denied_traffic_blocked":{},"dot_blocked":{},"doh_blocked":{},"audit_ok":{},"ruleset_ok":{},"teardown_clean":{},"pass":{}}}"#,
            o.allowed_resolve_ok,
            o.hijack_ok,
            o.denied_refused_ok,
            o.dynamic_allow_ok,
            o.denied_traffic_blocked,
            o.dot_blocked,
            o.doh_blocked,
            o.audit_ok,
            o.ruleset_ok,
            o.teardown_clean,
            pass
        );
    } else {
        eprintln!(
            "[dns] {} M3-Q8 域名白名单：允许解析={} 劫持={} 非白名单REFUSED={} 动态放行={} 未解析域阻断={} DoT阻断={} DoH阻断={} 审计={} 规则集={} 销毁无残留={}",
            if pass { "✅ PASS" } else { "❌ FAIL" },
            o.allowed_resolve_ok,
            o.hijack_ok,
            o.denied_refused_ok,
            o.dynamic_allow_ok,
            o.denied_traffic_blocked,
            o.dot_blocked,
            o.doh_blocked,
            o.audit_ok,
            o.ruleset_ok,
            o.teardown_clean
        );
    }
    if pass {
        Ok(())
    } else {
        Err(format!(
            "dns_allowlist 未过：allowed_resolve_ok={} hijack_ok={} denied_refused_ok={} dynamic_allow_ok={} denied_traffic_blocked={} dot_blocked={} doh_blocked={} audit_ok={} ruleset_ok={} teardown_clean={}",
            o.allowed_resolve_ok,
            o.hijack_ok,
            o.denied_refused_ok,
            o.dynamic_allow_ok,
            o.denied_traffic_blocked,
            o.dot_blocked,
            o.doh_blocked,
            o.audit_ok,
            o.ruleset_ok,
            o.teardown_clean
        ))
    }
}

// ============================================================================
// 6. 单元测试（纯逻辑，不依赖 root/网络）
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        out.extend_from_slice(&[0u8; 6]);
        for label in domain.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    #[test]
    fn normalize_and_domain_allowed() {
        assert_eq!(normalize_domain("  Example.COM. "), "example.com");
        assert_eq!(normalize_domain("a.b.example.com."), "a.b.example.com");
        assert_eq!(normalize_domain(""), "");

        // 裸域：自身 + 任意子域
        let bare = vec!["example.com".to_string()];
        assert!(domain_allowed("example.com", &bare));
        assert!(domain_allowed("EXAMPLE.COM.", &bare));
        assert!(domain_allowed("a.b.example.com", &bare));
        assert!(!domain_allowed("badexample.com", &bare));
        assert!(!domain_allowed("example.org", &bare));

        // wildcard：只匹配子域，不匹配 apex
        let wild = vec!["*.example.com".to_string()];
        assert!(!domain_allowed("example.com", &wild));
        assert!(domain_allowed("a.example.com", &wild));
        assert!(domain_allowed("a.b.example.com", &wild));
        assert!(!domain_allowed("badexample.com", &wild));

        // 前导点写法等价于 wildcard
        let dotwild = vec![".example.com".to_string()];
        assert!(!domain_allowed("example.com", &dotwild));
        assert!(domain_allowed("x.example.com", &dotwild));

        // "*" 全放行；空白名单全拒
        let all = vec!["*".to_string()];
        assert!(domain_allowed("anything.invalid", &all));
        assert!(!domain_allowed("anything.invalid", &[]));
    }

    #[test]
    fn parse_query_and_build_response_roundtrip() {
        let raw = make_query(0x1234, "example.com", 1);
        let q = parse_query(&raw).unwrap();
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.flags, 0x0100);
        assert_eq!(q.qname, "example.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qclass, 1);
        assert_eq!(q.question_bytes, raw[12..].to_vec());

        // A 答案往返
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        let resp = build_response(&q, 0, &[(ip, 60)]);
        let parsed = parse_response(&resp).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.answers, vec![ip]);

        // header 位：QR=1、RD 保留、RA=1、ANCOUNT=1
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_ne!(flags & 0x8000, 0, "QR=1");
        assert_ne!(flags & 0x0100, 0, "RD 保留");
        assert_ne!(flags & 0x0080, 0, "RA=1");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1, "ANCOUNT=1");

        // answer 段：0xC00C 指针 + A/IN + rdlength=4
        let ans = &resp[12 + q.question_bytes.len()..];
        assert_eq!(&ans[0..2], &[0xC0, 0x0C], "name 指针 0xC00C");
        assert_eq!(&ans[2..4], &[0x00, 0x01], "TYPE A");
        assert_eq!(&ans[4..6], &[0x00, 0x01], "CLASS IN");
        assert_eq!(u16::from_be_bytes([ans[10], ans[11]]), 4, "RDLENGTH=4");

        // REFUSED 空答案
        let refused = build_response(&q, 5, &[]);
        let pr = parse_response(&refused).unwrap();
        assert_eq!(pr.rcode, 5);
        assert!(pr.answers.is_empty());
        assert_eq!(u16::from_be_bytes([refused[6], refused[7]]), 0);

        // 非 A 查询（AAAA）解析正常
        let aaaa = make_query(0x2222, "example.com", 28);
        let qa = parse_query(&aaaa).unwrap();
        assert_eq!(qa.qtype, 28);
        let empty = build_response(&qa, 0, &[]);
        assert_eq!(parse_response(&empty).unwrap().rcode, 0);

        // 非法报文
        assert!(parse_query(&[0u8; 5]).is_err(), "过短");
        assert!(parse_query(&[0u8; 12]).is_err(), "qdcount=0");
        let mut bad = raw.clone();
        bad.truncate(15);
        assert!(parse_query(&bad).is_err(), "question 截断");
    }

    #[test]
    fn set_tracker_lifecycle() {
        let mut t = SetTracker::new();
        let a = Ipv4Addr::new(1, 2, 3, 4);
        let b = Ipv4Addr::new(5, 6, 7, 8);

        // 首次 add
        let (adds, removes) = t.refresh("a.example", vec![a], 60, 100);
        assert_eq!(adds, vec![a]);
        assert!(removes.is_empty());

        // 重复无 diff（大小写/尾点不敏感）
        let (adds, removes) = t.refresh("A.EXAMPLE.", vec![a], 60, 110);
        assert!(adds.is_empty());
        assert!(removes.is_empty());

        // IP 漂移
        let (adds, removes) = t.refresh("a.example", vec![b], 60, 120);
        assert_eq!(adds, vec![b]);
        assert_eq!(removes, vec![a]);

        // 过期后 remove（a.example expires_at = 180）
        let (adds, removes) = t.refresh("other.example", vec![], 60, 181);
        assert!(adds.is_empty());
        assert_eq!(removes, vec![b]);
    }

    #[test]
    fn set_tracker_shared_ip_refcount() {
        let mut t = SetTracker::new();
        let shared = Ipv4Addr::new(1, 1, 1, 1);
        let other = Ipv4Addr::new(9, 9, 9, 9);

        let (adds, _) = t.refresh("a.example", vec![shared], 60, 100);
        assert_eq!(adds, vec![shared]);
        let (adds, removes) = t.refresh("b.example", vec![shared], 60, 100);
        assert!(adds.is_empty());
        assert!(removes.is_empty());

        // a 过期但 b 仍引用 → 不能提前 remove
        let (adds, removes) = t.refresh("b.example", vec![shared], 60, 161);
        assert!(adds.is_empty());
        assert!(removes.is_empty());

        // b 换 IP → 共享 IP 不再被任何未过期域引用 → remove
        let (adds, removes) = t.refresh("b.example", vec![other], 60, 170);
        assert_eq!(adds, vec![other]);
        assert_eq!(removes, vec![shared]);
    }

    #[test]
    fn set_tracker_sweep_removes_expired_without_query() {
        let mut t = SetTracker::new();
        let a = Ipv4Addr::new(7, 7, 7, 7);
        let (adds, _) = t.refresh("idle.example", vec![a], 60, 100);
        assert_eq!(adds, vec![a]);
        // 未到 TTL：sweep 不回收
        assert!(t.sweep(150).1.is_empty());
        // 到期：sweep 回收（无需新查询）
        assert_eq!(t.sweep(161).1, vec![a]);
        assert!(t.sweep(162).1.is_empty());
    }

    #[test]
    fn default_doh_ips_non_empty() {
        assert!(!DEFAULT_DOH_IPS.is_empty());
        for ip in DEFAULT_DOH_IPS {
            assert!(ip.parse::<Ipv4Addr>().is_ok(), "非法 DoH IP: {ip}");
        }
    }

    #[test]
    fn query_wire_and_skip_name_compression() {
        // build_a_query 可被 parse_query 解析回同样字段
        let raw = build_a_query(0x7777, "a.example.com").unwrap();
        let q = parse_query(&raw).unwrap();
        assert_eq!(q.id, 0x7777);
        assert_eq!(q.qname, "a.example.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qclass, 1);

        // 响应里 CNAME（type 5）+ A（type 1）并存：跳过 CNAME 收集 A
        let mut resp = Vec::new();
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QD
        resp.extend_from_slice(&2u16.to_be_bytes()); // AN
        resp.extend_from_slice(&[0, 0, 0, 0]);
        // question: www.example.com A IN
        resp.extend_from_slice(&[3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        resp.extend_from_slice(&[0, 1, 0, 1]);
        // answer 1: CNAME 指向 "example.com"（指针 0xC00C 附近），rdata 为压缩名
        resp.extend_from_slice(&[0xC0, 0x0C]); // name 指针
        resp.extend_from_slice(&[0, 5]); // TYPE CNAME
        resp.extend_from_slice(&[0, 1]); // CLASS IN
        resp.extend_from_slice(&[0, 0, 0, 60]); // TTL
        resp.extend_from_slice(&2u16.to_be_bytes()); // RDLENGTH=2（压缩指针）
        resp.extend_from_slice(&[0xC0, 0x10]); // 指针（任意合法 2 字节）
        // answer 2: A 1.2.3.4
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&[0, 1]); // TYPE A
        resp.extend_from_slice(&[0, 1]); // CLASS IN
        resp.extend_from_slice(&[0, 0, 0, 60]);
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[1, 2, 3, 4]);
        let parsed = parse_response(&resp).unwrap();
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.answers, vec![Ipv4Addr::new(1, 2, 3, 4)]);
    }
}
