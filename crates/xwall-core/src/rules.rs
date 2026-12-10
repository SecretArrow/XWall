//! Rule model and rule-string parser — the heart of filtering logic.
//!
//! The rule string grammar mirrors simplewall (semicolon-separated parts):
//! `192.168.1.1`, `192.168.1.1:443`, `10.0.0.1-10.0.0.9`, ranges with
//! port `1.1.1.1-1.1.1.9:80-90`, CIDR `10.0.0.0/8` and `::/0`,
//! bare ports `80;443`, port ranges `1000-2000`, and `*` (any).

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr};

/// Filter action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    #[default]
    Allow,
    Block,
}

/// Direction of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outbound,
    Inbound,
    /// Applies to both directions.
    #[default]
    Any,
}

/// Address family selector for a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    V4,
    V6,
    #[default]
    Any,
}

/// Whether a rule's address family selector covers the given family.
/// `layer_is_v6` is the family of the WFP layer being considered.
pub fn family_allows(f: AddressFamily, layer_is_v6: bool) -> bool {
    match f {
        AddressFamily::Any => true,
        AddressFamily::V4 => !layer_is_v6,
        AddressFamily::V6 => layer_is_v6,
    }
}

/// Whether a rule direction covers the given layer side.
pub fn direction_allows_side(d: Direction, layer_is_inbound: bool) -> bool {
    match d {
        Direction::Any => true,
        Direction::Outbound => !layer_is_inbound,
        Direction::Inbound => layer_is_inbound,
    }
}

/// Whether a part's address matcher can match the given family. A
/// ports-only part (address `None`) fits any family.
pub fn part_fits_family(address: &Option<AddressMatcher>, layer_is_v6: bool) -> bool {
    match address {
        None => true,
        Some(AddressMatcher::Exact(IpAddr::V4(_))) => !layer_is_v6,
        Some(AddressMatcher::Exact(IpAddr::V6(_))) => layer_is_v6,
        Some(AddressMatcher::Range(a, _)) => a.is_ipv6() == layer_is_v6,
        Some(AddressMatcher::Cidr(net, _)) => net.is_ipv6() == layer_is_v6,
    }
}

/// IP protocol number (0 = any). TCP=6, UDP=17, ICMP=1, ICMPv6=58.
pub type Protocol = u8;

/// One parsed part of a rule string (address and optional port selector).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RulePart {
    /// Address matcher; `None` when the part is ports-only.
    pub address: Option<AddressMatcher>,
    /// Port matcher; `None` when the part is address-only.
    pub ports: Option<PortMatcher>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AddressMatcher {
    Exact(IpAddr),
    Range(IpAddr, IpAddr),
    Cidr(IpAddr, u8),
}

impl AddressMatcher {
    /// WFP wants an address/mask pair; v4 masks are in network order.
    pub fn matches(&self, ip: &IpAddr) -> bool {
        match self {
            AddressMatcher::Exact(a) => a == ip,
            AddressMatcher::Range(a, b) => (a <= ip && ip <= b) || (b <= ip && ip <= a),
            AddressMatcher::Cidr(net, bits) => match (net, ip) {
                (IpAddr::V4(n), IpAddr::V4(i)) => mask_v4(*bits)
                    .map(|m| u32::from(*i) & m == u32::from(*n) & m)
                    .unwrap_or(false),
                (IpAddr::V6(n), IpAddr::V6(i)) => mask_v6(*bits)
                    .map(|m| (u128::from(*i) & m) == (u128::from(*n) & m))
                    .unwrap_or(false),
                _ => false,
            },
        }
    }
}

fn mask_v4(bits: u8) -> Option<u32> {
    if bits > 32 {
        return None;
    }
    if bits == 0 {
        return Some(0);
    }
    Some(u32::MAX << (32 - bits as u32))
}

fn mask_v6(bits: u8) -> Option<u128> {
    if bits > 128 {
        return None;
    }
    if bits == 0 {
        return Some(0);
    }
    Some(u128::MAX << (128 - bits as u32))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortMatcher {
    pub start: u16,
    /// Inclusive end; equal to `start` for a single port.
    pub end: u16,
}

impl PortMatcher {
    pub fn matches(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

/// A rule's placement in the sublayer weight ladder (mirrors simplewall).
pub mod weights {
    pub const IMPORTANT: u8 = 0x0F;
    pub const HIGHEST: u8 = 0x0E;
    pub const RULE_BLOCKLIST: u8 = 0x0D;
    pub const RULE_USER_BLOCK: u8 = 0x0C;
    pub const RULE_USER: u8 = 0x0B;
    pub const RULE_SYSTEM: u8 = 0x0A;
    pub const APP: u8 = 0x09;
    pub const LOWEST: u8 = 0x08;
}

/// What kind of rule bucket this is (system / user / blocklist).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// Rules shipped with XWall (DNS, NTP, SMB…).
    System,
    /// User-created rules.
    #[default]
    User,
    /// Blocklist rule (spy/extra/update groups).
    Blocklist,
}

/// A firewall rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    /// Remote address rule string, e.g. "192.168.1.1:443;10.0.0.0/8".
    pub rule_remote: String,
    /// Local address rule string.
    pub rule_local: String,
    pub direction: Direction,
    pub address_family: AddressFamily,
    pub protocol: Protocol,
    pub action: RuleAction,
    /// Weight override for the generated WFP filters.
    pub weight: Option<u8>,
    /// Apps this rule is scoped to (ids); empty = global rule.
    pub apps: Vec<String>,
    /// Enabled?
    pub enabled: bool,
    pub kind: RuleKind,
    /// Whether the rule string failed to parse (shown in UI as error).
    pub parse_error: Option<String>,
    /// Read-only (system/internal rules).
    pub readonly: bool,
}

impl Rule {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            rule_remote: String::new(),
            rule_local: String::new(),
            direction: Direction::Any,
            address_family: AddressFamily::Any,
            protocol: 0,
            action: RuleAction::Allow,
            weight: None,
            apps: Vec::new(),
            enabled: true,
            kind: RuleKind::User,
            parse_error: None,
            readonly: false,
        }
    }

    /// Effective sublayer weight for this rule's filters. A user-supplied
    /// override is clamped into the valid sublayer ladder (0x08..0x0F):
    /// below 0x08 an allow would sit under the default-deny (inert), above
    /// 0x0F it would outrank the loopback permit and break loopback.
    pub fn effective_weight(&self) -> u8 {
        let base = self.weight.unwrap_or(match (self.kind, self.action) {
            (RuleKind::Blocklist, _) => weights::RULE_BLOCKLIST,
            (RuleKind::System, _) => weights::RULE_SYSTEM,
            (_, RuleAction::Block) => weights::RULE_USER_BLOCK,
            (_, RuleAction::Allow) => weights::RULE_USER,
        });
        base.clamp(weights::LOWEST, weights::IMPORTANT)
    }
}

/// Parse one rule part (no surrounding whitespace / semicolons).
fn parse_part(part: &str) -> Result<RulePart, String> {
    // Split address and port sections on ':' — careful with IPv6.
    let part = part.trim();
    if part.is_empty() {
        return Err("empty part".into());
    }
    if part == "*" {
        return Ok(RulePart {
            address: None,
            ports: None,
        });
    }
    // Ports-only part first: all digits, digit-dash, or port range ("53",
    // "80-90"). Addresses never consist solely of digits.
    if is_ports_only(part) {
        return Ok(RulePart {
            address: None,
            ports: Some(parse_ports(part)?),
        });
    }
    // IPv6: either "[::1]:443", "::1", "::/64", "2001:db8::1-2001:db8::9".
    // We detect by counting colons outside brackets.
    let is_v6_candidate =
        part.contains(':') && (part.starts_with('[') || part.matches(':').count() > 1);
    if is_v6_candidate {
        let (addr_str, port_str) = split_v6_addr_port(part);
        let ports = match port_str {
            Some(p) => Some(parse_ports(p)?),
            None => None,
        };
        // v6 ranges ("2001:db8::1-2001:db8::9"): split on the dash
        // before exact/CIDR parsing (a bare parse would fail anyway).
        let address = if addr_str.contains('-') && !addr_str.contains('/') {
            let (a, b) = split_v6_range(addr_str)?;
            validate_range(&a, &b)?;
            AddressMatcher::Range(a, b)
        } else if let Some((net, bits)) = split_cidr(addr_str) {
            let ip = parse_v6_token(net)?;
            validate_cidr_bits(&ip, bits)?;
            AddressMatcher::Cidr(ip, bits)
        } else {
            AddressMatcher::Exact(parse_v6_token(addr_str)?)
        };
        return Ok(RulePart {
            address: Some(address),
            ports,
        });
    }

    // IPv4 / hostname-ish.
    let (addr_str, port_str) = match part.rfind(':') {
        Some(pos) => (&part[..pos], Some(&part[pos + 1..])),
        None => (part, None),
    };
    let address = if let Some((net, bits)) = split_cidr(addr_str) {
        let ip: IpAddr = net.parse().map_err(|e| format!("bad address {net}: {e}"))?;
        validate_cidr_bits(&ip, bits)?;
        AddressMatcher::Cidr(ip, bits)
    } else if addr_str.contains('-') {
        let (a, b) = split_range(addr_str)?;
        validate_range(&a, &b)?;
        AddressMatcher::Range(a, b)
    } else {
        AddressMatcher::Exact(
            addr_str
                .parse()
                .map_err(|e| format!("bad address {addr_str}: {e}"))?,
        )
    };
    let ports = match port_str {
        Some(p) => Some(parse_ports(p)?),
        None => None,
    };
    Ok(RulePart {
        address: Some(address),
        ports,
    })
}

/// Whether the part is a bare port or port range (digits and dashes only).
fn is_ports_only(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        && part.parse::<u16>().is_ok()
        || part
            .split_once('-')
            .map(|(a, b)| {
                a.parse::<u16>().is_ok()
                    && b.parse::<u16>().is_ok()
                    && !a.is_empty()
                    && !b.is_empty()
            })
            .unwrap_or(false)
}

fn split_v6_addr_port(part: &str) -> (&str, Option<&str>) {
    if part.starts_with('[') {
        if let Some(end) = part.find(']') {
            let addr = &part[1..end];
            let rest = &part[end + 1..];
            let port = rest.strip_prefix(':');
            return (addr, port);
        }
    }
    (part, None)
}

fn split_cidr(s: &str) -> Option<(&str, u8)> {
    let pos = s.find('/')?;
    let bits: u8 = s[pos + 1..].parse().ok()?;
    Some((&s[..pos], bits))
}

fn split_range(s: &str) -> Result<(IpAddr, IpAddr), String> {
    let pos = s.find('-').ok_or("no dash")?;
    let a: IpAddr = s[..pos]
        .trim()
        .parse()
        .map_err(|e| format!("bad range start: {e}"))?;
    let b: IpAddr = s[pos + 1..]
        .trim()
        .parse()
        .map_err(|e| format!("bad range end: {e}"))?;
    Ok((a, b))
}

/// Split a v6 range on the LAST dash ("2001:db8::1-2001:db8::9"): the
/// v6 address itself contains no dashes, so the last one separates the
/// two endpoints.
fn split_v6_range(s: &str) -> Result<(IpAddr, IpAddr), String> {
    let pos = s.rfind('-').ok_or("no dash")?;
    let a: IpAddr = s[..pos]
        .trim()
        .parse()
        .map_err(|e| format!("bad v6 range start: {e}"))?;
    let b: IpAddr = s[pos + 1..]
        .trim()
        .parse()
        .map_err(|e| format!("bad v6 range end: {e}"))?;
    Ok((a, b))
}

/// Reject reversed ranges (lo > hi): the WFP layer would underflow the
/// difference and the matcher would silently match nothing or everything.
fn validate_range(lo: &IpAddr, hi: &IpAddr) -> Result<(), String> {
    if lo > hi {
        return Err(format!("range start {lo} is greater than range end {hi}"));
    }
    Ok(())
}

/// Reject impossible CIDR prefix lengths (/33 for v4, /129 for v6):
/// they silently produce never-matching matchers.
fn validate_cidr_bits(ip: &IpAddr, bits: u8) -> Result<(), String> {
    let max = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if bits > max {
        return Err(format!("prefix length /{bits} invalid for {ip}"));
    }
    Ok(())
}

fn parse_v6_token(s: &str) -> Result<IpAddr, String> {
    s.parse::<Ipv6Addr>()
        .map(IpAddr::V6)
        .map_err(|e| format!("bad IPv6 {s}: {e}"))
}

fn parse_ports(p: &str) -> Result<PortMatcher, String> {
    let p = p.trim();
    if p == "*" {
        return Ok(PortMatcher {
            start: 0,
            end: u16::MAX,
        });
    }
    if let Some(pos) = p.find('-') {
        let start: u16 = p[..pos].parse().map_err(|e| format!("bad port: {e}"))?;
        let end: u16 = p[pos + 1..].parse().map_err(|e| format!("bad port: {e}"))?;
        if start > end {
            return Err(format!("port range reversed: {p}"));
        }
        return Ok(PortMatcher { start, end });
    }
    let port: u16 = p.parse().map_err(|e| format!("bad port {p}: {e}"))?;
    Ok(PortMatcher {
        start: port,
        end: port,
    })
}

/// Parse a full rule string (semicolon-separated parts) into parts.
/// Returns the parsed parts and, if any part failed, an error message
/// that keeps the rest of the rule usable.
pub fn parse_rule_string(s: &str) -> (Vec<RulePart>, Option<String>) {
    let mut parts = Vec::new();
    let mut first_err = None;
    for raw in s.split(';') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        match parse_part(raw) {
            Ok(p) => parts.push(p),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(format!("'{}': {e}", raw));
                }
            }
        }
    }
    (parts, first_err)
}

/// Whether a concrete (ip, port) matches the rule parts (OR semantics:
/// any matching part makes the rule match).
pub fn rule_matches(parts: &[RulePart], ip: Option<&IpAddr>, port: Option<u16>) -> bool {
    parts.iter().any(|p| {
        let addr_ok = match (&p.address, ip) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(m), Some(ip)) => m.matches(ip),
        };
        let port_ok = match (&p.ports, port) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(m), Some(port)) => m.matches(port),
        };
        addr_ok && port_ok
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parse_exact_v4_with_port() {
        let (parts, err) = parse_rule_string("192.168.1.1:443");
        assert!(err.is_none());
        assert_eq!(parts.len(), 1);
        assert_eq!(
            parts[0].address,
            Some(AddressMatcher::Exact(v4("192.168.1.1")))
        );
        assert_eq!(parts[0].ports.as_ref().unwrap().start, 443);
        assert_eq!(parts[0].ports.as_ref().unwrap().end, 443);
    }

    #[test]
    fn parse_cidr() {
        let (parts, err) = parse_rule_string("10.0.0.0/8");
        assert!(err.is_none());
        assert_eq!(
            parts[0].address,
            Some(AddressMatcher::Cidr(v4("10.0.0.0"), 8))
        );
        assert!(parts[0].ports.is_none());
    }

    #[test]
    fn parse_v6_and_ports() {
        let (parts, err) = parse_rule_string("[::1]:443;::/0;80");
        assert!(err.is_none());
        assert_eq!(parts.len(), 3);
        assert_eq!(
            parts[0].address,
            Some(AddressMatcher::Exact(IpAddr::V6(Ipv6Addr::LOCALHOST)))
        );
        assert_eq!(parts[0].ports.as_ref().unwrap().start, 443);
        assert!(matches!(parts[1].address, Some(AddressMatcher::Cidr(_, 0))));
        assert!(parts[2].address.is_none());
        assert_eq!(parts[2].ports.as_ref().unwrap().start, 80);
    }

    #[test]
    fn parse_range() {
        let (parts, err) = parse_rule_string("1.1.1.1-1.1.1.9:80-90");
        assert!(err.is_none());
        assert_eq!(
            parts[0].address,
            Some(AddressMatcher::Range(v4("1.1.1.1"), v4("1.1.1.9")))
        );
        let pm = parts[0].ports.as_ref().unwrap();
        assert_eq!((pm.start, pm.end), (80, 90));
    }

    #[test]
    fn parse_errors_are_reported() {
        let (parts, err) = parse_rule_string("999.1.1.1;10.0.0.1");
        assert!(err.is_some());
        assert_eq!(parts.len(), 1);
    }

    #[test]
    fn matcher_semantics() {
        let (parts, _) = parse_rule_string("10.0.0.0/8:80");
        assert!(rule_matches(&parts, Some(&v4("10.9.9.9")), Some(80)));
        assert!(!rule_matches(&parts, Some(&v4("10.9.9.9")), Some(81)));
        assert!(!rule_matches(&parts, Some(&v4("11.0.0.1")), Some(80)));
    }

    #[test]
    fn star_matches_everything() {
        let (parts, _) = parse_rule_string("*");
        assert!(rule_matches(&parts, Some(&v4("1.2.3.4")), Some(80)));
        assert!(rule_matches(&parts, None, None));
    }

    #[test]
    fn effective_weights_follow_kind_and_action() {
        let mut r = Rule::new("t");
        r.kind = RuleKind::Blocklist;
        assert_eq!(r.effective_weight(), weights::RULE_BLOCKLIST);
        r.kind = RuleKind::User;
        r.action = RuleAction::Block;
        assert_eq!(r.effective_weight(), weights::RULE_USER_BLOCK);
        r.action = RuleAction::Allow;
        r.kind = RuleKind::System;
        assert_eq!(r.effective_weight(), weights::RULE_SYSTEM);
    }
}
