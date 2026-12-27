// Made by Farbod Yekta.
//! Fast IPv4 CIDR math, VLSM splitter, and firewall rule shadowing/trace engine.
//! Zero external crate dependencies. Copyright (c) 2026 ClayFolks.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    pub ip: u32,
    pub prefix: u8,
    pub network: u32,
    pub broadcast: u32,
    pub mask: u32,
}

impl Ipv4Cidr {
    pub fn parse(input: &str) -> Result<Self, String> {
        let s = input.trim();
        let (ip_str, prefix) = match s.split_once('/') {
            Some((a, b)) => {
                let p: u8 = b.parse().map_err(|_| format!("invalid prefix: {}", b))?;
                if p > 32 { return Err(format!("prefix out of range: {}", p)); }
                (a, p)
            }
            None => (s, 32),
        };
        let ip = parse_ipv4(ip_str)?;
        let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
        let network = ip & mask;
        let broadcast = network | !mask;
        Ok(Self { ip, prefix, network, broadcast, mask })
    }

    pub fn usable_hosts(&self) -> u64 {
        match self.prefix {
            32 => 1,
            31 => 2,
            p => (1u64 << (32 - p)) - 2,
        }
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.network <= other.broadcast && other.network <= self.broadcast
    }

    pub fn contains(&self, other: &Self) -> bool {
        self.network <= other.network && self.broadcast >= other.broadcast
    }

    pub fn contains_ip(&self, ip: u32) -> bool {
        ip >= self.network && ip <= self.broadcast
    }

    pub fn to_cidr_string(&self) -> String {
        format!("{}/{}", format_ipv4(self.network), self.prefix)
    }
}

pub fn parse_ipv4(s: &str) -> Result<u32, String> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 4 { return Err(format!("invalid IPv4: {}", s)); }
    let mut out = 0u32;
    for part in parts {
        let oct: u8 = part.parse().map_err(|_| format!("invalid octet: {}", part))?;
        out = (out << 8) | (oct as u32);
    }
    Ok(out)
}

pub fn format_ipv4(ip: u32) -> String {
    format!("{}.{}.{}.{}", (ip >> 24) & 255, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255)
}

pub fn prefix_for_hosts(hosts: u32) -> u8 {
    if hosts <= 1 { return 32; }
    if hosts == 2 { return 30; }
    let needed = (hosts as u64) + 2;
    let mut bits = 0u8;
    while (1u64 << bits) < needed && bits < 32 { bits += 1; }
    32 - bits
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlsmAllocation {
    pub name: String,
    pub cidr: Ipv4Cidr,
}

pub fn split_vlsm(parent: &str, reqs: &[(&str, u32)]) -> Result<Vec<VlsmAllocation>, String> {
    let base = Ipv4Cidr::parse(parent)?;
    let mut items: Vec<(&str, u8, u64)> = reqs.iter().map(|&(name, hosts)| {
        let p = prefix_for_hosts(hosts);
        (name, p, 1u64 << (32 - p))
    }).collect();
    items.sort_by_key(|x| x.1);

    let mut cursor = base.network as u64;
    let limit = base.broadcast as u64;
    let mut out = Vec::new();
    for (name, p, size) in items {
        if p < base.prefix { return Err(format!("{} requires /{} larger than parent /{}", name, p, base.prefix)); }
        let rem = cursor % size;
        if rem != 0 { cursor += size - rem; }
        let end = cursor + size - 1;
        if end > limit { return Err(format!("insufficient space for {}", name)); }
        let cidr = Ipv4Cidr::parse(&format!("{}/{}", format_ipv4(cursor as u32), p))?;
        out.push(VlsmAllocation { name: name.to_string(), cidr });
        cursor = end + 1;
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action { Allow, Deny }

#[derive(Debug, Clone)]
pub struct FirewallRule {
    pub name: String,
    pub action: Action,
    pub src: Ipv4Cidr,
    pub dst: Ipv4Cidr,
    pub port_start: u16,
    pub port_end: u16,
}

impl FirewallRule {
    pub fn covers(&self, other: &Self) -> bool {
        self.src.contains(&other.src)
            && self.dst.contains(&other.dst)
            && self.port_start <= other.port_start
            && self.port_end >= other.port_end
    }
}

pub fn find_shadowed_rules(rules: &[FirewallRule]) -> Vec<(usize, usize)> {
    let mut shadowed = Vec::new();
    for i in 0..rules.len() {
        for j in (i + 1)..rules.len() {
            if rules[i].action != rules[j].action && rules[i].covers(&rules[j]) {
                shadowed.push((i + 1, j + 1));
            }
        }
    }
    shadowed
}

pub fn trace_packet(rules: &[FirewallRule], src_ip: u32, dst_ip: u32, port: u16) -> (Action, Option<usize>) {
    for (idx, r) in rules.iter().enumerate() {
        if r.src.contains_ip(src_ip) && r.dst.contains_ip(dst_ip) && port >= r.port_start && port <= r.port_end {
            return (r.action, Some(idx + 1));
        }
    }
    (Action::Deny, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cidr_math() {
        let c = Ipv4Cidr::parse("10.20.4.55/24").unwrap();
        assert_eq!(c.to_cidr_string(), "10.20.4.0/24");
        assert_eq!(format_ipv4(c.broadcast), "10.20.4.255");
        assert_eq!(c.usable_hosts(), 254);
        assert_eq!(Ipv4Cidr::parse("10.0.0.0/31").unwrap().usable_hosts(), 2);
    }

    #[test]
    fn test_vlsm_allocation() {
        let alloc = split_vlsm("10.20.0.0/22", &[("Staff", 400), ("Servers", 100), ("Mgmt", 28)]).unwrap();
        assert_eq!(alloc[0].cidr.to_cidr_string(), "10.20.0.0/23");
        assert_eq!(alloc[1].cidr.to_cidr_string(), "10.20.2.0/25");
        assert_eq!(alloc[2].cidr.to_cidr_string(), "10.20.2.128/27");
        assert!(!alloc[0].cidr.overlaps(&alloc[1].cidr));
    }

    #[test]
    fn test_firewall_shadowing_and_trace() {
        let rules = vec![
            FirewallRule {
                name: "Deny Guest".into(),
                action: Action::Deny,
                src: Ipv4Cidr::parse("10.20.99.0/24").unwrap(),
                dst: Ipv4Cidr::parse("10.20.0.0/16").unwrap(),
                port_start: 0, port_end: 65535,
            },
            FirewallRule {
                name: "Allow Guest Printer".into(),
                action: Action::Allow,
                src: Ipv4Cidr::parse("10.20.99.0/24").unwrap(),
                dst: Ipv4Cidr::parse("10.20.2.50/32").unwrap(),
                port_start: 9100, port_end: 9100,
            },
        ];
        assert_eq!(find_shadowed_rules(&rules), vec![(1, 2)]);
        let (act, matched) = trace_packet(&rules, parse_ipv4("10.20.99.12").unwrap(), parse_ipv4("10.20.2.50").unwrap(), 9100);
        assert_eq!(act, Action::Deny);
        assert_eq!(matched, Some(1));
    }
}
