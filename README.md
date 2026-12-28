# DNS, Subnet & Firewall Workbench

An offline-first network engineering workbench for sysadmins, cloud architects, DevOps engineers, and homelab builders. Calculate IPv4 & IPv6 CIDR subnets, allocate VLSM blocks, design overlap-free VLAN topologies, audit firewall rule conflicts & trace packets, and validate DNS / SPF / DMARC / DKIM zones — 100% locally in your browser with zero telemetry.

**Live app:** https://clayfolks.github.io/dns-subnet-workbench/

**Unlock Pro — $4.99 one-time:** [Buy on Payhip ($4.99)](https://payhip.com/b/3w74X) · [Buy on Ko-fi ($4.99)](https://ko-fi.com/s/eb9a4e33e1)

## Languages and tech stack

| Component | Languages & Technologies |
| --- | --- |
| Browser Workbench (PWA) | TypeScript, HTML5, CSS3, JavaScript (zero runtime CDN dependencies) |
| Core Math & ACL Engine Crate | Rust (`rust/` with `cargo test` unit tests) |
| Local REST API & OpenAPI Spec | Go (`go/` stdlib HTTP server + `go test` + `api/openapi.json`) |
| Mobile Companion App | TypeScript, React Native (Expo) (`mobile/`) |
| Enterprise & Homelab Presets | JSON (`data/presets.json`) |

## Key features

- **IPv4 & IPv6 CIDR Calculator (Free):** Canonical CIDR breakdown, network/broadcast/netmask/wildcard, usable host range (including RFC 3021 `/31` and `/32`), RFC 1918 / CGNAT / Link-Local / ULA scope classification, and color-coded binary bitmasks.
- **VLSM Subnet Splitter & Route Summarizer (Pro):** Allocate variable-length subnets largest-first by host count or prefix, inspect exact unallocated gap CIDRs, and summarize contiguous CIDR lists into minimal route-table entries + enclosing supernet.
- **VLAN & Address Plan Designer (Pro):** Multi-VLAN topology table with automatic CIDR overlap checks, gateway/DHCP pool bounds validation, and one-click exports to **Markdown, CSV, JSON, Cisco IOS, pfSense, and Terraform**.
- **Firewall Rule Conflict & Shadowing Analyzer + Packet Tracer (Pro):** Top-to-bottom ACL evaluation detecting **shadowed rules**, **redundant rules**, **partial conflicts**, and overly broad `0.0.0.0/0` exposures on sensitive ports (SSH, RDP, PostgreSQL, MySQL, Redis, MongoDB, SMB, Kubernetes API). Includes a step-by-step **Interactive Packet Tracer**.
- **DNS Zone & Email Auth Validator (Free + Pro):** Free tier validates basic syntax up to 5 records; Pro unlocks unlimited records, RFC 7208 **SPF >10 DNS-lookup** detection, **DMARC** & **DKIM** policy auditing, CNAME-at-apex & coexistence checks, and **BIND zone file / Terraform Route53 / JSON** exports.

## Free vs. Pro ($4.99 Lifetime)

- **Free:** IPv4 & IPv6 CIDR calculator, binary bitmask view, basic DNS syntax check (up to 5 records), and sample presets.
- **Pro ($4.99, key format `CF-DSW-XXXX-XXXX-XXXX` or universal `CF-ALL-...`):** Unlocks VLSM splitting & supernetting, VLAN topology designer + IaC exports, Firewall rule conflict/shadowing analyzer & packet tracer, full DNS/SPF/DMARC/DKIM auditor & BIND/Terraform exports, and Saved Workspaces.

## Running tests locally

```bash
# JavaScript / Core engine & License tests
node --test tests/core.test.mjs

# Rust CIDR, VLSM & Firewall engine tests
cd rust && cargo test

# Go REST API tests
cd go && go test -v ./...
```

## License

MIT — Copyright (c) 2026 ClayFolks.
