// Made by Farbod Yekta.
// TypeScript type definitions for DNS, Subnet & Firewall Workbench core engine.
export interface IPv4CIDRResult {
  ok: true;
  version: 4;
  input: string;
  cidr: string;
  ip: string;
  ipInt: number;
  prefix: number;
  network: string;
  networkInt: number;
  broadcast: string;
  broadcastInt: number;
  netmask: string;
  wildcard: string;
  firstUsable: string;
  lastUsable: string;
  totalAddresses: number;
  usableHosts: number;
  binaryIp: string;
  binaryMask: string;
  binaryNetwork: string;
  ipClass: string;
  scope: string;
  rfc: string;
  isHostAligned: boolean;
}

export interface IPv6CIDRResult {
  ok: true;
  version: 6;
  input: string;
  cidr: string;
  ip: string;
  expanded: string;
  prefix: number;
  network: string;
  networkExpanded: string;
  lastAddress: string;
  lastAddressExpanded: string;
  totalAddresses: string;
  slash64Subnets: string;
  scope: string;
  rfc: string;
}

export interface VLSMRequirement {
  name: string;
  hosts?: number;
  prefix?: number;
}

export interface VLANEntry {
  vlanId: number;
  name: string;
  cidr: string;
  gateway?: string;
  dhcpRange?: string;
  zone?: string;
  notes?: string;
}

export interface FirewallRule {
  id?: string;
  name: string;
  action: "allow" | "deny";
  direction: "inbound" | "outbound" | "both";
  protocol: "tcp" | "udp" | "icmp" | "any";
  srcCidr: string;
  dstCidr: string;
  ports: string;
  enabled?: boolean;
  comment?: string;
}

export interface PacketProbe {
  srcIp: string;
  dstIp: string;
  protocol: "tcp" | "udp" | "icmp";
  dstPort?: number;
  direction: "inbound" | "outbound";
}

export interface DNSRecord {
  name: string;
  ttl: number;
  type: "A" | "AAAA" | "CNAME" | "MX" | "TXT" | "SRV" | "CAA" | "NS" | "PTR";
  value: string;
}
