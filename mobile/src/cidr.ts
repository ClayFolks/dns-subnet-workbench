// Made by Farbod Yekta.
// Shared IPv4 CIDR & DNS syntax helpers for the React Native companion app.
export interface MobileCIDRResult {
  ok: boolean;
  error?: string;
  cidr?: string;
  network?: string;
  broadcast?: string;
  netmask?: string;
  firstUsable?: string;
  lastUsable?: string;
  usableHosts?: number;
}

export function parseIPv4CIDR(input: string): MobileCIDRResult {
  const parts = input.trim().split('/');
  const octs = parts[0].split('.').map(Number);
  if (octs.length !== 4 || octs.some(o => !Number.isInteger(o) || o < 0 || o > 255)) {
    return { ok: false, error: 'Invalid IPv4 address' };
  }
  const prefix = parts.length === 2 ? Number(parts[1]) : 32;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    return { ok: false, error: 'Prefix must be 0..32' };
  }
  const ip = (((octs[0] << 24) | (octs[1] << 16) | (octs[2] << 8) | octs[3]) >>> 0);
  const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  const net = (ip & mask) >>> 0;
  const bcast = (net | (~mask >>> 0)) >>> 0;
  const fmt = (n: number) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  const usable = prefix === 32 ? 1 : prefix === 31 ? 2 : Math.pow(2, 32 - prefix) - 2;
  return {
    ok: true,
    cidr: fmt(net) + '/' + prefix,
    network: fmt(net),
    broadcast: fmt(bcast),
    netmask: fmt(mask),
    firstUsable: fmt(prefix >= 31 ? net : (net + 1) >>> 0),
    lastUsable: fmt(prefix >= 31 ? bcast : (bcast - 1) >>> 0),
    usableHosts: usable
  };
}
