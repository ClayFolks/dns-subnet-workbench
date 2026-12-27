// Made by Farbod Yekta.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const Core = require('../web/core.js');
const License = require('../web/license-core.js');
const ProGate = require('../web/pro-gate.js');
const presets = require('../data/presets.json');

test('IPv4 CIDR calculation: standard /24, /31 P2P, /32 host, mask notation', () => {
  const c24 = Core.parseIPv4CIDR('10.20.4.55/24');
  assert.equal(c24.ok, true);
  assert.equal(c24.network, '10.20.4.0');
  assert.equal(c24.broadcast, '10.20.4.255');
  assert.equal(c24.netmask, '255.255.255.0');
  assert.equal(c24.wildcard, '0.0.0.255');
  assert.equal(c24.firstUsable, '10.20.4.1');
  assert.equal(c24.lastUsable, '10.20.4.254');
  assert.equal(c24.usableHosts, 254);
  assert.equal(c24.rfc, 'RFC 1918');
  assert.equal(c24.isHostAligned, false);

  const c31 = Core.parseIPv4CIDR('10.0.0.0/31');
  assert.equal(c31.usableHosts, 2);
  assert.equal(c31.firstUsable, '10.0.0.0');
  assert.equal(c31.lastUsable, '10.0.0.1');

  const c32 = Core.parseIPv4CIDR('100.64.1.9/32');
  assert.equal(c32.usableHosts, 1);
  assert.equal(c32.rfc, 'RFC 6598');

  const maskNot = Core.parseIPv4CIDR('192.168.10.0/255.255.255.192');
  assert.equal(maskNot.ok, true);
  assert.equal(maskNot.prefix, 26);
  assert.equal(maskNot.usableHosts, 62);
});

test('IPv6 CIDR calculation: compression, expansion, /48 slash64 count, scopes', () => {
  const v6 = Core.parseIPv6CIDR('2001:0db8:0000:0000:0000:ff00:0042:8329/48');
  assert.equal(v6.ok, true);
  assert.equal(v6.network, '2001:db8::');
  assert.equal(v6.slash64Subnets, '65,536');
  assert.equal(v6.rfc, 'RFC 3849');

  const ula = Core.parseCIDR('fd12:3456:789a::1/64');
  assert.equal(ula.ok, true);
  assert.equal(ula.version, 6);
  assert.equal(ula.rfc, 'RFC 4193');
});

test('VLSM splitter allocates non-overlapping aligned subnets and computes gaps', () => {
  const res = Core.splitVLSM('10.20.0.0/22', [
    { name: 'Staff', hosts: 400 },
    { name: 'Servers', hosts: 100 },
    { name: 'Mgmt', hosts: 28 },
    { name: 'P2P', prefix: 30 }
  ]);
  assert.equal(res.ok, true);
  assert.equal(res.subnets.length, 4);
  assert.equal(res.subnets[0].cidr, '10.20.0.0/23');
  assert.equal(res.subnets[1].cidr, '10.20.2.0/25');
  assert.equal(res.subnets[2].cidr, '10.20.2.128/27');
  assert.equal(res.subnets[3].cidr, '10.20.2.160/30');
  assert.ok(res.gaps.length > 0);
  assert.equal(res.allocatedAddresses + res.freeAddresses, 1024);
});

test('CIDR supernetting merges contiguous blocks cleanly', () => {
  const sum = Core.summarizeCIDRs(['10.10.0.0/24', '10.10.1.0/24', '10.10.2.0/24', '10.10.3.0/24']);
  assert.equal(sum.ok, true);
  assert.deepEqual(sum.summarized, ['10.10.0.0/22']);
  assert.equal(sum.enclosingSupernet, '10.10.0.0/22');
});

test('VLAN plan validator catches overlaps, gateway-in-DHCP, and exports IaC', () => {
  const good = Core.validateVLANPlan(presets.enterpriseCampus.vlans);
  assert.equal(good.ok, true);
  assert.equal(good.errorCount, 0);

  const bad = Core.validateVLANPlan(presets.brokenDnsAudit.vlans);
  assert.equal(bad.ok, false);
  assert.ok(bad.issues.some(i => i.message.includes('CIDR Overlap')));

  const tf = Core.exportVLANs(presets.enterpriseCampus.vlans, 'terraform');
  assert.ok(tf.includes('resource "aws_subnet"'));
  const cisco = Core.exportVLANs(presets.enterpriseCampus.vlans, 'cisco');
  assert.ok(cisco.includes('interface Vlan10'));
});

test('Firewall analyzer detects shadowed rules, redundant rules, broad SSH exposure, and traces packets', () => {
  const analysis = Core.analyzeFirewallRules(presets.enterpriseCampus.firewall);
  assert.equal(analysis.counts.shadowed, 1);
  assert.equal(analysis.counts.redundant, 1);
  assert.equal(analysis.counts.exposures, 1);

  const traceAllowed = Core.tracePacket(presets.enterpriseCampus.firewall, {
    srcIp: '10.20.4.22', dstIp: '10.20.8.15', protocol: 'tcp', dstPort: 5432, direction: 'inbound'
  });
  assert.equal(traceAllowed.ok, true);
  assert.equal(traceAllowed.decision, 'allow');
  assert.equal(traceAllowed.matchedRule.id, 'R4');

  const traceShadowed = Core.tracePacket(presets.enterpriseCampus.firewall, {
    srcIp: '10.20.99.44', dstIp: '10.20.2.50', protocol: 'tcp', dstPort: 9100, direction: 'inbound'
  });
  assert.equal(traceShadowed.decision, 'deny');
  assert.equal(traceShadowed.matchedRule.id, 'R2');
});

test('DNS validator catches CNAME-at-apex, SPF >10 lookups, +all, duplicate SPF, invalid DMARC, and exports BIND/Terraform', () => {
  const clean = Core.validateDNSZone(presets.enterpriseCampus.dns, presets.enterpriseCampus.dnsOrigin);
  assert.equal(clean.ok, true);
  assert.equal(clean.errors, 0);

  const broken = Core.validateDNSZone(presets.brokenDnsAudit.dns, presets.brokenDnsAudit.dnsOrigin);
  assert.equal(broken.ok, false);
  assert.ok(broken.findings.some(f => f.message.includes('CNAME at zone apex')));
  assert.ok(broken.findings.some(f => f.message.includes('exceeding RFC 7208 limit of 10')));
  assert.ok(broken.findings.some(f => f.message.includes('Multiple SPF records')));
  assert.ok(broken.findings.some(f => f.message.includes('pct= must be 0..100')));

  const bind = Core.exportDNS(presets.enterpriseCampus.dns, 'corp-net.example', 'bind');
  assert.ok(bind.includes('$ORIGIN corp-net.example.'));
  const tf = Core.exportDNS(presets.enterpriseCampus.dns, 'corp-net.example', 'terraform');
  assert.ok(tf.includes('aws_route53_record'));
});

test('License core & ProGate validate DSW and ALL keys and reject wrong-app or tampered keys', () => {
  const dswKey = License.buildKey('DSW', 'ABCD2345');
  assert.ok(dswKey.startsWith('CF-DSW-ABCD-2345-'));
  assert.equal(License.validate(dswKey, 'dns-subnet-workbench').ok, true);
  assert.equal(License.validate(dswKey, 'DSW').scope, 'app');

  const allKey = License.buildKey('ALL', 'WXYZ6789');
  assert.equal(License.validate(allKey, 'dns-subnet-workbench').scope, 'all');

  const wrongAppKey = License.buildKey('JTI', 'ABCD2345');
  assert.equal(License.validate(wrongAppKey, 'DSW').reason, 'wrong-app');

  const tampered = dswKey.slice(0, -1) + (dswKey.endsWith('2') ? '3' : '2');
  assert.equal(License.validate(tampered, 'DSW').reason, 'bad-checksum');

  const ctrl = ProGate.createController({ app: 'dns-subnet-workbench' });
  assert.equal(ctrl.isUnlocked(), false);
  assert.equal(ctrl.activate(dswKey).ok, true);
  assert.equal(ctrl.isUnlocked(), true);
});
