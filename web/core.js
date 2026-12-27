/*!
 * DNS, Subnet & Firewall Workbench - Core Network Engineering Engine
 * Zero external dependencies. Runs identically in Browser and Node.js.
 * Copyright (c) 2026 ClayFolks
 */
// Made by Farbod Yekta.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) { module.exports = factory(); }
  else { root.DSWCore = factory(); }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  function parseIPv4(ip) {
    if (typeof ip !== 'string') return null;
    var s = ip.trim();
    var parts = s.split('.');
    if (parts.length !== 4) return null;
    var num = 0;
    for (var i = 0; i < 4; i++) {
      if (!/^(0|[1-9]\d{0,2})$/.test(parts[i])) return null;
      var oct = Number(parts[i]);
      if (oct < 0 || oct > 255) return null;
      num = ((num << 8) | oct) >>> 0;
    }
    return num >>> 0;
  }

  function intToIPv4(n) {
    var u = n >>> 0;
    return [(u >>> 24) & 255, (u >>> 16) & 255, (u >>> 8) & 255, u & 255].join('.');
  }

  function intToBinaryIPv4(n) {
    var u = n >>> 0;
    var out = [];
    for (var i = 24; i >= 0; i -= 8) {
      out.push(((u >>> i) & 255).toString(2).padStart(8, '0'));
    }
    return out.join('.');
  }

  function prefixToMask4(prefix) {
    if (prefix === 0) return 0;
    return (0xffffffff << (32 - prefix)) >>> 0;
  }

  function mask4ToPrefix(maskStr) {
    var m = parseIPv4(maskStr);
    if (m === null) return null;
    var seenZero = false;
    var prefix = 0;
    for (var i = 31; i >= 0; i--) {
      var bit = (m >>> i) & 1;
      if (bit === 1) {
        if (seenZero) return null;
        prefix++;
      } else {
        seenZero = true;
      }
    }
    return prefix;
  }

  function classifyIPv4(ipInt) {
    var a = (ipInt >>> 24) & 255;
    var b = (ipInt >>> 16) & 255;
    var c = (ipInt >>> 8) & 255;
    var ipClass = a < 128 ? 'Class A' : a < 192 ? 'Class B' : a < 224 ? 'Class C' : a < 240 ? 'Class D (Multicast)' : 'Class E (Reserved)';
    var scope = 'Public Routable';
    var rfc = 'Global Unicast';
    if (a === 10) { scope = 'Private (RFC 1918)'; rfc = 'RFC 1918'; }
    else if (a === 172 && b >= 16 && b <= 31) { scope = 'Private (RFC 1918)'; rfc = 'RFC 1918'; }
    else if (a === 192 && b === 168) { scope = 'Private (RFC 1918)'; rfc = 'RFC 1918'; }
    else if (a === 100 && b >= 64 && b <= 127) { scope = 'Carrier-Grade NAT (CGNAT)'; rfc = 'RFC 6598'; }
    else if (a === 127) { scope = 'Loopback'; rfc = 'RFC 1122'; }
    else if (a === 169 && b === 254) { scope = 'Link-Local (APIPA)'; rfc = 'RFC 3927'; }
    else if (a === 0) { scope = 'This Network / Unspecified'; rfc = 'RFC 1122'; }
    else if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) {
      scope = 'Documentation (TEST-NET)'; rfc = 'RFC 5737';
    }
    else if (a === 198 && (b === 18 || b === 19)) { scope = 'Benchmarking'; rfc = 'RFC 2544'; }
    else if (a >= 224 && a <= 239) { scope = 'Multicast'; rfc = 'RFC 5771'; }
    else if (a >= 240) { scope = 'Reserved / Future Use'; rfc = 'RFC 1112'; }
    return { ipClass: ipClass, scope: scope, rfc: rfc };
  }

  function parseIPv4CIDR(input) {
    if (typeof input !== 'string') return { ok: false, error: 'CIDR must be a string' };
    var raw = input.trim();
    if (!raw) return { ok: false, error: 'Empty CIDR input' };
    var parts = raw.split('/');
    if (parts.length > 2) return { ok: false, error: 'Invalid CIDR format: ' + raw };
    var ipInt = parseIPv4(parts[0]);
    if (ipInt === null) return { ok: false, error: 'Invalid IPv4 address: ' + parts[0] };
    var prefix = 32;
    if (parts.length === 2) {
      if (parts[1].indexOf('.') !== -1) {
        prefix = mask4ToPrefix(parts[1]);
        if (prefix === null) return { ok: false, error: 'Invalid subnet mask: ' + parts[1] };
      } else {
        if (!/^\d{1,2}$/.test(parts[1])) return { ok: false, error: 'Invalid prefix length: ' + parts[1] };
        prefix = Number(parts[1]);
        if (prefix < 0 || prefix > 32) return { ok: false, error: 'Prefix must be 0..32' };
      }
    }
    var mask = prefixToMask4(prefix);
    var wildcard = (~mask) >>> 0;
    var network = (ipInt & mask) >>> 0;
    var broadcast = (network | wildcard) >>> 0;
    var total = Math.pow(2, 32 - prefix);
    var usable, firstUsable, lastUsable;
    if (prefix === 32) {
      usable = 1; firstUsable = network; lastUsable = network;
    } else if (prefix === 31) {
      usable = 2; firstUsable = network; lastUsable = broadcast;
    } else {
      usable = total - 2; firstUsable = (network + 1) >>> 0; lastUsable = (broadcast - 1) >>> 0;
    }
    var cls = classifyIPv4(network);
    return {
      ok: true, version: 4, input: raw, cidr: intToIPv4(network) + '/' + prefix,
      ip: intToIPv4(ipInt), ipInt: ipInt, prefix: prefix,
      network: intToIPv4(network), networkInt: network,
      broadcast: intToIPv4(broadcast), broadcastInt: broadcast,
      netmask: intToIPv4(mask), wildcard: intToIPv4(wildcard),
      firstUsable: intToIPv4(firstUsable), lastUsable: intToIPv4(lastUsable),
      totalAddresses: total, usableHosts: usable,
      binaryIp: intToBinaryIPv4(ipInt), binaryMask: intToBinaryIPv4(mask), binaryNetwork: intToBinaryIPv4(network),
      ipClass: cls.ipClass, scope: cls.scope, rfc: cls.rfc, isHostAligned: ipInt === network
    };
  }

  var MASK128 = (1n << 128n) - 1n;

  function parseIPv6(ip) {
    if (typeof ip !== 'string') return null;
    var s = ip.trim().toLowerCase();
    if (!s) return null;
    var pct = s.indexOf('%');
    if (pct !== -1) s = s.slice(0, pct);
    var doubleCount = (s.match(/::/g) || []).length;
    if (doubleCount > 1) return null;
    var halves = s.split('::');
    var left = halves[0] ? halves[0].split(':') : [];
    var right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    function expandV4Tail(arr) {
      if (arr.length && arr[arr.length - 1].indexOf('.') !== -1) {
        var v4 = parseIPv4(arr[arr.length - 1]);
        if (v4 === null) return false;
        arr.pop();
        arr.push(((v4 >>> 16) & 0xffff).toString(16));
        arr.push((v4 & 0xffff).toString(16));
      }
      return true;
    }
    if (halves.length === 2) { if (!expandV4Tail(right)) return null; }
    else { if (!expandV4Tail(left)) return null; }
    var missing = 8 - (left.length + right.length);
    if (halves.length === 1 && missing !== 0) return null;
    if (halves.length === 2 && missing < 1) return null;
    var groups = left.concat(new Array(missing > 0 ? missing : 0).fill('0'), right);
    if (groups.length !== 8) return null;
    var val = 0n;
    for (var i = 0; i < 8; i++) {
      if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
      val = (val << 16n) | BigInt(parseInt(groups[i], 16));
    }
    return val;
  }

  function bigIntToIPv6Expanded(n) {
    var groups = [];
    for (var i = 7; i >= 0; i--) {
      groups.push(Number((n >> BigInt(i * 16)) & 0xffffn).toString(16).padStart(4, '0'));
    }
    return groups.join(':');
  }

  function bigIntToIPv6Compressed(n) {
    var groups = [];
    for (var i = 7; i >= 0; i--) {
      groups.push(Number((n >> BigInt(i * 16)) & 0xffffn).toString(16));
    }
    var bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
    for (var j = 0; j < 8; j++) {
      if (groups[j] === '0') {
        if (curStart === -1) { curStart = j; curLen = 1; } else curLen++;
        if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
      } else { curStart = -1; curLen = 0; }
    }
    if (bestLen < 2) return groups.join(':');
    return groups.slice(0, bestStart).join(':') + '::' + groups.slice(bestStart + bestLen).join(':');
  }

  function classifyIPv6(val) {
    if (val === 0n) return { scope: 'Unspecified (::)', rfc: 'RFC 4291' };
    if (val === 1n) return { scope: 'Loopback (::1)', rfc: 'RFC 4291' };
    var top16 = Number((val >> 112n) & 0xffffn);
    var top32 = Number((val >> 96n) & 0xffffffffn);
    if ((top16 & 0xff00) === 0xff00) return { scope: 'Multicast (ff00::/8)', rfc: 'RFC 4291' };
    if ((top16 & 0xffc0) === 0xfe80) return { scope: 'Link-Local Unicast (fe80::/10)', rfc: 'RFC 4291' };
    if ((top16 & 0xfe00) === 0xfc00) return { scope: 'Unique Local Address (ULA fc00::/7)', rfc: 'RFC 4193' };
    if (top32 === 0x20010db8) return { scope: 'Documentation (2001:db8::/32)', rfc: 'RFC 3849' };
    if ((val >> 32n) === 0xffffn) return { scope: 'IPv4-Mapped IPv6 (::ffff:0:0/96)', rfc: 'RFC 4291' };
    if ((top16 & 0xe000) === 0x2000) return { scope: 'Global Unicast (2000::/3)', rfc: 'RFC 4291' };
    return { scope: 'Reserved / Special', rfc: 'IANA IPv6' };
  }

  function formatBigCount(n) {
    var s = n.toString();
    if (s.length <= 15) return s.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    return s[0] + '.' + s.slice(1, 4) + 'e+' + (s.length - 1);
  }

  function parseIPv6CIDR(input) {
    if (typeof input !== 'string') return { ok: false, error: 'CIDR must be a string' };
    var raw = input.trim();
    var parts = raw.split('/');
    if (parts.length > 2) return { ok: false, error: 'Invalid IPv6 CIDR: ' + raw };
    var val = parseIPv6(parts[0]);
    if (val === null) return { ok: false, error: 'Invalid IPv6 address: ' + parts[0] };
    var prefix = 128;
    if (parts.length === 2) {
      if (!/^\d{1,3}$/.test(parts[1])) return { ok: false, error: 'Invalid IPv6 prefix: ' + parts[1] };
      prefix = Number(parts[1]);
      if (prefix < 0 || prefix > 128) return { ok: false, error: 'IPv6 prefix must be 0..128' };
    }
    var hostBits = BigInt(128 - prefix);
    var mask = prefix === 0 ? 0n : (MASK128 << hostBits) & MASK128;
    var net = val & mask;
    var last = net | (MASK128 ^ mask);
    var total = 1n << hostBits;
    var slash64Count = prefix <= 64 ? (1n << BigInt(64 - prefix)) : 0n;
    var cls = classifyIPv6(net);
    return {
      ok: true, version: 6, input: raw, cidr: bigIntToIPv6Compressed(net) + '/' + prefix,
      ip: bigIntToIPv6Compressed(val), expanded: bigIntToIPv6Expanded(val), prefix: prefix,
      network: bigIntToIPv6Compressed(net), networkExpanded: bigIntToIPv6Expanded(net),
      lastAddress: bigIntToIPv6Compressed(last), lastAddressExpanded: bigIntToIPv6Expanded(last),
      totalAddresses: formatBigCount(total),
      slash64Subnets: prefix <= 64 ? formatBigCount(slash64Count) : '< 1 (/64)',
      scope: cls.scope, rfc: cls.rfc
    };
  }

  function parseCIDR(input) {
    if (typeof input !== 'string') return { ok: false, error: 'Input must be a string' };
    var s = input.trim();
    return s.indexOf(':') !== -1 ? parseIPv6CIDR(s) : parseIPv4CIDR(s);
  }

  function prefixForHosts(hosts) {
    var h = Math.max(1, Math.floor(Number(hosts) || 1));
    if (h === 1) return 32;
    if (h === 2) return 30;
    var bits = Math.ceil(Math.log2(h + 2));
    return Math.max(0, 32 - bits);
  }

  function rangeToCIDRs(start, end) {
    var res = [];
    var cur = start >>> 0;
    var lim = end >>> 0;
    while (cur <= lim) {
      var maxSize = cur === 0 ? 32 : Math.floor(Math.log2((cur & -cur) >>> 0));
      var remLog = Math.floor(Math.log2(lim - cur + 1));
      var bits = Math.min(maxSize, remLog);
      res.push(intToIPv4(cur) + '/' + (32 - bits));
      var step = Math.pow(2, bits);
      if (cur + step > 0xffffffff) break;
      cur = (cur + step) >>> 0;
    }
    return res;
  }

  function splitVLSM(parentCidrStr, requirements) {
    var parent = parseIPv4CIDR(parentCidrStr);
    if (!parent.ok) return { ok: false, error: parent.error };
    if (!Array.isArray(requirements) || requirements.length === 0) {
      return { ok: false, error: 'Provide at least one subnet requirement' };
    }
    var reqs = requirements.map(function (r, idx) {
      var p;
      if (r.prefix !== undefined && r.prefix !== null && r.prefix !== '') {
        p = Number(r.prefix);
        if (!Number.isInteger(p) || p < parent.prefix || p > 32) {
          return { invalid: 'Prefix /' + r.prefix + ' must be between /' + parent.prefix + ' and /32', name: r.name || ('Subnet ' + (idx + 1)) };
        }
      } else {
        var hosts = Math.max(1, Number(r.hosts) || 1);
        p = prefixForHosts(hosts);
        if (p < parent.prefix) {
          return { invalid: 'Requested ' + hosts + ' hosts requires /' + p + ' which exceeds parent /' + parent.prefix, name: r.name || ('Subnet ' + (idx + 1)) };
        }
      }
      return {
        origIndex: idx,
        name: (r.name || ('Subnet ' + (idx + 1))).trim(),
        requestedHosts: r.hosts ? Number(r.hosts) : (p === 32 ? 1 : p === 31 ? 2 : Math.pow(2, 32 - p) - 2),
        prefix: p,
        size: Math.pow(2, 32 - p)
      };
    });
    var bad = reqs.find(function (x) { return x.invalid; });
    if (bad) return { ok: false, error: bad.name + ': ' + bad.invalid };
    reqs.sort(function (a, b) { return a.prefix - b.prefix || a.origIndex - b.origIndex; });
    var cursor = parent.networkInt;
    var parentEnd = parent.broadcastInt;
    var allocated = [];
    var allocatedTotal = 0;
    for (var i = 0; i < reqs.length; i++) {
      var req = reqs[i];
      var rem = cursor % req.size;
      if (rem !== 0) cursor = (cursor + (req.size - rem)) >>> 0;
      var end = cursor + req.size - 1;
      if (end > parentEnd || cursor < parent.networkInt) {
        return { ok: false, error: 'Insufficient address space in ' + parent.cidr + ' to allocate "' + req.name + '" (/' + req.prefix + ')', partial: allocated };
      }
      var info = parseIPv4CIDR(intToIPv4(cursor) + '/' + req.prefix);
      allocated.push({
        name: req.name, requestedHosts: req.requestedHosts, cidr: info.cidr,
        network: info.network, broadcast: info.broadcast, netmask: info.netmask,
        firstUsable: info.firstUsable, lastUsable: info.lastUsable, usableHosts: info.usableHosts,
        totalAddresses: info.totalAddresses,
        utilizationPct: Math.min(100, Math.round((req.requestedHosts / Math.max(1, info.usableHosts)) * 1000) / 10),
        startInt: info.networkInt, endInt: info.broadcastInt
      });
      allocatedTotal += req.size;
      cursor = (end + 1) >>> 0;
      if (end === 0xffffffff) break;
    }
    var sorted = allocated.slice().sort(function (a, b) { return a.startInt - b.startInt; });
    var gaps = [];
    var gapCursor = parent.networkInt;
    for (var g = 0; g < sorted.length; g++) {
      if (sorted[g].startInt > gapCursor) gaps = gaps.concat(rangeToCIDRs(gapCursor, sorted[g].startInt - 1));
      gapCursor = sorted[g].endInt + 1;
    }
    if (gapCursor <= parentEnd) gaps = gaps.concat(rangeToCIDRs(gapCursor, parentEnd));
    return {
      ok: true, parent: parent, subnets: allocated, gaps: gaps,
      allocatedAddresses: allocatedTotal, freeAddresses: parent.totalAddresses - allocatedTotal,
      parentUtilizationPct: Math.round((allocatedTotal / parent.totalAddresses) * 1000) / 10
    };
  }

  function summarizeCIDRs(cidrList) {
    if (!Array.isArray(cidrList) || cidrList.length === 0) return { ok: false, error: 'Provide at least one CIDR block' };
    var ranges = [];
    for (var i = 0; i < cidrList.length; i++) {
      var p = parseIPv4CIDR(cidrList[i]);
      if (!p.ok) return { ok: false, error: 'Line ' + (i + 1) + ': ' + p.error };
      ranges.push({ start: p.networkInt, end: p.broadcastInt, cidr: p.cidr });
    }
    ranges.sort(function (a, b) { return a.start - b.start || a.end - b.end; });
    var merged = [{ start: ranges[0].start, end: ranges[0].end }];
    for (var j = 1; j < ranges.length; j++) {
      var prev = merged[merged.length - 1];
      if (ranges[j].start <= prev.end + 1) { if (ranges[j].end > prev.end) prev.end = ranges[j].end; }
      else merged.push({ start: ranges[j].start, end: ranges[j].end });
    }
    var minimal = [];
    for (var m = 0; m < merged.length; m++) minimal = minimal.concat(rangeToCIDRs(merged[m].start, merged[m].end));
    var minStart = merged[0].start, maxEnd = merged[merged.length - 1].end;
    var diff = (minStart ^ maxEnd) >>> 0;
    var hostBits = diff === 0 ? 0 : Math.floor(Math.log2(diff)) + 1;
    var superPrefix = 32 - hostBits;
    var superNet = (minStart & prefixToMask4(superPrefix)) >>> 0;
    return { ok: true, inputCount: cidrList.length, summarized: minimal, enclosingSupernet: intToIPv4(superNet) + '/' + superPrefix };
  }

  function cidrOverlaps4(a, b) { return a.networkInt <= b.broadcastInt && b.networkInt <= a.broadcastInt; }
  function cidrContains4(outer, inner) { return outer.networkInt <= inner.networkInt && outer.broadcastInt >= inner.broadcastInt; }

  function validateVLANPlan(vlans) {
    var issues = [], parsed = [], seenIds = {};
    for (var i = 0; i < vlans.length; i++) {
      var v = vlans[i], id = Number(v.vlanId);
      var label = 'VLAN ' + v.vlanId + ' (' + (v.name || 'Unnamed') + ')';
      if (!Number.isInteger(id) || id < 1 || id > 4094) {
        issues.push({ severity: 'error', vlanId: v.vlanId, message: label + ': VLAN ID must be an integer between 1 and 4094.' });
      } else if (seenIds[id]) {
        issues.push({ severity: 'error', vlanId: v.vlanId, message: 'Duplicate VLAN ID ' + id + ' ("' + v.name + '" conflicts with "' + seenIds[id] + '").' });
      } else { seenIds[id] = v.name || ('VLAN ' + id); }
      var c = parseIPv4CIDR(v.cidr || '');
      if (!c.ok) { issues.push({ severity: 'error', vlanId: v.vlanId, message: label + ': Invalid CIDR - ' + c.error }); continue; }
      if (!c.isHostAligned) issues.push({ severity: 'warning', vlanId: v.vlanId, message: label + ': CIDR "' + v.cidr + '" has host bits set; canonical network is ' + c.cidr + '.' });
      var gwInt = null;
      if (v.gateway && v.gateway.trim()) {
        gwInt = parseIPv4(v.gateway);
        if (gwInt === null) issues.push({ severity: 'error', vlanId: v.vlanId, message: label + ': Invalid gateway IP "' + v.gateway + '".' });
        else if (gwInt < c.networkInt || gwInt > c.broadcastInt) issues.push({ severity: 'error', vlanId: v.vlanId, message: label + ': Gateway ' + v.gateway + ' is outside ' + c.cidr + '.' });
        else if (c.prefix <= 30 && (gwInt === c.networkInt || gwInt === c.broadcastInt)) issues.push({ severity: 'error', vlanId: v.vlanId, message: label + ': Gateway ' + v.gateway + ' cannot be network or broadcast address.' });
      }
      if (v.dhcpRange && v.dhcpRange.trim() && v.dhcpRange.toLowerCase() !== 'none') {
        var dp = v.dhcpRange.split('-').map(function (s) { return s.trim(); });
        if (dp.length !== 2) issues.push({ severity: 'warning', vlanId: v.vlanId, message: label + ': DHCP range should be formatted as "startIP - endIP".' });
        else {
          var ds = parseIPv4(dp[0]), de = parseIPv4(dp[1]);
          if (ds === null || de === null || ds > de) issues.push({ severity: 'error', vlanId: v.vlanId, message: label + ': Invalid DHCP range "' + v.dhcpRange + '".' });
          else {
            if (ds <= c.networkInt || de >= c.broadcastInt) issues.push({ severity: 'error', vlanId: v.vlanId, message: label + ': DHCP range ' + v.dhcpRange + ' extends outside usable hosts of ' + c.cidr + '.' });
            if (gwInt !== null && gwInt >= ds && gwInt <= de) issues.push({ severity: 'error', vlanId: v.vlanId, message: label + ': Gateway ' + v.gateway + ' falls inside DHCP pool ' + v.dhcpRange + '.' });
          }
        }
      }
      parsed.push({ vlan: v, cidr: c, label: label });
    }
    for (var a = 0; a < parsed.length; a++) {
      for (var b = a + 1; b < parsed.length; b++) {
        if (cidrOverlaps4(parsed[a].cidr, parsed[b].cidr)) {
          issues.push({ severity: 'error', vlanId: parsed[b].vlan.vlanId, message: 'CIDR Overlap: ' + parsed[a].label + ' (' + parsed[a].cidr.cidr + ') overlaps with ' + parsed[b].label + ' (' + parsed[b].cidr.cidr + ').' });
        }
      }
    }
    var errorCount = issues.filter(function (x) { return x.severity === 'error'; }).length;
    var warnCount = issues.filter(function (x) { return x.severity === 'warning'; }).length;
    return { ok: errorCount === 0, errorCount: errorCount, warnCount: warnCount, issues: issues, parsed: parsed };
  }

  function exportVLANs(vlans, format) {
    if (format === 'json') return JSON.stringify(vlans, null, 2);
    if (format === 'csv') {
      var rows = ['vlan_id,name,cidr,gateway,dhcp_range,zone,notes'];
      vlans.forEach(function (v) {
        rows.push([v.vlanId, v.name, v.cidr, v.gateway || '', v.dhcpRange || '', v.zone || '', v.notes || ''].map(function (cell) {
          var s = String(cell); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
        }).join(','));
      });
      return rows.join('\n');
    }
    if (format === 'markdown') {
      var bt = String.fromCharCode(96);
      var md = ['| VLAN | Name | CIDR | Gateway | DHCP Range | Zone | Notes |', '|---:|---|---|---|---|---|---|'];
      vlans.forEach(function (v) {
        md.push('| ' + v.vlanId + ' | ' + (v.name || '') + ' | ' + bt + (v.cidr || '') + bt + ' | ' + bt + (v.gateway || '-') + bt + ' | ' + (v.dhcpRange || 'None') + ' | ' + (v.zone || '-') + ' | ' + (v.notes || '') + ' |');
      });
      return md.join('\n');
    }
    if (format === 'cisco') {
      var ios = ['! Cisco IOS VLAN & SVI Configuration (DNS, Subnet & Firewall Workbench)'];
      vlans.forEach(function (v) {
        var c = parseIPv4CIDR(v.cidr || '');
        var safeName = String(v.name || ('VLAN_' + v.vlanId)).replace(/[^A-Za-z0-9_-]/g, '_');
        ios.push('vlan ' + v.vlanId, ' name ' + safeName, '!', 'interface Vlan' + v.vlanId, ' description ' + (v.name || safeName) + (v.zone ? ' [' + v.zone + ']' : ''));
        if (c.ok && v.gateway) ios.push(' ip address ' + v.gateway + ' ' + c.netmask);
        ios.push(' no shutdown', '!');
      });
      return ios.join('\n');
    }
    if (format === 'terraform') {
      var tf = ['# Terraform AWS Subnet Definitions (DNS, Subnet & Firewall Workbench)'];
      vlans.forEach(function (v) {
        var slug = String(v.name || ('vlan_' + v.vlanId)).toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '');
        tf.push('resource "aws_subnet" "vlan_' + v.vlanId + '_' + slug + '" {', '  vpc_id     = aws_vpc.main.id', '  cidr_block = "' + (v.cidr || '') + '"', '  tags = {', '    Name = "' + (v.name || ('VLAN-' + v.vlanId)) + '"', '    VLAN = "' + v.vlanId + '"');
        if (v.zone) tf.push('    Zone = "' + v.zone + '"');
        tf.push('  }', '}', '');
      });
      return tf.join('\n');
    }
    if (format === 'pfsense') {
      var pf = ['# pfSense / OPNsense VLAN Interface Plan'];
      vlans.forEach(function (v) {
        var c = parseIPv4CIDR(v.cidr || '');
        pf.push('[VLAN ' + v.vlanId + ' - ' + (v.name || 'Unnamed') + ']', '  Parent Interface : ix0 (trunk)', '  VLAN Tag         : ' + v.vlanId, '  IPv4 / Gateway   : ' + (v.gateway || 'N/A') + (c.ok ? '/' + c.prefix : ''), '  DHCP Pool        : ' + (v.dhcpRange || 'Disabled'), '  Trust Zone       : ' + (v.zone || 'Internal'), '');
      });
      return pf.join('\n');
    }
    return '';
  }

  var SENSITIVE_PORTS = {
    22: 'SSH', 23: 'Telnet (Unencrypted)', 445: 'SMB / File Sharing', 1433: 'Microsoft SQL Server',
    2375: 'Docker Daemon (Unencrypted)', 3306: 'MySQL / MariaDB', 3389: 'RDP (Remote Desktop)',
    5432: 'PostgreSQL', 6379: 'Redis', 6443: 'Kubernetes API Server', 9200: 'Elasticsearch', 27017: 'MongoDB'
  };

  function parsePortSpec(spec) {
    if (spec === undefined || spec === null || String(spec).trim() === '' || String(spec).trim().toLowerCase() === 'any' || String(spec).trim() === '*') {
      return { ok: true, any: true, ranges: [[0, 65535]] };
    }
    var parts = String(spec).split(','), ranges = [];
    for (var i = 0; i < parts.length; i++) {
      var seg = parts[i].trim();
      if (!seg) continue;
      if (seg.indexOf('-') !== -1) {
        var ab = seg.split('-').map(function (x) { return x.trim(); });
        if (ab.length !== 2 || !/^\d+$/.test(ab[0]) || !/^\d+$/.test(ab[1])) return { ok: false, error: 'Invalid port range: ' + seg };
        var a = Number(ab[0]), b = Number(ab[1]);
        if (a < 0 || b > 65535 || a > b) return { ok: false, error: 'Port out of bounds: ' + seg };
        ranges.push([a, b]);
      } else {
        if (!/^\d+$/.test(seg)) return { ok: false, error: 'Invalid port: ' + seg };
        var p = Number(seg);
        if (p < 0 || p > 65535) return { ok: false, error: 'Port out of bounds: ' + seg };
        ranges.push([p, p]);
      }
    }
    if (!ranges.length) return { ok: true, any: true, ranges: [[0, 65535]] };
    ranges.sort(function (x, y) { return x[0] - y[0] || x[1] - y[1]; });
    var merged = [ranges[0].slice()];
    for (var j = 1; j < ranges.length; j++) {
      var prev = merged[merged.length - 1];
      if (ranges[j][0] <= prev[1] + 1) { if (ranges[j][1] > prev[1]) prev[1] = ranges[j][1]; }
      else merged.push(ranges[j].slice());
    }
    return { ok: true, any: merged.length === 1 && merged[0][0] === 0 && merged[0][1] === 65535, ranges: merged };
  }

  function portsContain(outer, inner) {
    if (outer.any) return true;
    for (var i = 0; i < inner.ranges.length; i++) {
      var r = inner.ranges[i], covered = false;
      for (var j = 0; j < outer.ranges.length; j++) {
        if (outer.ranges[j][0] <= r[0] && outer.ranges[j][1] >= r[1]) { covered = true; break; }
      }
      if (!covered) return false;
    }
    return true;
  }

  function portsOverlap(a, b) {
    if (a.any || b.any) return true;
    for (var i = 0; i < a.ranges.length; i++) {
      for (var j = 0; j < b.ranges.length; j++) {
        if (a.ranges[i][0] <= b.ranges[j][1] && b.ranges[j][0] <= a.ranges[i][1]) return true;
      }
    }
    return false;
  }

  function portInSpec(port, spec) {
    if (spec.any) return true;
    for (var i = 0; i < spec.ranges.length; i++) { if (port >= spec.ranges[i][0] && port <= spec.ranges[i][1]) return true; }
    return false;
  }

  function dirContains(o, i) { return o === 'both' || o === i; }
  function dirOverlaps(a, b) { return a === 'both' || b === 'both' || a === b; }
  function protoContains(o, i) { return o === 'any' || o === i; }
  function protoOverlaps(a, b) { return a === 'any' || b === 'any' || a === b; }

  function normalizeFirewallRule(r, idx) {
    var srcStr = (r.srcCidr || '0.0.0.0/0').trim();
    var dstStr = (r.dstCidr || '0.0.0.0/0').trim();
    if (srcStr.toLowerCase() === 'any') srcStr = '0.0.0.0/0';
    if (dstStr.toLowerCase() === 'any') dstStr = '0.0.0.0/0';
    return {
      index: idx + 1, id: r.id || ('R' + (idx + 1)), name: r.name || ('Rule #' + (idx + 1)),
      action: String(r.action || 'deny').toLowerCase() === 'allow' ? 'allow' : 'deny',
      direction: ['inbound', 'outbound', 'both'].indexOf(String(r.direction || 'inbound').toLowerCase()) !== -1 ? String(r.direction || 'inbound').toLowerCase() : 'inbound',
      protocol: ['tcp', 'udp', 'icmp', 'any'].indexOf(String(r.protocol || 'any').toLowerCase()) !== -1 ? String(r.protocol || 'any').toLowerCase() : 'any',
      srcCidr: srcStr, dstCidr: dstStr, src: parseIPv4CIDR(srcStr), dst: parseIPv4CIDR(dstStr),
      portsRaw: r.ports === undefined || r.ports === '' ? 'any' : String(r.ports), ports: parsePortSpec(r.ports),
      enabled: r.enabled !== false, comment: r.comment || ''
    };
  }

  function analyzeFirewallRules(rules) {
    var parsed = (rules || []).map(normalizeFirewallRule), findings = [];
    for (var i = 0; i < parsed.length; i++) {
      var r = parsed[i];
      if (!r.enabled) continue;
      if (!r.src.ok) { findings.push({ severity: 'error', type: 'syntax', ruleIndex: r.index, ruleId: r.id, message: 'Rule #' + r.index + ' (' + r.name + '): Invalid source CIDR "' + r.srcCidr + '" - ' + r.src.error }); continue; }
      if (!r.dst.ok) { findings.push({ severity: 'error', type: 'syntax', ruleIndex: r.index, ruleId: r.id, message: 'Rule #' + r.index + ' (' + r.name + '): Invalid destination CIDR "' + r.dstCidr + '" - ' + r.dst.error }); continue; }
      if (!r.ports.ok) { findings.push({ severity: 'error', type: 'syntax', ruleIndex: r.index, ruleId: r.id, message: 'Rule #' + r.index + ' (' + r.name + '): ' + r.ports.error }); continue; }
      if (r.action === 'allow' && (r.direction === 'inbound' || r.direction === 'both') && r.src.prefix <= 8) {
        if (r.ports.any && (r.protocol === 'any' || r.protocol === 'tcp')) {
          findings.push({ severity: 'high', type: 'broad-exposure', ruleIndex: r.index, ruleId: r.id, message: 'Rule #' + r.index + ' (' + r.name + '): Allows ALL ports (' + r.protocol.toUpperCase() + ') inbound from broad source ' + r.src.cidr + ' to ' + r.dst.cidr + '.' });
        } else if (r.protocol === 'tcp' || r.protocol === 'any') {
          var exposed = [];
          Object.keys(SENSITIVE_PORTS).forEach(function (pk) { var pn = Number(pk); if (portInSpec(pn, r.ports)) exposed.push(pn + ' (' + SENSITIVE_PORTS[pn] + ')'); });
          if (exposed.length) findings.push({ severity: 'high', type: 'sensitive-exposure', ruleIndex: r.index, ruleId: r.id, message: 'Rule #' + r.index + ' (' + r.name + '): Exposes sensitive service(s) ' + exposed.join(', ') + ' to ' + r.src.cidr + '.' });
        }
      }
    }
    for (var a = 0; a < parsed.length; a++) {
      var ra = parsed[a];
      if (!ra.enabled || !ra.src.ok || !ra.dst.ok || !ra.ports.ok) continue;
      for (var b = a + 1; b < parsed.length; b++) {
        var rb = parsed[b];
        if (!rb.enabled || !rb.src.ok || !rb.dst.ok || !rb.ports.ok) continue;
        var fullCover = dirContains(ra.direction, rb.direction) && protoContains(ra.protocol, rb.protocol) && cidrContains4(ra.src, rb.src) && cidrContains4(ra.dst, rb.dst) && portsContain(ra.ports, rb.ports);
        if (fullCover) {
          if (ra.action !== rb.action) {
            findings.push({ severity: 'error', type: 'shadowed', ruleIndex: rb.index, ruleId: rb.id, byRuleIndex: ra.index, message: 'Shadowed Rule: Rule #' + rb.index + ' (' + rb.name + ', ' + rb.action.toUpperCase() + ') is completely shadowed by earlier Rule #' + ra.index + ' (' + ra.name + ', ' + ra.action.toUpperCase() + ') and can never match.' });
          } else {
            findings.push({ severity: 'warning', type: 'redundant', ruleIndex: rb.index, ruleId: rb.id, byRuleIndex: ra.index, message: 'Redundant Rule: Rule #' + rb.index + ' (' + rb.name + ') has the same action (' + rb.action.toUpperCase() + ') and is already covered by earlier Rule #' + ra.index + ' (' + ra.name + ').' });
          }
        } else if (ra.action !== rb.action) {
          var partial = dirOverlaps(ra.direction, rb.direction) && protoOverlaps(ra.protocol, rb.protocol) && cidrOverlaps4(ra.src, rb.src) && cidrOverlaps4(ra.dst, rb.dst) && portsOverlap(ra.ports, rb.ports);
          if (partial) findings.push({ severity: 'info', type: 'partial-overlap', ruleIndex: rb.index, ruleId: rb.id, byRuleIndex: ra.index, message: 'Partial Conflict: Rule #' + rb.index + ' (' + rb.name + ', ' + rb.action.toUpperCase() + ') partially overlaps earlier Rule #' + ra.index + ' (' + ra.name + ', ' + ra.action.toUpperCase() + '). Verify rule order.' });
        }
      }
    }
    var counts = {
      shadowed: findings.filter(function (f) { return f.type === 'shadowed'; }).length,
      redundant: findings.filter(function (f) { return f.type === 'redundant'; }).length,
      exposures: findings.filter(function (f) { return f.type === 'sensitive-exposure' || f.type === 'broad-exposure'; }).length,
      partial: findings.filter(function (f) { return f.type === 'partial-overlap'; }).length,
      syntax: findings.filter(function (f) { return f.type === 'syntax'; }).length
    };
    return { ok: counts.shadowed === 0 && counts.syntax === 0, counts: counts, findings: findings, rules: parsed };
  }

  function tracePacket(rules, packet) {
    var srcInt = parseIPv4(packet.srcIp || ''), dstInt = parseIPv4(packet.dstIp || '');
    if (srcInt === null) return { ok: false, error: 'Invalid source IPv4 address: ' + packet.srcIp };
    if (dstInt === null) return { ok: false, error: 'Invalid destination IPv4 address: ' + packet.dstIp };
    var proto = String(packet.protocol || 'tcp').toLowerCase();
    var dir = String(packet.direction || 'inbound').toLowerCase();
    var port = packet.dstPort === undefined || packet.dstPort === '' ? 0 : Number(packet.dstPort);
    if (!Number.isInteger(port) || port < 0 || port > 65535) return { ok: false, error: 'Destination port must be 0..65535' };
    var parsed = (rules || []).map(normalizeFirewallRule), steps = [], matched = null;
    for (var i = 0; i < parsed.length; i++) {
      var r = parsed[i];
      if (!r.enabled) { steps.push({ index: r.index, id: r.id, name: r.name, matched: false, reason: 'Rule disabled' }); continue; }
      if (!r.src.ok || !r.dst.ok || !r.ports.ok) { steps.push({ index: r.index, id: r.id, name: r.name, matched: false, reason: 'Rule has syntax error' }); continue; }
      var reasons = [];
      if (!dirContains(r.direction, dir)) reasons.push('direction ' + r.direction + ' != ' + dir);
      if (!protoContains(r.protocol, proto)) reasons.push('protocol ' + r.protocol + ' != ' + proto);
      if (srcInt < r.src.networkInt || srcInt > r.src.broadcastInt) reasons.push('src ' + packet.srcIp + ' not in ' + r.src.cidr);
      if (dstInt < r.dst.networkInt || dstInt > r.dst.broadcastInt) reasons.push('dst ' + packet.dstIp + ' not in ' + r.dst.cidr);
      if (proto !== 'icmp' && !portInSpec(port, r.ports)) reasons.push('port ' + port + ' not in ' + r.portsRaw);
      if (reasons.length === 0) {
        steps.push({ index: r.index, id: r.id, name: r.name, action: r.action, matched: true, reason: 'All criteria matched (' + r.action.toUpperCase() + ')' });
        matched = r; break;
      } else {
        steps.push({ index: r.index, id: r.id, name: r.name, action: r.action, matched: false, reason: reasons.join('; ') });
      }
    }
    return { ok: true, decision: matched ? matched.action : 'deny', implicitDeny: !matched, matchedRule: matched ? { index: matched.index, id: matched.id, name: matched.name, action: matched.action } : null, steps: steps };
  }

  var HOST_RE = /^(\*\.)?([a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?\.)*[a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?\.?$/;
  function isValidHostname(h) { return !h || h === '@' || (h.length <= 253 && HOST_RE.test(h)); }

  function validateSPF(txt, owner, findings) {
    var clean = txt.replace(/^"|"$/g, '').trim(), tokens = clean.split(/\s+/);
    if (tokens[0] !== 'v=spf1') { findings.push({ severity: 'error', owner: owner, type: 'SPF', message: owner + ': SPF record must start with "v=spf1".' }); return; }
    var lookups = 0, hasAll = false;
    for (var i = 1; i < tokens.length; i++) {
      var t = tokens[i].toLowerCase(), mech = t.replace(/^[+\-~?]/, '');
      if (mech.startsWith('include:') || mech === 'a' || mech.startsWith('a:') || mech.startsWith('a/') || mech === 'mx' || mech.startsWith('mx:') || mech.startsWith('mx/') || mech.startsWith('exists:') || mech.startsWith('redirect=')) { lookups++; }
      else if (mech === 'ptr' || mech.startsWith('ptr:')) { lookups++; findings.push({ severity: 'warning', owner: owner, type: 'SPF', message: owner + ': SPF uses deprecated "ptr" mechanism (RFC 7208).' }); }
      else if (mech === 'all') {
        hasAll = true;
        if (t === '+all' || t === 'all') findings.push({ severity: 'error', owner: owner, type: 'SPF', message: owner + ': SPF ends with "' + t + '" authorizing ANY IP to send mail!' });
        else if (t === '?all') findings.push({ severity: 'warning', owner: owner, type: 'SPF', message: owner + ': SPF uses neutral "?all"; prefer "~all" or "-all".' });
      } else if (!mech.startsWith('ip4:') && !mech.startsWith('ip6:') && !mech.startsWith('exp=')) {
        findings.push({ severity: 'warning', owner: owner, type: 'SPF', message: owner + ': Unrecognized SPF token "' + tokens[i] + '".' });
      }
    }
    if (lookups > 10) findings.push({ severity: 'error', owner: owner, type: 'SPF', message: owner + ': SPF requires ' + lookups + ' DNS lookups, exceeding RFC 7208 limit of 10 (PermError).' });
    else if (lookups >= 8) findings.push({ severity: 'warning', owner: owner, type: 'SPF', message: owner + ': SPF uses ' + lookups + '/10 DNS lookups (near RFC 7208 limit).' });
    if (!hasAll && clean.indexOf('redirect=') === -1) findings.push({ severity: 'warning', owner: owner, type: 'SPF', message: owner + ': SPF has no terminating "all" or "redirect=" modifier.' });
  }

  function validateDMARC(txt, owner, findings) {
    var clean = txt.replace(/^"|"$/g, '').trim(), parts = clean.split(';').map(function (s) { return s.trim(); }).filter(Boolean), tags = {};
    parts.forEach(function (p) { var eq = p.indexOf('='); if (eq !== -1) tags[p.slice(0, eq).trim().toLowerCase()] = p.slice(eq + 1).trim(); });
    if (!parts[0] || !parts[0].startsWith('v=DMARC1')) findings.push({ severity: 'error', owner: owner, type: 'DMARC', message: owner + ': DMARC record must begin with "v=DMARC1".' });
    if (!tags.p || ['none', 'quarantine', 'reject'].indexOf(tags.p.toLowerCase()) === -1) findings.push({ severity: 'error', owner: owner, type: 'DMARC', message: owner + ': DMARC requires p=none|quarantine|reject.' });
    else if (tags.p.toLowerCase() === 'none' && !tags.rua) findings.push({ severity: 'warning', owner: owner, type: 'DMARC', message: owner + ': DMARC p=none with no rua= reporting URI.' });
    if (tags.pct !== undefined) { var pct = Number(tags.pct); if (!Number.isInteger(pct) || pct < 0 || pct > 100) findings.push({ severity: 'error', owner: owner, type: 'DMARC', message: owner + ': DMARC pct= must be 0..100.' }); }
    if (tags.rua && tags.rua.indexOf('mailto:') === -1) findings.push({ severity: 'error', owner: owner, type: 'DMARC', message: owner + ': DMARC rua= URI must include "mailto:".' });
    if (tags.adkim && ['r', 's'].indexOf(tags.adkim) === -1) findings.push({ severity: 'error', owner: owner, type: 'DMARC', message: owner + ': DMARC adkim= must be r or s.' });
    if (tags.aspf && ['r', 's'].indexOf(tags.aspf) === -1) findings.push({ severity: 'error', owner: owner, type: 'DMARC', message: owner + ': DMARC aspf= must be r or s.' });
  }

  function validateDKIM(txt, owner, findings) {
    var clean = txt.replace(/^"|"$/g, '').trim(), tags = {};
    clean.split(';').forEach(function (p) { var eq = p.indexOf('='); if (eq !== -1) tags[p.slice(0, eq).trim().toLowerCase()] = p.slice(eq + 1).trim(); });
    if (tags.v && tags.v !== 'DKIM1') findings.push({ severity: 'error', owner: owner, type: 'DKIM', message: owner + ': DKIM version must be v=DKIM1.' });
    if (tags.k && ['rsa', 'ed25519'].indexOf(tags.k.toLowerCase()) === -1) findings.push({ severity: 'warning', owner: owner, type: 'DKIM', message: owner + ': Unusual DKIM algorithm k=' + tags.k + '.' });
    if (tags.p === undefined) findings.push({ severity: 'error', owner: owner, type: 'DKIM', message: owner + ': DKIM record missing public key tag "p=".' });
    else if (tags.p === '') findings.push({ severity: 'info', owner: owner, type: 'DKIM', message: owner + ': DKIM p= is empty (key revoked).' });
    else if (!/^[A-Za-z0-9+/=\s]+$/.test(tags.p)) findings.push({ severity: 'error', owner: owner, type: 'DKIM', message: owner + ': DKIM p= contains invalid base64 characters.' });
  }

  function validateDNSZone(records, zoneOrigin, options) {
    var opts = options || {}, deepChecks = opts.deepChecks !== false;
    var origin = (zoneOrigin || 'example.com').replace(/\.$/, '').toLowerCase();
    var findings = [], byOwner = {}, spfCount = {};
    (records || []).forEach(function (rec, idx) {
      var row = idx + 1, name = String(rec.name || '@').trim(), type = String(rec.type || 'A').trim().toUpperCase();
      var ttl = Number(rec.ttl === undefined || rec.ttl === '' ? 300 : rec.ttl), value = String(rec.value || '').trim();
      var ownerKey = name.toLowerCase();
      if (!byOwner[ownerKey]) byOwner[ownerKey] = [];
      byOwner[ownerKey].push({ row: row, type: type, value: value, name: name });
      if (!isValidHostname(name)) findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': Invalid DNS owner name "' + name + '".' });
      if (!Number.isInteger(ttl) || ttl < 0 || ttl > 2147483647) findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': Invalid TTL.' });
      else if (ttl < 60) findings.push({ severity: 'warning', row: row, owner: name, type: type, message: 'Row ' + row + ' (' + name + ' ' + type + '): Very low TTL (' + ttl + 's).' });
      else if (ttl > 604800) findings.push({ severity: 'warning', row: row, owner: name, type: type, message: 'Row ' + row + ' (' + name + ' ' + type + '): High TTL (' + ttl + 's > 7 days).' });
      if (!value) { findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': Empty record value.' }); return; }
      if (type === 'A') { if (parseIPv4(value) === null) findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': Invalid IPv4 address "' + value + '".' }); }
      else if (type === 'AAAA') { if (parseIPv6(value) === null) findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': Invalid IPv6 address "' + value + '".' }); }
      else if (type === 'CNAME') {
        if (name === '@' || name.toLowerCase() === origin || name.toLowerCase() === origin + '.') findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': CNAME at zone apex ("' + name + '") violates RFC 1034.' });
        if (parseIPv4(value) !== null || parseIPv6(value) !== null) findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': CNAME target must be a hostname, not an IP.' });
        else if (!isValidHostname(value)) findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': Invalid CNAME target "' + value + '".' });
        else if (deepChecks && value.indexOf('.') !== -1 && !value.endsWith('.')) findings.push({ severity: 'warning', row: row, owner: name, type: type, message: 'Row ' + row + ': CNAME target "' + value + '" missing trailing dot for BIND.' });
      } else if (type === 'MX') {
        var mp = value.split(/\s+/);
        if (mp.length !== 2 || !/^\d+$/.test(mp[0]) || Number(mp[0]) > 65535) findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': MX must be "<priority> <hostname>".' });
        else if (parseIPv4(mp[1]) !== null || parseIPv6(mp[1]) !== null) findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': MX target must be a hostname, not an IP.' });
        else if (deepChecks && mp[1].indexOf('.') !== -1 && !mp[1].endsWith('.')) findings.push({ severity: 'warning', row: row, owner: name, type: type, message: 'Row ' + row + ': MX target "' + mp[1] + '" missing trailing dot.' });
      } else if (type === 'SRV') {
        var sp = value.split(/\s+/);
        if (sp.length !== 4 || !/^\d+$/.test(sp[0]) || !/^\d+$/.test(sp[1]) || !/^\d+$/.test(sp[2])) findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': SRV must be "<priority> <weight> <port> <target>".' });
      } else if (type === 'CAA') {
        var cp = value.match(/^(\d+)\s+(issue|issuewild|iodef)\s+"?([^"]+)"?$/i);
        if (!cp || (Number(cp[1]) !== 0 && Number(cp[1]) !== 128)) findings.push({ severity: 'error', row: row, owner: name, type: type, message: 'Row ' + row + ': CAA must be <0|128> <issue|issuewild|iodef> "value".' });
      } else if (type === 'TXT') {
        var unquoted = value.replace(/^"|"$/g, '');
        if (deepChecks) {
          if (/^v=spf1\b/i.test(unquoted)) { spfCount[ownerKey] = (spfCount[ownerKey] || 0) + 1; validateSPF(unquoted, name, findings); }
          else if (ownerKey.indexOf('_dmarc') === 0 || /^v=DMARC1\b/i.test(unquoted)) validateDMARC(unquoted, name, findings);
          else if (ownerKey.indexOf('_domainkey') !== -1 || /^v=DKIM1\b/i.test(unquoted)) validateDKIM(unquoted, name, findings);
        }
      }
    });
    Object.keys(byOwner).forEach(function (ownerKey) {
      var list = byOwner[ownerKey];
      if (list.some(function (x) { return x.type === 'CNAME'; }) && list.length > 1) {
        findings.push({ severity: 'error', owner: list[0].name, type: 'CNAME', message: 'CNAME Conflict on "' + list[0].name + '": CNAME cannot coexist with other records (' + list.map(function (x) { return x.type; }).join(', ') + ').' });
      }
      if (spfCount[ownerKey] > 1) findings.push({ severity: 'error', owner: list[0].name, type: 'SPF', message: 'Multiple SPF records (' + spfCount[ownerKey] + ') on "' + list[0].name + '" (RFC 7208 forbids >1).' });
    });
    var errors = findings.filter(function (f) { return f.severity === 'error'; }).length;
    var warnings = findings.filter(function (f) { return f.severity === 'warning'; }).length;
    return { ok: errors === 0, errors: errors, warnings: warnings, findings: findings };
  }

  function exportDNS(records, zoneOrigin, format) {
    var origin = (zoneOrigin || 'example.com').replace(/\.$/, '');
    if (format === 'json') return JSON.stringify({ origin: origin, records: records }, null, 2);
    if (format === 'bind') {
      var lines = [
        '; BIND Zone File for ' + origin + '. (DNS, Subnet & Firewall Workbench)',
        '$ORIGIN ' + origin + '.',
        '$TTL 300',
        '@ 3600 IN SOA ns1.' + origin + '. hostmaster.' + origin + '. (',
        '        2026122701 ; Serial', '        7200       ; Refresh', '        900        ; Retry',
        '        1209600    ; Expire', '        300 )      ; Minimum TTL', ''
      ];
      records.forEach(function (r) {
        var val = String(r.value || '').trim();
        if (String(r.type).toUpperCase() === 'TXT' && !val.startsWith('"')) val = '"' + val.replace(/"/g, '\\"') + '"';
        lines.push(String(r.name || '@').padEnd(24) + ' ' + String(r.ttl || 300).padEnd(6) + ' IN ' + String(r.type || 'A').toUpperCase().padEnd(6) + ' ' + val);
      });
      return lines.join('\n');
    }
    if (format === 'terraform') {
      var tf = ['# Terraform AWS Route53 Records for ' + origin];
      records.forEach(function (r, idx) {
        var fullName = (r.name === '@' || !r.name) ? origin : (r.name.endsWith('.') ? r.name.slice(0, -1) : r.name + '.' + origin);
        var slug = (r.name + '_' + r.type + '_' + (idx + 1)).toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '');
        var val = String(r.value || '').trim().replace(/^"|"$/g, '');
        tf.push('resource "aws_route53_record" "' + slug + '" {', '  zone_id = aws_route53_zone.main.zone_id', '  name    = "' + fullName + '"', '  type    = "' + String(r.type || 'A').toUpperCase() + '"', '  ttl     = ' + (Number(r.ttl) || 300), '  records = ["' + val.replace(/"/g, '\\"') + '"]', '}', '');
      });
      return tf.join('\n');
    }
    return '';
  }

  return {
    parseIPv4: parseIPv4, intToIPv4: intToIPv4, parseIPv4CIDR: parseIPv4CIDR,
    parseIPv6: parseIPv6, bigIntToIPv6Expanded: bigIntToIPv6Expanded, bigIntToIPv6Compressed: bigIntToIPv6Compressed, parseIPv6CIDR: parseIPv6CIDR,
    parseCIDR: parseCIDR, prefixForHosts: prefixForHosts, splitVLSM: splitVLSM, summarizeCIDRs: summarizeCIDRs,
    validateVLANPlan: validateVLANPlan, exportVLANs: exportVLANs, parsePortSpec: parsePortSpec,
    analyzeFirewallRules: analyzeFirewallRules, tracePacket: tracePacket,
    validateDNSZone: validateDNSZone, exportDNS: exportDNS, SENSITIVE_PORTS: SENSITIVE_PORTS
  };
});
