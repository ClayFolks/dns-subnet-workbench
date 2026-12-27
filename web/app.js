/*!
 * DNS, Subnet & Firewall Workbench - Browser Application Controller
 * Copyright (c) 2026 ClayFolks
 */
// Made by Farbod Yekta.
(function () {
  'use strict';
  var Core = window.DSWCore;
  var WS_KEY = 'dsw_workspaces_v1';
  var THEME_KEY = 'dsw_theme_v1';

  var FALLBACK_PRESETS = {
    enterpriseCampus: {
      name: 'Enterprise Campus (10.20.0.0/16)',
      cidr: '10.20.0.0/16',
      vlsm: [
        { name: 'Corporate Staff LAN', hosts: 400 },
        { name: 'Engineering & DevOps', hosts: 180 },
        { name: 'Production Servers', hosts: 90 },
        { name: 'Guest Wi-Fi', hosts: 240 },
        { name: 'Management / Out-of-Band', hosts: 28 },
        { name: 'Core Point-to-Point Links', prefix: 30 }
      ],
      vlans: [
        { vlanId: 10, name: 'Management', cidr: '10.20.0.0/26', gateway: '10.20.0.1', dhcpRange: 'None', zone: 'Mgmt', notes: 'Switches, IPMI, firewalls' },
        { vlanId: 20, name: 'Corporate-LAN', cidr: '10.20.2.0/23', gateway: '10.20.2.1', dhcpRange: '10.20.2.50 - 10.20.3.240', zone: 'Trusted', notes: 'Employee workstations' },
        { vlanId: 30, name: 'Engineering', cidr: '10.20.4.0/24', gateway: '10.20.4.1', dhcpRange: '10.20.4.20 - 10.20.4.220', zone: 'Trusted', notes: 'Build nodes & dev laptops' },
        { vlanId: 40, name: 'Prod-Servers', cidr: '10.20.8.0/25', gateway: '10.20.8.1', dhcpRange: 'None', zone: 'DMZ-App', notes: 'Static app & DB hosts' },
        { vlanId: 99, name: 'Guest-WiFi', cidr: '10.20.99.0/24', gateway: '10.20.99.1', dhcpRange: '10.20.99.10 - 10.20.99.250', zone: 'Untrusted', notes: 'Internet-only isolated VLAN' }
      ],
      firewall: [
        { id: 'R1', name: 'Allow HTTPS Ingress', action: 'allow', direction: 'inbound', protocol: 'tcp', srcCidr: '0.0.0.0/0', dstCidr: '10.20.8.0/25', ports: '443', enabled: true },
        { id: 'R2', name: 'Deny Guest to Internal', action: 'deny', direction: 'inbound', protocol: 'any', srcCidr: '10.20.99.0/24', dstCidr: '10.20.0.0/16', ports: 'any', enabled: true },
        { id: 'R3', name: 'Allow Guest to Print Server', action: 'allow', direction: 'inbound', protocol: 'tcp', srcCidr: '10.20.99.0/24', dstCidr: '10.20.2.50/32', ports: '9100', enabled: true },
        { id: 'R4', name: 'Allow Engineering to Postgres', action: 'allow', direction: 'inbound', protocol: 'tcp', srcCidr: '10.20.4.0/24', dstCidr: '10.20.8.15/32', ports: '5432', enabled: true },
        { id: 'R5', name: 'Temp SSH Admin (Broad!)', action: 'allow', direction: 'inbound', protocol: 'tcp', srcCidr: '0.0.0.0/0', dstCidr: '10.20.0.0/26', ports: '22', enabled: true },
        { id: 'R6', name: 'Redundant HTTPS to App01', action: 'allow', direction: 'inbound', protocol: 'tcp', srcCidr: '0.0.0.0/0', dstCidr: '10.20.8.10/32', ports: '443', enabled: true }
      ],
      tracePacket: { srcIp: '10.20.4.22', dstIp: '10.20.8.15', protocol: 'tcp', dstPort: 5432, direction: 'inbound' },
      dnsOrigin: 'corp-net.example',
      dns: [
        { name: '@', ttl: 300, type: 'A', value: '203.0.113.10' },
        { name: '@', ttl: 300, type: 'AAAA', value: '2001:db8:20::10' },
        { name: 'www', ttl: 300, type: 'CNAME', value: 'corp-net.example.' },
        { name: '@', ttl: 3600, type: 'MX', value: '10 mail.corp-net.example.' },
        { name: '@', ttl: 300, type: 'TXT', value: 'v=spf1 include:_spf.google.com include:spf.protection.outlook.com ~all' },
        { name: '_dmarc', ttl: 300, type: 'TXT', value: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@corp-net.example; pct=100; adkim=s; aspf=r' },
        { name: 's1._domainkey', ttl: 3600, type: 'TXT', value: 'v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA' },
        { name: '@', ttl: 3600, type: 'CAA', value: '0 issue "letsencrypt.org"' }
      ]
    }
  };

  var state = {
    presets: FALLBACK_PRESETS,
    cidrResult: null,
    vlsmRows: [],
    vlsmResult: null,
    vlans: [],
    firewall: [],
    dnsOrigin: 'corp-net.example',
    dns: []
  };

  function $(id) { return document.getElementById(id); }
  function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  function clone(o) { return JSON.parse(JSON.stringify(o)); }

  var pro = window.ClayFolksPro.init({
    app: 'dns-subnet-workbench',
    mount: '#pro-slot',
    freeLabel: 'Free · CIDR & Basic DNS',
    buyAppUrl: 'https://payhip.com/clayfolks',
    buyKofiUrl: 'https://ko-fi.com/clayfolks/shop',
    buyAllUrl: 'https://payhip.com/b/DQT94',
    onChange: function (st) {
      document.body.classList.toggle('pro-unlocked', !!st.unlocked);
      syncProBanners();
      renderVLSMResult();
      renderVLANs();
      renderFirewall();
      renderDNS();
    }
  });
  window.__dswPro = pro;

  function syncProBanners() {
    var unlocked = pro.isUnlocked();
    document.querySelectorAll('.pro-section').forEach(function (sec) {
      var existing = sec.querySelector('.pro-lock-banner');
      if (!unlocked && !existing) {
        var feat = sec.getAttribute('data-pro-feature') || 'Pro Feature';
        var banner = document.createElement('div');
        banner.className = 'pro-lock-banner';
        banner.innerHTML = '<span><strong>Pro Feature:</strong> ' + esc(feat) + ' requires a Pro license key (<code>CF-DSW-...</code> or <code>CF-ALL-...</code>).</span>' +
          '<button type="button" class="btn btn-primary btn-sm">Unlock Pro ($4.99)</button>';
        banner.querySelector('button').addEventListener('click', function () { pro.requirePro(feat); });
        var head = sec.querySelector('.card-head');
        if (head && head.nextSibling) sec.insertBefore(banner, head.nextSibling);
        else sec.prepend(banner);
      }
    });
  }

  /* ==================== Theme & Tabs ==================== */
  function applyTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
    $('btn-theme').textContent = t === 'dark' ? 'Light' : 'Dark';
    try { localStorage.setItem(THEME_KEY, t); } catch (e) {}
  }
  (function initTheme() {
    var saved = 'dark';
    try { saved = localStorage.getItem(THEME_KEY) || 'dark'; } catch (e) {}
    applyTheme(saved);
  })();
  $('btn-theme').addEventListener('click', function () {
    applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
  });

  function switchTab(tabId) {
    document.querySelectorAll('.tab').forEach(function (btn) {
      var on = btn.getAttribute('data-tab') === tabId;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('.panel').forEach(function (p) {
      p.classList.toggle('active', p.id === 'panel-' + tabId);
    });
  }
  document.querySelectorAll('.tab').forEach(function (btn) {
    btn.addEventListener('click', function () { switchTab(btn.getAttribute('data-tab')); });
  });

  /* ==================== Tab 1: CIDR, VLSM & Supernet ==================== */
  function colorBinary(binStr, prefix) {
    var out = '', bitIdx = 0;
    for (var i = 0; i < binStr.length; i++) {
      var ch = binStr[i];
      if (ch === '.') { out += '.'; continue; }
      out += '<span class="' + (bitIdx < prefix ? 'bit-net' : 'bit-host') + '">' + ch + '</span>';
      bitIdx++;
    }
    return out;
  }

  function calcCIDR() {
    var val = $('cidr-input').value.trim();
    var res = Core.parseCIDR(val);
    var errEl = $('cidr-error');
    if (!res.ok) {
      errEl.textContent = res.error;
      errEl.classList.remove('hidden');
      $('cidr-result').innerHTML = '';
      $('cidr-binary').innerHTML = '';
      state.cidrResult = null;
      return;
    }
    errEl.classList.add('hidden');
    state.cidrResult = res;
    var items = res.version === 4 ? [
      ['Canonical CIDR', res.cidr, true],
      ['Network Address', res.network, false],
      ['Broadcast Address', res.broadcast, false],
      ['Subnet Mask', res.netmask + ' (/' + res.prefix + ')', false],
      ['Wildcard Mask', res.wildcard, false],
      ['Usable Host Range', res.firstUsable + ' – ' + res.lastUsable, true],
      ['Usable Hosts', res.usableHosts.toLocaleString(), false],
      ['Total Addresses', res.totalAddresses.toLocaleString(), false],
      ['Classification', res.scope.indexOf(res.rfc) !== -1 ? res.scope : (res.scope + ' (' + res.rfc + ')'), false],
      ['Legacy Class', res.ipClass, false]
    ] : [
      ['Canonical IPv6 CIDR', res.cidr, true],
      ['Network Prefix', res.network, false],
      ['Last Address', res.lastAddress, false],
      ['Expanded IP', res.expanded, false],
      ['Total Addresses', res.totalAddresses, true],
      ['/64 Subnets', res.slash64Subnets, false],
      ['Scope / RFC', res.scope + ' (' + res.rfc + ')', false]
    ];
    $('cidr-result').innerHTML = items.map(function (it) {
      return '<div class="kv"><div class="k">' + esc(it[0]) + '</div><div class="v' + (it[2] ? ' accent' : '') + '">' + esc(it[1]) + '</div></div>';
    }).join('');
    if (res.version === 4) {
      $('cidr-binary').classList.remove('hidden');
      $('cidr-binary').innerHTML =
        '<div class="bin-row"><span class="bin-lbl">Input IP</span><span>' + colorBinary(res.binaryIp, res.prefix) + '</span></div>' +
        '<div class="bin-row"><span class="bin-lbl">Netmask</span><span>' + colorBinary(res.binaryMask, res.prefix) + '</span></div>' +
        '<div class="bin-row"><span class="bin-lbl">Network</span><span>' + colorBinary(res.binaryNetwork, res.prefix) + '</span></div>';
    } else {
      $('cidr-binary').classList.remove('hidden');
      $('cidr-binary').innerHTML =
        '<div class="bin-row"><span class="bin-lbl">Net Full</span><span class="bit-net">' + esc(res.networkExpanded) + '</span></div>' +
        '<div class="bin-row"><span class="bin-lbl">End Full</span><span class="bit-host">' + esc(res.lastAddressExpanded) + '</span></div>';
    }
  }

  $('btn-calc-cidr').addEventListener('click', calcCIDR);
  $('cidr-input').addEventListener('input', calcCIDR);
  document.querySelectorAll('.chip[data-cidr]').forEach(function (ch) {
    ch.addEventListener('click', function () { $('cidr-input').value = ch.getAttribute('data-cidr'); calcCIDR(); });
  });
  $('btn-copy-cidr').addEventListener('click', function () {
    if (!state.cidrResult) return;
    if (navigator.clipboard) navigator.clipboard.writeText(JSON.stringify(state.cidrResult, null, 2));
    $('btn-copy-cidr').textContent = 'Copied!';
    setTimeout(function () { $('btn-copy-cidr').textContent = 'Copy JSON'; }, 1200);
  });

  /* VLSM Splitter */
  function renderVLSMRows() {
    $('vlsm-rows').innerHTML = state.vlsmRows.map(function (r, idx) {
      return '<div class="vlsm-row">' +
        '<input class="cell-input" data-vlsm-name="' + idx + '" value="' + esc(r.name) + '" placeholder="Subnet name">' +
        '<input class="cell-input cell-mono" type="number" min="1" data-vlsm-hosts="' + idx + '" value="' + (r.hosts || '') + '" placeholder="Hosts">' +
        '<input class="cell-input cell-mono" type="number" min="1" max="32" data-vlsm-prefix="' + idx + '" value="' + (r.prefix || '') + '" placeholder="/Prefix">' +
        '<button class="btn btn-danger btn-sm" data-vlsm-del="' + idx + '" type="button">×</button>' +
      '</div>';
    }).join('');
    $('vlsm-rows').querySelectorAll('input').forEach(function (inp) {
      inp.addEventListener('input', function () {
        var i;
        if (inp.hasAttribute('data-vlsm-name')) { i = Number(inp.getAttribute('data-vlsm-name')); state.vlsmRows[i].name = inp.value; }
        if (inp.hasAttribute('data-vlsm-hosts')) { i = Number(inp.getAttribute('data-vlsm-hosts')); state.vlsmRows[i].hosts = inp.value ? Number(inp.value) : undefined; if (inp.value) delete state.vlsmRows[i].prefix; }
        if (inp.hasAttribute('data-vlsm-prefix')) { i = Number(inp.getAttribute('data-vlsm-prefix')); state.vlsmRows[i].prefix = inp.value ? Number(inp.value) : undefined; if (inp.value) delete state.vlsmRows[i].hosts; }
      });
    });
    $('vlsm-rows').querySelectorAll('[data-vlsm-del]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        if (!pro.requirePro('VLSM Variable-Length Subnet Splitter')) return;
        state.vlsmRows.splice(Number(btn.getAttribute('data-vlsm-del')), 1);
        renderVLSMRows(); renderVLSMResult();
      });
    });
  }

  function renderVLSMResult() {
    var out = $('vlsm-output');
    if (!pro.isUnlocked()) {
      out.innerHTML = '<div class="finding info">Previewing sample requirements. Unlock Pro to run VLSM allocation, detect unallocated gap CIDRs, and export CSV/Markdown.</div>';
      state.vlsmResult = null;
      return;
    }
    var res = Core.splitVLSM($('vlsm-parent').value, state.vlsmRows);
    if (!res.ok) {
      out.innerHTML = '<div class="alert alert-error">' + esc(res.error) + '</div>';
      state.vlsmResult = null;
      return;
    }
    state.vlsmResult = res;
    var rows = res.subnets.map(function (s) {
      return '<tr><td>' + esc(s.name) + '</td><td class="cell-mono">' + esc(s.cidr) + '</td><td class="cell-mono">' + esc(s.firstUsable) + ' – ' + esc(s.lastUsable) + '</td><td>' + s.usableHosts.toLocaleString() + '</td><td>' + s.utilizationPct + '%</td></tr>';
    }).join('');
    out.innerHTML = '<div class="stat-strip">' +
      '<span class="stat-pill ok">Allocated: ' + res.allocatedAddresses.toLocaleString() + ' IPs (' + res.parentUtilizationPct + '%)</span>' +
      '<span class="stat-pill">Free: ' + res.freeAddresses.toLocaleString() + ' IPs</span>' +
      '<span class="stat-pill">Gap CIDRs: ' + res.gaps.length + '</span></div>' +
      '<div class="table-wrap"><table class="data-table"><thead><tr><th>Subnet</th><th>CIDR</th><th>Usable Range</th><th>Hosts</th><th>Util</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
      (res.gaps.length ? '<div class="finding info" style="margin-top:8px"><strong>Unallocated Gaps:</strong> <code>' + esc(res.gaps.slice(0, 12).join(', ')) + (res.gaps.length > 12 ? ' ... (+' + (res.gaps.length - 12) + ' more)' : '') + '</code></div>' : '');
  }

  $('btn-vlsm-add').addEventListener('click', function () {
    if (!pro.requirePro('VLSM Variable-Length Subnet Splitter')) return;
    state.vlsmRows.push({ name: 'New Subnet', hosts: 50 });
    renderVLSMRows(); renderVLSMResult();
  });
  $('btn-vlsm-run').addEventListener('click', function () {
    if (!pro.requirePro('VLSM Variable-Length Subnet Splitter')) return;
    renderVLSMResult();
  });
  $('btn-vlsm-export-csv').addEventListener('click', function () {
    if (!pro.requirePro('VLSM CSV Export') || !state.vlsmResult) return;
    var lines = ['name,cidr,network,broadcast,netmask,first_usable,last_usable,usable_hosts,utilization_pct'];
    state.vlsmResult.subnets.forEach(function (s) {
      lines.push([s.name, s.cidr, s.network, s.broadcast, s.netmask, s.firstUsable, s.lastUsable, s.usableHosts, s.utilizationPct].join(','));
    });
    downloadText('vlsm-plan.csv', lines.join('\n'));
  });
  $('btn-vlsm-export-md').addEventListener('click', function () {
    if (!pro.requirePro('VLSM Markdown Export') || !state.vlsmResult) return;
    var lines = ['| Subnet | CIDR | Usable Range | Hosts | Util |', '|---|---|---|---:|---:|'];
    state.vlsmResult.subnets.forEach(function (s) {
      lines.push('| ' + s.name + ' | ' + s.cidr + ' | ' + s.firstUsable + ' - ' + s.lastUsable + ' | ' + s.usableHosts + ' | ' + s.utilizationPct + '% |');
    });
    if (navigator.clipboard) navigator.clipboard.writeText(lines.join('\n'));
    $('btn-vlsm-export-md').textContent = 'Copied!';
    setTimeout(function () { $('btn-vlsm-export-md').textContent = 'Copy MD'; }, 1200);
  });

  /* Supernetter */
  $('btn-summarize').addEventListener('click', function () {
    if (!pro.requirePro('CIDR Supernet & Route Summarizer')) return;
    var list = $('supernet-input').value.split(/[\n,;]+/).map(function (s) { return s.trim(); }).filter(Boolean);
    var res = Core.summarizeCIDRs(list);
    if (!res.ok) { $('supernet-output').innerHTML = '<div class="alert alert-error">' + esc(res.error) + '</div>'; return; }
    $('supernet-output').innerHTML = '<div class="finding ok"><strong>Summarized (' + res.inputCount + ' → ' + res.summarized.length + ' routes):</strong> <code>' + esc(res.summarized.join(', ')) + '</code></div>' +
      '<div class="finding info" style="margin-top:6px"><strong>Single Enclosing Supernet:</strong> <code>' + esc(res.enclosingSupernet) + '</code></div>';
  });

  /* ==================== Tab 2: VLAN Planner ==================== */
  function renderVLANs() {
    var unlocked = pro.isUnlocked();
    var val = Core.validateVLANPlan(state.vlans);
    $('vlan-summary').innerHTML = '<span class="stat-pill">VLANs: ' + state.vlans.length + '</span>' +
      '<span class="stat-pill ' + (val.errorCount ? 'err' : 'ok') + '">Errors: ' + val.errorCount + '</span>' +
      '<span class="stat-pill ' + (val.warnCount ? 'warn' : '') + '">Warnings: ' + val.warnCount + '</span>';
    $('vlan-tbody').innerHTML = state.vlans.map(function (v, idx) {
      return '<tr>' +
        '<td><input class="cell-input cell-mono" type="number" data-vf="vlanId" data-vi="' + idx + '" value="' + esc(v.vlanId) + '"></td>' +
        '<td><input class="cell-input" data-vf="name" data-vi="' + idx + '" value="' + esc(v.name) + '"></td>' +
        '<td><input class="cell-input cell-mono" data-vf="cidr" data-vi="' + idx + '" value="' + esc(v.cidr) + '"></td>' +
        '<td><input class="cell-input cell-mono" data-vf="gateway" data-vi="' + idx + '" value="' + esc(v.gateway || '') + '"></td>' +
        '<td><input class="cell-input cell-mono" data-vf="dhcpRange" data-vi="' + idx + '" value="' + esc(v.dhcpRange || '') + '"></td>' +
        '<td><input class="cell-input" data-vf="zone" data-vi="' + idx + '" value="' + esc(v.zone || '') + '"></td>' +
        '<td><input class="cell-input" data-vf="notes" data-vi="' + idx + '" value="' + esc(v.notes || '') + '"></td>' +
        '<td><button class="btn btn-danger btn-sm" data-vdel="' + idx + '" type="button">×</button></td>' +
      '</tr>';
    }).join('');
    $('vlan-tbody').querySelectorAll('input').forEach(function (inp) {
      inp.addEventListener('change', function () {
        if (!pro.requirePro('VLAN & Address Plan Designer')) { renderVLANs(); return; }
        var i = Number(inp.getAttribute('data-vi')), f = inp.getAttribute('data-vf');
        state.vlans[i][f] = f === 'vlanId' ? Number(inp.value) : inp.value;
        renderVLANs();
      });
    });
    $('vlan-tbody').querySelectorAll('[data-vdel]').forEach(function (b) {
      b.addEventListener('click', function () {
        if (!pro.requirePro('VLAN & Address Plan Designer')) return;
        state.vlans.splice(Number(b.getAttribute('data-vdel')), 1);
        renderVLANs();
      });
    });
    if (!unlocked) {
      $('vlan-findings').innerHTML = '<div class="finding info">Unlock Pro to edit VLANs, run full CIDR overlap &amp; DHCP validation, and export Cisco IOS, pfSense, or Terraform snippets.</div>';
    } else if (!val.issues.length) {
      $('vlan-findings').innerHTML = '<div class="finding ok">All ' + state.vlans.length + ' VLANs validated cleanly: zero CIDR overlaps, valid gateways and DHCP pools.</div>';
    } else {
      $('vlan-findings').innerHTML = val.issues.map(function (iss) { return '<div class="finding ' + esc(iss.severity) + '">' + esc(iss.message) + '</div>'; }).join('');
    }
  }

  $('btn-vlan-add').addEventListener('click', function () {
    if (!pro.requirePro('VLAN & Address Plan Designer')) return;
    var nextId = state.vlans.reduce(function (m, v) { return Math.max(m, Number(v.vlanId) || 0); }, 10) + 10;
    state.vlans.push({ vlanId: Math.min(4094, nextId), name: 'VLAN-' + nextId, cidr: '10.20.' + (nextId % 250) + '.0/24', gateway: '10.20.' + (nextId % 250) + '.1', dhcpRange: 'None', zone: 'Internal', notes: '' });
    renderVLANs();
  });
  $('btn-vlan-validate').addEventListener('click', function () {
    if (!pro.requirePro('VLAN & Address Plan Designer')) return;
    renderVLANs();
  });
  document.querySelectorAll('[data-vlan-export]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var fmt = btn.getAttribute('data-vlan-export');
      if (!pro.requirePro('VLAN Export (' + fmt.toUpperCase() + ')')) return;
      var out = Core.exportVLANs(state.vlans, fmt);
      var pre = $('vlan-export-preview');
      pre.textContent = out;
      pre.classList.remove('hidden');
      if (navigator.clipboard) navigator.clipboard.writeText(out);
    });
  });

  /* ==================== Tab 3: Firewall & Packet Tracer ==================== */
  function renderFirewall() {
    var unlocked = pro.isUnlocked();
    var res = Core.analyzeFirewallRules(state.firewall);
    $('fw-summary').innerHTML = '<span class="stat-pill">Rules: ' + state.firewall.length + '</span>' +
      '<span class="stat-pill ' + (res.counts.shadowed ? 'err' : 'ok') + '">Shadowed: ' + res.counts.shadowed + '</span>' +
      '<span class="stat-pill ' + (res.counts.exposures ? 'err' : 'ok') + '">Broad Exposures: ' + res.counts.exposures + '</span>' +
      '<span class="stat-pill ' + (res.counts.redundant ? 'warn' : '') + '">Redundant: ' + res.counts.redundant + '</span>';

    $('fw-tbody').innerHTML = state.firewall.map(function (r, idx) {
      return '<tr>' +
        '<td class="cell-mono">#' + (idx + 1) + '</td>' +
        '<td><input class="cell-input" data-ff="name" data-fi="' + idx + '" value="' + esc(r.name) + '"></td>' +
        '<td><select class="cell-input" data-ff="action" data-fi="' + idx + '"><option value="allow"' + (r.action === 'allow' ? ' selected' : '') + '>ALLOW</option><option value="deny"' + (r.action === 'deny' ? ' selected' : '') + '>DENY</option></select></td>' +
        '<td><select class="cell-input" data-ff="direction" data-fi="' + idx + '"><option value="inbound"' + (r.direction === 'inbound' ? ' selected' : '') + '>IN</option><option value="outbound"' + (r.direction === 'outbound' ? ' selected' : '') + '>OUT</option><option value="both"' + (r.direction === 'both' ? ' selected' : '') + '>BOTH</option></select></td>' +
        '<td><select class="cell-input" data-ff="protocol" data-fi="' + idx + '"><option value="tcp"' + (r.protocol === 'tcp' ? ' selected' : '') + '>TCP</option><option value="udp"' + (r.protocol === 'udp' ? ' selected' : '') + '>UDP</option><option value="icmp"' + (r.protocol === 'icmp' ? ' selected' : '') + '>ICMP</option><option value="any"' + (r.protocol === 'any' ? ' selected' : '') + '>ANY</option></select></td>' +
        '<td><input class="cell-input cell-mono" data-ff="srcCidr" data-fi="' + idx + '" value="' + esc(r.srcCidr) + '"></td>' +
        '<td><input class="cell-input cell-mono" data-ff="dstCidr" data-fi="' + idx + '" value="' + esc(r.dstCidr) + '"></td>' +
        '<td><input class="cell-input cell-mono" data-ff="ports" data-fi="' + idx + '" value="' + esc(r.ports) + '"></td>' +
        '<td style="white-space:nowrap"><button class="btn btn-ghost btn-sm" data-fup="' + idx + '" type="button" title="Move up">↑</button> <button class="btn btn-ghost btn-sm" data-fdn="' + idx + '" type="button" title="Move down">↓</button> <button class="btn btn-danger btn-sm" data-fdel="' + idx + '" type="button">×</button></td>' +
      '</tr>';
    }).join('');

    $('fw-tbody').querySelectorAll('input,select').forEach(function (el) {
      el.addEventListener('change', function () {
        if (!pro.requirePro('Firewall Rule Conflict Analyzer')) { renderFirewall(); return; }
        state.firewall[Number(el.getAttribute('data-fi'))][el.getAttribute('data-ff')] = el.value;
        renderFirewall();
      });
    });
    $('fw-tbody').querySelectorAll('[data-fup]').forEach(function (b) {
      b.addEventListener('click', function () {
        if (!pro.requirePro('Firewall Rule Ordering')) return;
        var i = Number(b.getAttribute('data-fup')); if (i <= 0) return;
        var tmp = state.firewall[i - 1]; state.firewall[i - 1] = state.firewall[i]; state.firewall[i] = tmp;
        renderFirewall();
      });
    });
    $('fw-tbody').querySelectorAll('[data-fdn]').forEach(function (b) {
      b.addEventListener('click', function () {
        if (!pro.requirePro('Firewall Rule Ordering')) return;
        var i = Number(b.getAttribute('data-fdn')); if (i >= state.firewall.length - 1) return;
        var tmp = state.firewall[i + 1]; state.firewall[i + 1] = state.firewall[i]; state.firewall[i] = tmp;
        renderFirewall();
      });
    });
    $('fw-tbody').querySelectorAll('[data-fdel]').forEach(function (b) {
      b.addEventListener('click', function () {
        if (!pro.requirePro('Firewall Rule Editor')) return;
        state.firewall.splice(Number(b.getAttribute('data-fdel')), 1);
        renderFirewall();
      });
    });

    if (!unlocked) {
      $('fw-findings').innerHTML = '<div class="finding info">Unlock Pro to inspect detailed rule shadowing, redundancy, sensitive-port exposures, and run interactive packet traces.</div>';
    } else if (!res.findings.length) {
      $('fw-findings').innerHTML = '<div class="finding ok">No shadowed rules, redundancies, or broad sensitive-port exposures detected.</div>';
    } else {
      $('fw-findings').innerHTML = res.findings.map(function (f) { return '<div class="finding ' + esc(f.severity) + '">' + esc(f.message) + '</div>'; }).join('');
    }
  }

  $('btn-fw-add').addEventListener('click', function () {
    if (!pro.requirePro('Firewall Rule Conflict Analyzer')) return;
    state.firewall.push({ id: 'R' + (state.firewall.length + 1), name: 'New Rule', action: 'allow', direction: 'inbound', protocol: 'tcp', srcCidr: '10.20.0.0/16', dstCidr: '10.20.8.0/25', ports: '443', enabled: true });
    renderFirewall();
  });
  $('btn-fw-export').addEventListener('click', function () {
    if (!pro.requirePro('Firewall JSON Export')) return;
    downloadText('firewall-rules.json', JSON.stringify(state.firewall, null, 2));
  });

  $('btn-trace-run').addEventListener('click', function () {
    if (!pro.requirePro('Interactive Firewall Packet Tracer')) return;
    var res = Core.tracePacket(state.firewall, {
      srcIp: $('trace-src').value, dstIp: $('trace-dst').value,
      protocol: $('trace-proto').value, dstPort: Number($('trace-port').value), direction: $('trace-dir').value
    });
    if (!res.ok) { $('trace-result').innerHTML = '<div class="alert alert-error">' + esc(res.error) + '</div>'; return; }
    var verdictText = res.implicitDeny ? 'DENY (Implicit Default Deny — no rule matched)' : (res.decision.toUpperCase() + ' — Matched Rule #' + res.matchedRule.index + ' (' + res.matchedRule.name + ')');
    $('trace-result').innerHTML = '<div class="trace-verdict ' + esc(res.decision) + '">' + esc(verdictText) + '</div>' +
      res.steps.map(function (st) {
        return '<div class="trace-step' + (st.matched ? ' matched' : '') + '"><span>#' + st.index + ' ' + esc(st.name) + '</span><span>' + esc(st.reason) + '</span></div>';
      }).join('');
  });

  /* ==================== Tab 4: DNS Validator ==================== */
  var DNS_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'NS', 'PTR'];
  function renderDNS() {
    var unlocked = pro.isUnlocked();
    var activeRecords = unlocked ? state.dns : state.dns.slice(0, 5);
    var notice = $('dns-free-notice');
    if (!unlocked && state.dns.length > 5) {
      notice.textContent = 'Free tier validates basic syntax on the first 5 records (' + state.dns.length + ' in preset). Unlock Pro for unlimited records, SPF 10-lookup & DMARC/DKIM deep checks, and BIND/Terraform exports.';
      notice.classList.remove('hidden');
    } else if (!unlocked) {
      notice.textContent = 'Free tier: basic syntax checks active (up to 5 records). Unlock Pro for SPF 10-lookup counting, DMARC/DKIM validation, and BIND/Terraform exports.';
      notice.classList.remove('hidden');
    } else {
      notice.classList.add('hidden');
    }

    var res = Core.validateDNSZone(activeRecords, $('dns-origin').value, { deepChecks: unlocked });
    $('dns-summary').innerHTML = '<span class="stat-pill">Validated Records: ' + activeRecords.length + (unlocked ? '' : ' / 5 Free') + '</span>' +
      '<span class="stat-pill ' + (res.errors ? 'err' : 'ok') + '">Errors: ' + res.errors + '</span>' +
      '<span class="stat-pill ' + (res.warnings ? 'warn' : '') + '">Warnings: ' + res.warnings + '</span>';

    $('dns-tbody').innerHTML = activeRecords.map(function (rec, idx) {
      var opts = DNS_TYPES.map(function (t) { return '<option value="' + t + '"' + (rec.type === t ? ' selected' : '') + '>' + t + '</option>'; }).join('');
      return '<tr>' +
        '<td><input class="cell-input cell-mono" data-df="name" data-di="' + idx + '" value="' + esc(rec.name) + '"></td>' +
        '<td><input class="cell-input cell-mono" type="number" data-df="ttl" data-di="' + idx + '" value="' + esc(rec.ttl) + '"></td>' +
        '<td><select class="cell-input" data-df="type" data-di="' + idx + '">' + opts + '</select></td>' +
        '<td><input class="cell-input cell-mono" data-df="value" data-di="' + idx + '" value="' + esc(rec.value) + '"></td>' +
        '<td><button class="btn btn-danger btn-sm" data-ddel="' + idx + '" type="button">×</button></td>' +
      '</tr>';
    }).join('');

    $('dns-tbody').querySelectorAll('input,select').forEach(function (el) {
      el.addEventListener('change', function () {
        var i = Number(el.getAttribute('data-di')), f = el.getAttribute('data-df');
        state.dns[i][f] = f === 'ttl' ? Number(el.value) : el.value;
        renderDNS();
      });
    });
    $('dns-tbody').querySelectorAll('[data-ddel]').forEach(function (b) {
      b.addEventListener('click', function () { state.dns.splice(Number(b.getAttribute('data-ddel')), 1); renderDNS(); });
    });

    if (!res.findings.length) {
      $('dns-findings').innerHTML = '<div class="finding ok">All ' + activeRecords.length + ' DNS records passed validation with zero errors or warnings.</div>';
    } else {
      $('dns-findings').innerHTML = res.findings.map(function (f) { return '<div class="finding ' + esc(f.severity) + '">' + esc(f.message) + '</div>'; }).join('');
    }
  }

  $('dns-origin').addEventListener('input', renderDNS);
  $('btn-dns-add').addEventListener('click', function () {
    if (!pro.isUnlocked() && state.dns.length >= 5) { pro.requirePro('Unlimited DNS Records & Email Auth Audit'); return; }
    state.dns.push({ name: 'api', ttl: 300, type: 'A', value: '203.0.113.20' });
    renderDNS();
  });
  document.querySelectorAll('[data-dns-export]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var fmt = btn.getAttribute('data-dns-export');
      if (!pro.requirePro('DNS Zone Export (' + fmt.toUpperCase() + ')')) return;
      var out = Core.exportDNS(state.dns, $('dns-origin').value, fmt);
      var pre = $('dns-export-preview');
      pre.textContent = out;
      pre.classList.remove('hidden');
      if (navigator.clipboard) navigator.clipboard.writeText(out);
    });
  });

  /* ==================== Saved Workspaces (Pro) ==================== */
  function loadWorkspaces() {
    try { return JSON.parse(localStorage.getItem(WS_KEY) || '[]'); } catch (e) { return []; }
  }
  function saveWorkspaces(arr) {
    try { localStorage.setItem(WS_KEY, JSON.stringify(arr)); } catch (e) {}
  }
  function renderWorkspaces() {
    var list = loadWorkspaces();
    if (!list.length) { $('ws-list').innerHTML = '<p class="muted">No saved workspaces yet.</p>'; return; }
    $('ws-list').innerHTML = list.map(function (w, idx) {
      return '<div class="ws-item"><div><strong>' + esc(w.name) + '</strong><div class="muted">' + esc(w.savedAt) + '</div></div>' +
        '<div class="btn-group"><button class="btn btn-ghost btn-sm" data-ws-load="' + idx + '" type="button">Load</button><button class="btn btn-danger btn-sm" data-ws-del="' + idx + '" type="button">Del</button></div></div>';
    }).join('');
    $('ws-list').querySelectorAll('[data-ws-load]').forEach(function (b) {
      b.addEventListener('click', function () {
        var w = loadWorkspaces()[Number(b.getAttribute('data-ws-load'))]; if (!w) return;
        applySnapshot(w.data); $('modal-workspaces').classList.add('hidden');
      });
    });
    $('ws-list').querySelectorAll('[data-ws-del]').forEach(function (b) {
      b.addEventListener('click', function () {
        var arr = loadWorkspaces(); arr.splice(Number(b.getAttribute('data-ws-del')), 1); saveWorkspaces(arr); renderWorkspaces();
      });
    });
  }
  $('btn-workspaces').addEventListener('click', function () {
    if (!pro.requirePro('Saved Network Workspaces')) return;
    renderWorkspaces(); $('modal-workspaces').classList.remove('hidden');
  });
  $('btn-ws-save').addEventListener('click', function () {
    var name = $('ws-name').value.trim() || ('Workspace ' + new Date().toLocaleTimeString());
    var arr = loadWorkspaces();
    arr.unshift({ name: name, savedAt: new Date().toLocaleString(), data: { cidr: $('cidr-input').value, vlsmParent: $('vlsm-parent').value, vlsmRows: state.vlsmRows, vlans: state.vlans, firewall: state.firewall, dnsOrigin: $('dns-origin').value, dns: state.dns } });
    saveWorkspaces(arr.slice(0, 20)); $('ws-name').value = ''; renderWorkspaces();
  });

  /* ==================== Presets, Downloads & Shortcuts ==================== */
  function downloadText(filename, text) {
    var blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 500);
  }

  function applySnapshot(snap) {
    $('cidr-input').value = snap.cidr || '10.20.0.0/16';
    $('vlsm-parent').value = snap.vlsmParent || snap.cidr || '10.20.0.0/16';
    state.vlsmRows = clone(snap.vlsmRows || snap.vlsm || []);
    state.vlans = clone(snap.vlans || []);
    state.firewall = clone(snap.firewall || []);
    $('dns-origin').value = snap.dnsOrigin || 'corp-net.example';
    state.dns = clone(snap.dns || []);
    if (snap.tracePacket) {
      $('trace-src').value = snap.tracePacket.srcIp;
      $('trace-dst').value = snap.tracePacket.dstIp;
      $('trace-proto').value = snap.tracePacket.protocol;
      $('trace-port').value = snap.tracePacket.dstPort;
      $('trace-dir').value = snap.tracePacket.direction;
    }
    $('vlan-export-preview').classList.add('hidden');
    $('dns-export-preview').classList.add('hidden');
    $('trace-result').innerHTML = '';
    calcCIDR(); renderVLSMRows(); renderVLSMResult(); renderVLANs(); renderFirewall(); renderDNS();
  }

  $('preset-select').addEventListener('change', function () {
    var p = state.presets[$('preset-select').value];
    if (p) applySnapshot(p);
  });

  $('btn-shortcuts').addEventListener('click', function () { $('modal-shortcuts').classList.remove('hidden'); });
  document.querySelectorAll('[data-close-modal]').forEach(function (b) {
    b.addEventListener('click', function () { $(b.getAttribute('data-close-modal')).classList.add('hidden'); });
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') { $('modal-workspaces').classList.add('hidden'); $('modal-shortcuts').classList.add('hidden'); return; }
    if (/INPUT|TEXTAREA|SELECT/.test((e.target && e.target.tagName) || '')) return;
    if (e.key === '1') switchTab('cidr');
    else if (e.key === '2') switchTab('vlan');
    else if (e.key === '3') switchTab('firewall');
    else if (e.key === '4') switchTab('dns');
    else if (e.key === '?') $('modal-shortcuts').classList.toggle('hidden');
  });

  /* Boot */
  syncProBanners();
  applySnapshot(FALLBACK_PRESETS.enterpriseCampus);
  fetch('data/presets.json').then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
    if (d && d.enterpriseCampus) { state.presets = d; applySnapshot(d[$('preset-select').value] || d.enterpriseCampus); }
  }).catch(function () {});

  if ('serviceWorker' in navigator && location.protocol === 'https:') {
    navigator.serviceWorker.register('./sw.js').catch(function () {});
  }
})();
