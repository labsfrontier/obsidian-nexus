'use strict';

(function () {
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const MAX_STREAM_ITEMS = 220;

  const ZONE_ORDER = ['external', 'dmz', 'corp', 'identity', 'ot', 'enclave'];
  const ZONE_LABELS = {
    external: 'EXTERNAL',
    dmz: 'DMZ EDGE',
    corp: 'CORP NET',
    identity: 'IDENTITY',
    ot: 'OT / ICS',
    enclave: 'CROWN ENCLAVE'
  };

  const state = {
    topology: null,
    campaigns: [],
    rules: [],
    vault: null,
    health: null,
    controlStatus: null,
    lastWargame: null,
    lastCampaignReport: null,
    selectedNodeId: null,
    autonomousSoar: true,
    activeFilter: 'all',
    streamItems: [],
    streamSeen: new Set(),
    eventSource: null,
    sseReconnectTimer: null,
    sseRetryDelay: 1500,
    busy: false,
    toastTimer: null
  };

  const dom = {};

  function byId(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    if (!node) return;
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      const keys = Object.keys(attrs);
      for (let i = 0; i < keys.length; i += 1) {
        const key = keys[i];
        const val = attrs[key];
        if (val === null || val === undefined || val === false) continue;
        if (key === 'className') {
          node.className = String(val);
        } else if (key === 'text') {
          node.textContent = String(val);
        } else if (key === 'disabled') {
          node.disabled = Boolean(val);
        } else if (key === 'value') {
          node.value = String(val);
        } else if (key.startsWith('on') && typeof val === 'function') {
          node.addEventListener(key.slice(2).toLowerCase(), val);
        } else {
          node.setAttribute(key, val === true ? '' : String(val));
        }
      }
    }
    if (children !== undefined && children !== null) {
      appendChildren(node, children);
    }
    return node;
  }

  function svgEl(tag, attrs, children) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      const keys = Object.keys(attrs);
      for (let i = 0; i < keys.length; i += 1) {
        const key = keys[i];
        const val = attrs[key];
        if (val === null || val === undefined || val === false) continue;
        if (key === 'className') {
          node.setAttribute('class', String(val));
        } else if (key === 'text') {
          node.textContent = String(val);
        } else if (key.startsWith('on') && typeof val === 'function') {
          node.addEventListener(key.slice(2).toLowerCase(), val);
        } else {
          node.setAttribute(key, String(val));
        }
      }
    }
    if (children !== undefined && children !== null) {
      appendChildren(node, children);
    }
    return node;
  }

  function appendChildren(parent, children) {
    if (Array.isArray(children)) {
      for (let i = 0; i < children.length; i += 1) {
        appendChildren(parent, children[i]);
      }
      return;
    }
    if (children === null || children === undefined || children === false) return;
    if (typeof children === 'string' || typeof children === 'number') {
      parent.appendChild(document.createTextNode(String(children)));
    } else {
      parent.appendChild(children);
    }
  }

  function fmtNum(n, digits) {
    if (typeof n !== 'number' || Number.isNaN(n)) return '--';
    return digits > 0 ? n.toFixed(digits) : String(Math.round(n));
  }

  function fmtPct(n) {
    if (typeof n !== 'number' || Number.isNaN(n)) return '--';
    return Number.isInteger(n) ? String(n) : n.toFixed(1);
  }

  function shortHex(hex, len) {
    if (!hex || typeof hex !== 'string') return '--';
    const maxLen = len || 18;
    if (hex.length <= maxLen) return hex;
    return hex.slice(0, maxLen) + '...' + hex.slice(-6);
  }

  function formatTime(ms) {
    const date = typeof ms === 'number' && ms > 100000000000 ? new Date(ms) : new Date();
    const hh = String(date.getHours()).padStart(2, '0');
    const mm = String(date.getMinutes()).padStart(2, '0');
    const ss = String(date.getSeconds()).padStart(2, '0');
    return hh + ':' + mm + ':' + ss;
  }

  function showToast(message, tone) {
    if (!dom.toast) return;
    dom.toast.textContent = message;
    dom.toast.className = 'command-toast' + (tone ? ' toast-' + tone : '');
    dom.toast.hidden = false;
    if (state.toastTimer) {
      window.clearTimeout(state.toastTimer);
    }
    state.toastTimer = window.setTimeout(function () {
      dom.toast.hidden = true;
    }, 5500);
  }

  function setBusy(isBusy) {
    state.busy = isBusy;
    const buttons = [
      dom.btnWargame,
      dom.btnHarden,
      dom.btnVerifyVault,
      dom.btnReset,
      dom.btnLaunchCampaign
    ];
    for (let i = 0; i < buttons.length; i += 1) {
      if (buttons[i]) buttons[i].disabled = isBusy;
    }
  }

  async function apiRequest(url, options) {
    const opts = options || {};
    const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
    if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const resp = await fetch(url, {
      method: opts.method || 'GET',
      headers: headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined
    });
    const text = await resp.text();
    let parsed = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch (_err) {
        parsed = { raw: text };
      }
    }
    if (!resp.ok) {
      const msg = (parsed && (parsed.error || parsed.message || parsed.detail)) || ('HTTP ' + resp.status);
      throw new Error(msg);
    }
    return parsed;
  }

  /* ── Header Health & Vault Rendering ───────────────────────────────── */

  function renderHealth() {
    const h = state.health;
    const ctrl = state.controlStatus;
    if (!dom.healthPill || !dom.healthText) return;

    if (!h && (!ctrl || !ctrl.engine_healthy)) {
      dom.healthPill.className = 'status-pill status-error';
      dom.healthText.textContent = 'CORE OFFLINE';
      return;
    }

    const engineHealthy = ctrl ? Boolean(ctrl.engine_healthy) : true;
    const statusOk = engineHealthy && (!h || h.status === 'ok' || h.status === 'healthy');
    dom.healthPill.className = 'status-pill ' + (statusOk ? 'status-ok' : 'status-error');

    const engineName = (h && h.engine) ? h.engine : 'obsidian-core';
    const goVer = (ctrl && ctrl.go_version) ? (' + ' + ctrl.go_version) : ' + obsidian-ctl';
    dom.healthText.textContent = (statusOk ? 'LIVE • ' : 'DEGRADED • ') + engineName + goVer;
  }

  function renderVault() {
    const v = state.vault;
    if (!v) return;
    const valid = Boolean(v.valid) && !v.tamper_detected;
    const entries = typeof v.entry_count === 'number'
      ? v.entry_count
      : (typeof v.tree_size === 'number' ? v.tree_size : 0);

    if (dom.vaultPill && dom.vaultText) {
      dom.vaultPill.className = 'status-pill status-vault ' + (valid ? 'vault-ok' : 'vault-fail');
      dom.vaultText.textContent = (valid ? 'VERIFIED' : 'TAMPER ALERT') + ' • ' + entries + ' entries';
    }

    if (dom.vaultPanelStatus) {
      dom.vaultPanelStatus.className = 'mini-badge ' + (valid ? 'badge-emerald' : 'badge-crimson');
      dom.vaultPanelStatus.textContent = valid ? 'STH + MERKLE VERIFIED' : 'INTEGRITY VIOLATION';
    }

    if (dom.vaultRoot) {
      dom.vaultRoot.textContent = v.root_hash_hex || '--';
    }
    if (dom.vaultSig) {
      const sigState = v.signature_valid === false ? 'INVALID' : 'VALID';
      const sigAlgo = v.signature_algorithm || 'Ed25519';
      dom.vaultSig.textContent = sigAlgo + ' [' + sigState + '] ' + shortHex(v.sth_signature_hex, 24);
    }
    if (dom.vaultEntries) {
      dom.vaultEntries.textContent = String(entries) + (v.detail ? (' (' + v.detail + ')') : '');
    }
    if (dom.vaultProofs) {
      const inc = typeof v.inclusion_proofs_checked === 'number' ? v.inclusion_proofs_checked : 0;
      const cons = v.consistency_proof_checked ? 'CONSISTENT' : 'GENESIS';
      dom.vaultProofs.textContent = inc + ' inclusion proofs • ' + cons;
    }
  }

  /* ── KPI Strip Rendering ───────────────────────────────────────────── */

  function computeTopologyKPIs() {
    const topo = state.topology;
    if (!topo) return null;
    const nodes = Array.isArray(topo.nodes) ? topo.nodes : [];
    const jewels = Array.isArray(topo.crown_jewels) ? topo.crown_jewels : [];
    const reachable = typeof topo.reachable_crown_jewels === 'number'
      ? topo.reachable_crown_jewels
      : (Array.isArray(topo.reachable_crown_jewels) ? topo.reachable_crown_jewels.length : 0);
    const blast = typeof topo.blast_radius === 'number' ? topo.blast_radius : 0;
    const compromisedJewels = nodes.filter(function (n) {
      return n.compromised && jewels.includes(n.id);
    });
    const exposed = reachable > 0 || compromisedJewels.length > 0;
    return {
      reachable: reachable,
      blast: blast,
      jewels: jewels,
      compromisedJewels: compromisedJewels,
      exposed: exposed
    };
  }

  function renderKPIs(metricsOverride) {
    const topoInfo = computeTopologyKPIs();
    const wg = state.lastWargame;
    const camp = state.lastCampaignReport;
    const post = wg ? wg.post_hardening : null;
    const m = metricsOverride || post || camp || null;

    let score = m && typeof m.defense_score === 'number'
      ? m.defense_score
      : (state.health && typeof state.health.defense_score === 'number' ? state.health.defense_score : null);
    if (score === null && topoInfo) {
      score = topoInfo.exposed ? 42 : 95;
    }

    const detPct = m
      ? (typeof m.detection_rate_pct === 'number' ? m.detection_rate_pct : m.detection_coverage_pct)
      : null;
    const prevPct = m
      ? (typeof m.prevention_rate_pct === 'number' ? m.prevention_rate_pct : m.prevention_pct)
      : null;
    const mttd = m && typeof m.mttd_ms === 'number' ? m.mttd_ms : null;
    const mttr = m && typeof m.mttr_ms === 'number' ? m.mttr_ms : null;
    const blast = m && typeof m.blast_radius === 'number'
      ? m.blast_radius
      : (topoInfo ? topoInfo.blast : null);

    if (dom.kpiScore) {
      dom.kpiScore.textContent = fmtNum(score, 0);
    }
    if (dom.kpiScoreBar) {
      const clamped = typeof score === 'number' ? Math.max(0, Math.min(100, Math.round(score))) : 0;
      dom.kpiScoreBar.value = clamped;
      dom.kpiScoreBar.className = 'score-progress' + (clamped < 65 ? ' score-low' : '');
    }
    if (dom.kpiScoreSub) {
      if (wg && typeof wg.score_delta === 'number') {
        const sign = wg.score_delta >= 0 ? '+' : '';
        dom.kpiScoreSub.textContent = 'War-game delta: ' + sign + fmtNum(wg.score_delta, 1) + ' pts';
      } else if (camp) {
        dom.kpiScoreSub.textContent = 'Campaign: ' + (camp.campaign_id || 'emulation');
      } else {
        dom.kpiScoreSub.textContent = 'Run War-Game for full validation';
      }
    }

    if (dom.kpiDetection) dom.kpiDetection.textContent = fmtPct(detPct);
    if (dom.kpiDetectionSub) {
      const activeRules = state.rules.filter(function (r) { return r.enabled; }).length;
      dom.kpiDetectionSub.textContent = activeRules + '/' + state.rules.length + ' Blue-Team rules active';
    }

    if (dom.kpiPrevention) dom.kpiPrevention.textContent = fmtPct(prevPct);
    if (dom.kpiPreventionSub) {
      const blockedEdges = state.topology && Array.isArray(state.topology.edges)
        ? state.topology.edges.filter(function (e) { return e.blocked; }).length
        : 0;
      dom.kpiPreventionSub.textContent = blockedEdges + ' choke-point edge(s) cut';
    }

    if (dom.kpiMttd) dom.kpiMttd.textContent = fmtNum(mttd, 0);
    if (dom.kpiMttr) dom.kpiMttr.textContent = fmtNum(mttr, 0);
    if (dom.kpiBlast) dom.kpiBlast.textContent = fmtNum(blast, 0);

    let crownExposed = topoInfo ? topoInfo.exposed : false;
    if (m && typeof m.crown_jewel_reached === 'boolean') {
      crownExposed = m.crown_jewel_reached || (topoInfo ? topoInfo.reachable > 0 : false);
    } else if (m && typeof m.crown_jewels_compromised === 'number') {
      crownExposed = m.crown_jewels_compromised > 0 || (topoInfo ? topoInfo.reachable > 0 : false);
    }

    if (dom.kpiCrownStatus && dom.kpiJewelCard) {
      dom.kpiCrownStatus.textContent = crownExposed ? 'EXPOSED' : 'SAFE';
      dom.kpiCrownStatus.className = 'kpi-badge ' + (crownExposed ? 'badge-exposed' : 'badge-safe');
      dom.kpiJewelCard.className = 'kpi-card kpi-jewel' + (crownExposed ? ' is-exposed' : '');
    }
    if (dom.kpiCrownSub && topoInfo) {
      const jewelList = topoInfo.jewels.length > 0 ? topoInfo.jewels.join(' • ') : 'vault-db • pki-root';
      dom.kpiCrownSub.textContent = jewelList + ' (' + topoInfo.reachable + ' reachable)';
    }
  }

  /* ── Purple-Team Before-vs-After Banner ────────────────────────────── */

  function renderWargameBanner() {
    const wg = state.lastWargame;
    if (!dom.wargameBanner || !dom.wargameDeltaGrid || !dom.wargameBadges) return;
    if (!wg || !wg.baseline || !wg.post_hardening) {
      dom.wargameBanner.hidden = true;
      return;
    }

    dom.wargameBanner.hidden = false;
    clearNode(dom.wargameBadges);
    clearNode(dom.wargameDeltaGrid);

    const cutsCount = wg.hardening && Array.isArray(wg.hardening.choke_point_edges)
      ? wg.hardening.choke_point_edges.length
      : 0;
    const synthCount = Array.isArray(wg.synthesized_rules) ? wg.synthesized_rules.length : 0;
    const campCount = Array.isArray(wg.campaigns_run) ? wg.campaigns_run.length : 0;

    dom.wargameBadges.appendChild(el('span', { className: 'mini-badge badge-purple', text: campCount + ' CAMPAIGNS' }));
    dom.wargameBadges.appendChild(el('span', { className: 'mini-badge badge-amber', text: cutsCount + ' MIN-CUT EDGES' }));
    dom.wargameBadges.appendChild(el('span', { className: 'mini-badge badge-cyan', text: '+' + synthCount + ' AUTO-SYNTH RULES' }));
    dom.wargameBadges.appendChild(el('span', { className: 'mini-badge badge-emerald', text: 'SEED ' + (wg.seed || 2026) }));

    const b = wg.baseline;
    const a = wg.post_hardening;
    const bDet = typeof b.detection_rate_pct === 'number' ? b.detection_rate_pct : b.detection_coverage_pct;
    const aDet = typeof a.detection_rate_pct === 'number' ? a.detection_rate_pct : a.detection_coverage_pct;
    const bPrev = typeof b.prevention_rate_pct === 'number' ? b.prevention_rate_pct : b.prevention_pct;
    const aPrev = typeof a.prevention_rate_pct === 'number' ? a.prevention_rate_pct : a.prevention_pct;

    const deltas = [
      {
        label: 'DEFENSE SCORE',
        before: fmtNum(b.defense_score, 0),
        after: fmtNum(a.defense_score, 0) + '/100',
        gain: (wg.score_delta >= 0 ? '+' : '') + fmtNum(wg.score_delta, 1) + ' pts improvement'
      },
      {
        label: 'DETECTION COVERAGE',
        before: fmtPct(bDet) + '%',
        after: fmtPct(aDet) + '%',
        gain: '+' + fmtPct(wg.detection_delta_pct) + '% coverage gain'
      },
      {
        label: 'PREVENTION RATE',
        before: fmtPct(bPrev) + '%',
        after: fmtPct(aPrev) + '%',
        gain: '+' + fmtPct(wg.prevention_delta_pct) + '% blocked'
      },
      {
        label: 'BLAST RADIUS',
        before: fmtNum(b.blast_radius, 0) + ' nodes',
        after: fmtNum(a.blast_radius, 0) + ' nodes',
        gain: '-' + fmtNum(Math.max(0, (b.blast_radius || 0) - (a.blast_radius || 0)), 0) + ' containment'
      },
      {
        label: 'CROWN JEWELS HIT',
        before: fmtNum(b.crown_jewels_compromised, 0),
        after: fmtNum(a.crown_jewels_compromised, 0),
        gain: a.crown_jewels_compromised === 0 ? 'ZERO CROWN-JEWEL RISK' : 'EXPOSURE REMAINS'
      },
      {
        label: 'ATTACK PATHS TO JEWELS',
        before: wg.hardening ? String(wg.hardening.before_attack_paths) : '--',
        after: wg.hardening ? String(wg.hardening.after_attack_paths) : '--',
        gain: cutsCount + ' choke-point cut(s) applied'
      }
    ];

    for (let i = 0; i < deltas.length; i += 1) {
      const d = deltas[i];
      dom.wargameDeltaGrid.appendChild(
        el('div', { className: 'delta-card' }, [
          el('div', { className: 'delta-label', text: d.label }),
          el('div', { className: 'delta-values' }, [
            el('span', { className: 'delta-before', text: d.before }),
            el('span', { className: 'delta-arrow', text: '->' }),
            el('span', { className: 'delta-after', text: d.after })
          ]),
          el('div', { className: 'delta-gain', text: d.gain })
        ])
      );
    }
  }

  /* ── Interactive SVG Digital-Twin Attack Graph ─────────────────────── */

  function collectActiveAttackEdgePairs(topo) {
    const pairs = new Set();
    const paths = Array.isArray(topo.attack_paths) ? topo.attack_paths : [];
    for (let i = 0; i < paths.length; i += 1) {
      const p = paths[i];
      const seq = Array.isArray(p) ? p : (p && Array.isArray(p.nodes) ? p.nodes : []);
      for (let j = 0; j < seq.length - 1; j += 1) {
        pairs.add(seq[j] + '->' + seq[j + 1]);
      }
    }
    if (state.lastCampaignReport && Array.isArray(state.lastCampaignReport.attack_path)) {
      const seq = state.lastCampaignReport.attack_path;
      for (let j = 0; j < seq.length - 1; j += 1) {
        pairs.add(seq[j] + '->' + seq[j + 1]);
      }
    }
    return pairs;
  }

  function renderZoneBands(nodes) {
    clearNode(dom.svgZoneLayer);
    const byZone = {};
    for (let i = 0; i < nodes.length; i += 1) {
      const n = nodes[i];
      const z = (n.zone || 'corp').toLowerCase();
      if (!byZone[z]) byZone[z] = [];
      byZone[z].push(n);
    }

    for (let i = 0; i < ZONE_ORDER.length; i += 1) {
      const z = ZONE_ORDER[i];
      const group = byZone[z];
      if (!group || group.length === 0) continue;
      let minX = Infinity;
      let maxX = -Infinity;
      let minY = Infinity;
      let maxY = -Infinity;
      for (let j = 0; j < group.length; j += 1) {
        if (group[j].x < minX) minX = group[j].x;
        if (group[j].x > maxX) maxX = group[j].x;
        if (group[j].y < minY) minY = group[j].y;
        if (group[j].y > maxY) maxY = group[j].y;
      }
      const padX = 48;
      const padTop = 44;
      const padBottom = 46;
      const rx = Math.max(8, minX - padX);
      const ry = Math.max(10, minY - padTop);
      const rw = Math.min(952 - rx, (maxX - minX) + padX * 2);
      const rh = Math.min(430 - ry, (maxY - minY) + padTop + padBottom);

      dom.svgZoneLayer.appendChild(
        svgEl('rect', {
          x: rx,
          y: ry,
          width: rw,
          height: rh,
          rx: 10,
          className: 'zone-band-rect'
        })
      );
      dom.svgZoneLayer.appendChild(
        svgEl('text', {
          x: rx + 10,
          y: ry + 15,
          className: 'zone-band-label',
          text: ZONE_LABELS[z] || z.toUpperCase()
        })
      );
    }
  }

  function renderTopology() {
    const topo = state.topology;
    if (!topo || !dom.svgEdgeLayer || !dom.svgNodeLayer) return;

    const nodes = Array.isArray(topo.nodes) ? topo.nodes : [];
    const edges = Array.isArray(topo.edges) ? topo.edges : [];
    const jewels = new Set(Array.isArray(topo.crown_jewels) ? topo.crown_jewels : []);

    const blockedCount = edges.filter(function (e) { return e.blocked; }).length;
    if (dom.topoNodesBadge) dom.topoNodesBadge.textContent = nodes.length + ' NODES';
    if (dom.topoEdgesBadge) dom.topoEdgesBadge.textContent = edges.length + ' EDGES';
    if (dom.topoCutsBadge) dom.topoCutsBadge.textContent = blockedCount + ' CUTS';

    renderZoneBands(nodes);
    clearNode(dom.svgEdgeLayer);
    clearNode(dom.svgNodeLayer);

    const nodeMap = {};
    for (let i = 0; i < nodes.length; i += 1) {
      nodeMap[nodes[i].id] = nodes[i];
    }

    const activeAttackPairs = collectActiveAttackEdgePairs(topo);
    const reverseSet = new Set();
    for (let i = 0; i < edges.length; i += 1) {
      reverseSet.add(edges[i].from + '->' + edges[i].to);
    }

    for (let i = 0; i < edges.length; i += 1) {
      const edge = edges[i];
      const src = nodeMap[edge.from];
      const dst = nodeMap[edge.to];
      if (!src || !dst) continue;

      const dx = dst.x - src.x;
      const dy = dst.y - src.y;
      const dist = Math.hypot(dx, dy) || 1;
      const ux = dx / dist;
      const uy = dy / dist;

      const startPad = 24;
      const endPad = 27;
      const sx = src.x + ux * startPad;
      const sy = src.y + uy * startPad;
      const ex = dst.x - ux * endPad;
      const ey = dst.y - uy * endPad;

      const hasReverse = reverseSet.has(edge.to + '->' + edge.from);
      const curveOffset = hasReverse ? 22 : (Math.abs(dy) < 12 ? -10 : 8);
      const nx = -uy;
      const ny = ux;
      const cx = (sx + ex) / 2 + nx * curveOffset;
      const cy = (sy + ey) / 2 + ny * curveOffset;

      const isAttack = !edge.blocked && activeAttackPairs.has(edge.from + '->' + edge.to);
      const classes = ['edge-path'];
      let marker = 'url(#arrow-normal)';

      if (edge.is_choke_point) {
        classes.push('edge-choke');
        marker = 'url(#arrow-choke)';
      }
      if (edge.blocked) {
        classes.push('edge-blocked');
        marker = 'url(#arrow-blocked)';
      } else if (isAttack) {
        classes.push('edge-attack');
        marker = 'url(#arrow-attack)';
      }

      const pathD = 'M ' + sx.toFixed(1) + ' ' + sy.toFixed(1) +
        ' Q ' + cx.toFixed(1) + ' ' + cy.toFixed(1) +
        ' ' + ex.toFixed(1) + ' ' + ey.toFixed(1);

      const edgeGroup = svgEl('g', { 'data-edge-id': edge.id });
      edgeGroup.appendChild(
        svgEl('path', {
          d: pathD,
          className: classes.join(' '),
          'marker-end': marker
        })
      );

      // Midpoint on quadratic bezier at t=0.5
      const mx = 0.25 * sx + 0.5 * cx + 0.25 * ex;
      const my = 0.25 * sy + 0.5 * cy + 0.25 * ey;

      const labelText = edge.blocked
        ? ('CUT ' + (edge.mitre || edge.protocol || ''))
        : (edge.is_choke_point ? ('CHOKE ' + (edge.mitre || edge.protocol || '')) : (edge.mitre || edge.protocol || ''));

      if (labelText) {
        const pillW = Math.max(42, labelText.length * 5.4 + 10);
        const bgClass = 'edge-label-bg' + (edge.blocked ? ' is-blocked' : (edge.is_choke_point ? ' is-choke' : ''));
        edgeGroup.appendChild(
          svgEl('rect', {
            x: (mx - pillW / 2).toFixed(1),
            y: (my - 7.5).toFixed(1),
            width: pillW.toFixed(1),
            height: 14,
            rx: 3,
            className: bgClass
          })
        );
        edgeGroup.appendChild(
          svgEl('text', {
            x: mx.toFixed(1),
            y: (my + 2.5).toFixed(1),
            className: 'edge-label-text',
            text: labelText
          })
        );
      }

      if (edge.blocked) {
        edgeGroup.appendChild(
          svgEl('text', {
            x: mx.toFixed(1),
            y: (my - 10).toFixed(1),
            className: 'edge-cut-x',
            text: 'X'
          })
        );
      }

      dom.svgEdgeLayer.appendChild(edgeGroup);
    }

    for (let i = 0; i < nodes.length; i += 1) {
      const node = nodes[i];
      const isCrown = jewels.has(node.id);
      const isSelected = state.selectedNodeId === node.id;
      const zoneSlug = (node.zone || 'corp').toLowerCase().replace(/[^a-z0-9]/g, '');

      const g = svgEl('g', {
        className: 'topo-node' + (isSelected ? ' is-selected' : ''),
        tabindex: '0',
        role: 'button',
        'aria-label': node.label + ' (' + node.id + '), zone ' + node.zone +
          (isCrown ? ', crown jewel' : '') +
          (node.compromised ? ', compromised' : '') +
          (node.isolated ? ', isolated' : ''),
        onClick: function () {
          selectNode(node.id);
        },
        onKeydown: function (ev) {
          if (ev.key === 'Enter' || ev.key === ' ') {
            ev.preventDefault();
            selectNode(node.id);
          }
        }
      });

      if (node.compromised) {
        g.appendChild(
          svgEl('circle', {
            cx: node.x,
            cy: node.y,
            r: 25,
            className: 'node-compromise-pulse'
          })
        );
      }

      if (isCrown) {
        g.appendChild(
          svgEl('circle', {
            cx: node.x,
            cy: node.y,
            r: 29,
            className: 'node-crown-ring' + (node.compromised ? ' is-compromised' : '')
          })
        );
      }

      if (node.isolated) {
        const r = 27;
        const hexPts = [];
        for (let k = 0; k < 6; k += 1) {
          const ang = (Math.PI / 3) * k - Math.PI / 6;
          hexPts.push((node.x + r * Math.cos(ang)).toFixed(1) + ',' + (node.y + r * Math.sin(ang)).toFixed(1));
        }
        g.appendChild(
          svgEl('polygon', {
            points: hexPts.join(' '),
            className: 'node-isolated-shield'
          })
        );
      }

      if (isSelected) {
        g.appendChild(
          svgEl('circle', {
            cx: node.x,
            cy: node.y,
            r: 33,
            className: 'node-select-ring'
          })
        );
      }

      g.appendChild(
        svgEl('circle', {
          cx: node.x,
          cy: node.y,
          r: 20,
          className: 'node-body node-zone-' + zoneSlug
        })
      );

      // Center glyph inside node
      const glyph = node.isolated ? 'LOCK' : (isCrown ? 'JEWEL' : (node.compromised ? 'HIT' : ('C' + (node.criticality || 1))));
      const glyphColor = node.isolated ? '#67E8F9' : (node.compromised ? '#FDA4AF' : (isCrown ? '#6EE7B7' : '#CBD5E1'));
      g.appendChild(
        svgEl('text', {
          x: node.x,
          y: node.y + 3,
          fill: glyphColor,
          className: 'node-tag-pill',
          text: glyph
        })
      );

      g.appendChild(
        svgEl('text', {
          x: node.x,
          y: node.y + 34,
          className: 'node-label',
          text: node.label || node.id
        })
      );

      g.appendChild(
        svgEl('text', {
          x: node.x,
          y: node.y + 45,
          className: 'node-sublabel',
          text: node.id
        })
      );

      dom.svgNodeLayer.appendChild(g);
    }

    renderNodeInspector();
  }

  function selectNode(nodeId) {
    state.selectedNodeId = nodeId;
    renderTopology();
  }

  function renderNodeInspector() {
    if (!dom.nodeInspector || !state.topology) return;
    clearNode(dom.nodeInspector);

    const nodes = Array.isArray(state.topology.nodes) ? state.topology.nodes : [];
    const edges = Array.isArray(state.topology.edges) ? state.topology.edges : [];
    const jewels = new Set(Array.isArray(state.topology.crown_jewels) ? state.topology.crown_jewels : []);

    const node = nodes.find(function (n) { return n.id === state.selectedNodeId; });
    if (!node) {
      dom.nodeInspector.appendChild(
        el('div', {
          className: 'inspector-empty',
          text: 'Select any node in the digital-twin topology graph to inspect zone posture, criticality, and inbound/outbound trust edges.'
        })
      );
      return;
    }

    const inbound = edges.filter(function (e) { return e.to === node.id; });
    const outbound = edges.filter(function (e) { return e.from === node.id; });

    const badges = [
      el('span', { className: 'mini-badge badge-cyan', text: 'ZONE: ' + String(node.zone || '').toUpperCase() }),
      el('span', { className: 'mini-badge', text: 'CRITICALITY: ' + (node.criticality || 0) + '/10' })
    ];
    if (jewels.has(node.id)) {
      badges.push(el('span', { className: 'mini-badge badge-emerald', text: 'CROWN JEWEL' }));
    }
    if (node.compromised) {
      badges.push(el('span', { className: 'mini-badge badge-crimson', text: 'COMPROMISED' }));
    }
    if (node.isolated) {
      badges.push(el('span', { className: 'mini-badge badge-cyan', text: 'SOAR ISOLATED' }));
    }
    if (!node.compromised && !node.isolated) {
      badges.push(el('span', { className: 'mini-badge badge-emerald', text: 'NOMINAL' }));
    }

    dom.nodeInspector.appendChild(
      el('div', { className: 'inspector-head' }, [
        el('div', { className: 'inspector-name', text: node.label + ' [' + node.id + ']' }),
        el('div', { className: 'inspector-badges' }, badges)
      ])
    );

    function buildEdgeList(list, dir) {
      if (list.length === 0) {
        return el('div', { className: 'inspector-empty', text: 'None' });
      }
      const ul = el('ul', { className: 'inspector-edge-list' });
      for (let i = 0; i < list.length; i += 1) {
        const e = list[i];
        const peer = dir === 'in' ? (e.from + ' -> ' + e.to) : (e.from + ' -> ' + e.to);
        const itemChildren = [
          el('strong', { text: peer }),
          el('span', { text: (e.protocol || 'tcp') + ' (cost ' + e.cost + ')' })
        ];
        if (e.mitre) {
          itemChildren.push(el('span', { className: 'mini-badge badge-cyan', text: e.mitre }));
        }
        if (e.is_choke_point) {
          itemChildren.push(el('span', { className: 'mini-badge badge-amber', text: 'CHOKE' }));
        }
        if (e.blocked) {
          itemChildren.push(el('span', { className: 'mini-badge badge-purple', text: 'BLOCKED' }));
        }
        ul.appendChild(el('li', { className: 'inspector-edge-item' }, itemChildren));
      }
      return ul;
    }

    dom.nodeInspector.appendChild(
      el('div', { className: 'inspector-edges-grid' }, [
        el('div', null, [
          el('div', { className: 'inspector-col-title', text: 'INBOUND TRUST EDGES (' + inbound.length + ')' }),
          buildEdgeList(inbound, 'in')
        ]),
        el('div', null, [
          el('div', { className: 'inspector-col-title', text: 'OUTBOUND TRUST EDGES (' + outbound.length + ')' }),
          buildEdgeList(outbound, 'out')
        ])
      ])
    );
  }

  /* ── Red-Team Campaign Launcher ────────────────────────────────────── */

  function renderCampaigns() {
    if (!dom.campaignSelect) return;
    const prevVal = dom.campaignSelect.value;
    clearNode(dom.campaignSelect);

    for (let i = 0; i < state.campaigns.length; i += 1) {
      const c = state.campaigns[i];
      dom.campaignSelect.appendChild(
        el('option', { value: c.id, text: c.name + ' (' + c.id + ')' })
      );
    }

    if (prevVal && state.campaigns.some(function (c) { return c.id === prevVal; })) {
      dom.campaignSelect.value = prevVal;
    }
    renderCampaignPreview();
  }

  function renderCampaignPreview() {
    if (!dom.campaignPreview || !dom.campaignSelect) return;
    clearNode(dom.campaignPreview);
    const id = dom.campaignSelect.value;
    const camp = state.campaigns.find(function (c) { return c.id === id; });
    if (!camp) {
      dom.campaignPreview.appendChild(el('p', { className: 'preview-placeholder', text: 'No campaigns loaded.' }));
      return;
    }

    dom.campaignPreview.appendChild(el('p', { className: 'preview-desc', text: camp.description || camp.name }));

    const chips = el('div', { className: 'preview-chips' });
    const entry = camp.entry_node || camp.entrypoint || 'internet';
    chips.appendChild(el('span', { className: 'mini-badge badge-crimson', text: 'ENTRY: ' + entry }));
    if (camp.target_crown_jewel) {
      chips.appendChild(el('span', { className: 'mini-badge badge-amber', text: 'TARGET: ' + camp.target_crown_jewel }));
    }
    const techs = Array.isArray(camp.techniques) ? camp.techniques : (Array.isArray(camp.mitre_techniques) ? camp.mitre_techniques : []);
    for (let i = 0; i < techs.length; i += 1) {
      chips.appendChild(el('span', { className: 'mini-badge badge-purple', text: techs[i] }));
    }
    dom.campaignPreview.appendChild(chips);
  }

  function renderCampaignResult(report) {
    if (!dom.campaignResultBox) return;
    if (!report) {
      dom.campaignResultBox.hidden = true;
      return;
    }
    clearNode(dom.campaignResultBox);
    dom.campaignResultBox.hidden = false;

    const reached = Boolean(report.crown_jewel_reached);
    const verdictBadge = el('span', {
      className: 'mini-badge ' + (reached ? 'badge-crimson' : 'badge-emerald'),
      text: reached ? 'CROWN JEWEL REACHED' : 'CONTAINED / PREVENTED'
    });

    dom.campaignResultBox.appendChild(
      el('div', { className: 'result-summary-row' }, [
        el('strong', { text: (report.campaign_name || report.campaign_id) + ' (seed ' + report.seed + ')' }),
        verdictBadge
      ])
    );

    const detPct = typeof report.detection_rate_pct === 'number' ? fmtPct(report.detection_rate_pct) + '%' : '--';
    const prevPct = typeof report.prevention_rate_pct === 'number' ? fmtPct(report.prevention_rate_pct) + '%' : '--';

    dom.campaignResultBox.appendChild(
      el('div', { className: 'result-metrics' }, [
        el('span', { text: 'Events: ' + (report.events_generated || 0) }),
        el('span', { text: 'Blocked: ' + (report.steps_blocked || 0) }),
        el('span', { text: 'Alerts: ' + (report.alerts_triggered || 0) }),
        el('span', { text: 'SOAR: ' + (report.soar_actions_taken || 0) }),
        el('span', { text: 'Detect: ' + detPct }),
        el('span', { text: 'Prevent: ' + prevPct })
      ])
    );
  }

  /* ── Blue-Team Rules Table ─────────────────────────────────────────── */

  function renderRules() {
    if (!dom.rulesTbody) return;
    clearNode(dom.rulesTbody);

    const activeCount = state.rules.filter(function (r) { return r.enabled; }).length;
    const synthCount = state.rules.filter(function (r) { return r.auto_synthesized; }).length;
    if (dom.rulesActiveBadge) {
      dom.rulesActiveBadge.textContent = activeCount + '/' + state.rules.length + ' ACTIVE';
    }
    if (dom.rulesSynthBadge) {
      dom.rulesSynthBadge.textContent = synthCount + ' AUTO-SYNTH';
    }

    if (state.rules.length === 0) {
      dom.rulesTbody.appendChild(
        el('tr', null, el('td', { colspan: '5', className: 'empty-cell', text: 'No detection rules loaded.' }))
      );
      return;
    }

    for (let i = 0; i < state.rules.length; i += 1) {
      const rule = state.rules[i];
      const sevLower = String(rule.severity || 'medium').toLowerCase();

      const idRowChildren = [el('span', { className: 'rule-id', text: rule.id })];
      if (rule.auto_synthesized) {
        idRowChildren.push(el('span', { className: 'mini-badge badge-purple', text: 'AUTO-SYNTH' }));
      }

      const toggleBtn = el('button', {
        type: 'button',
        className: 'rule-switch switch-btn' + (rule.enabled ? ' is-on' : ''),
        role: 'switch',
        'aria-checked': rule.enabled ? 'true' : 'false',
        'aria-label': 'Toggle rule ' + rule.id + ' ' + rule.name,
        onClick: function () {
          handleToggleRule(rule.id);
        }
      }, [
        el('span', { className: 'switch-track' }, [
          el('span', { className: 'switch-thumb' })
        ])
      ]);

      const tr = el('tr', { className: rule.enabled ? '' : 'rule-disabled' }, [
        el('td', null, [
          el('div', { className: 'rule-id-row' }, idRowChildren),
          el('div', { className: 'rule-name', text: rule.name })
        ]),
        el('td', null, [
          el('div', { className: 'tactic-stack' }, [
            el('span', { className: 'tactic-name', text: rule.tactic || 'Detection' }),
            el('span', { className: 'mini-badge badge-cyan', text: rule.technique || 'N/A' })
          ])
        ]),
        el('td', null, [
          el('span', { className: 'sev-pill sev-' + sevLower, text: String(rule.severity || 'MEDIUM').toUpperCase() })
        ]),
        el('td', { className: 'num-col', text: String(rule.hits || 0) }),
        el('td', { className: 'toggle-col' }, [toggleBtn])
      ]);

      dom.rulesTbody.appendChild(tr);
    }
  }

  /* ── MITRE ATT&CK Coverage Heatmap Matrix ──────────────────────────── */

  function normalizeMitreStatus(status) {
    const s = String(status || '').toUpperCase();
    if (s.includes('PREVENT')) return 'PREVENTED';
    if (s.includes('DETECT')) return 'DETECTED';
    if (s.includes('MISS')) return 'MISSED';
    if (s.includes('ARMED')) return 'ARMED';
    return 'DETECTED';
  }

  function renderMitreMatrix() {
    if (!dom.mitreMatrix) return;
    clearNode(dom.mitreMatrix);

    let entries = [];
    const baselineByTech = {};

    if (state.lastWargame && state.lastWargame.baseline && Array.isArray(state.lastWargame.baseline.mitre_coverage)) {
      const baseList = state.lastWargame.baseline.mitre_coverage;
      for (let i = 0; i < baseList.length; i += 1) {
        baselineByTech[baseList[i].technique] = normalizeMitreStatus(baseList[i].status);
      }
    }

    if (state.lastWargame && state.lastWargame.post_hardening && Array.isArray(state.lastWargame.post_hardening.mitre_coverage) && state.lastWargame.post_hardening.mitre_coverage.length > 0) {
      entries = state.lastWargame.post_hardening.mitre_coverage.map(function (c) {
        return {
          tactic: c.tactic || 'Defense',
          technique: c.technique,
          name: c.name || '',
          status: normalizeMitreStatus(c.status),
          baselineStatus: baselineByTech[c.technique] || null,
          ruleIds: Array.isArray(c.rule_ids) ? c.rule_ids : [],
          hits: c.hits || 0
        };
      });
    } else if (state.lastCampaignReport && Array.isArray(state.lastCampaignReport.mitre_coverage) && state.lastCampaignReport.mitre_coverage.length > 0) {
      entries = state.lastCampaignReport.mitre_coverage.map(function (c) {
        return {
          tactic: c.tactic || 'Emulation',
          technique: c.technique,
          name: c.name || '',
          status: normalizeMitreStatus(c.status),
          baselineStatus: null,
          ruleIds: Array.isArray(c.rule_ids) ? c.rule_ids : [],
          hits: c.hits || 0
        };
      });
    } else if (state.rules.length > 0) {
      const seen = {};
      for (let i = 0; i < state.rules.length; i += 1) {
        const r = state.rules[i];
        const key = r.technique || r.id;
        if (!seen[key]) {
          seen[key] = {
            tactic: r.tactic || 'Blue-Team',
            technique: r.technique || r.id,
            name: r.name,
            status: r.enabled ? 'ARMED' : 'MISSED',
            baselineStatus: null,
            ruleIds: [r.id],
            hits: r.hits || 0
          };
        } else {
          seen[key].ruleIds.push(r.id);
          if (r.enabled) seen[key].status = 'ARMED';
          seen[key].hits += (r.hits || 0);
        }
      }
      entries = Object.keys(seen).map(function (k) { return seen[k]; });
    }

    if (entries.length === 0) {
      dom.mitreMatrix.appendChild(
        el('div', {
          className: 'empty-cell',
          text: 'Run a Red-Team emulation or Full Purple-Team War-Game to populate live ATT&CK technique coverage.'
        })
      );
      return;
    }

    const byTactic = {};
    const tacticOrder = [];
    for (let i = 0; i < entries.length; i += 1) {
      const item = entries[i];
      const tac = item.tactic || 'Other';
      if (!byTactic[tac]) {
        byTactic[tac] = [];
        tacticOrder.push(tac);
      }
      byTactic[tac].push(item);
    }

    for (let i = 0; i < tacticOrder.length; i += 1) {
      const tac = tacticOrder[i];
      const col = el('div', { className: 'tactic-column' }, [
        el('div', { className: 'tactic-col-header', text: tac })
      ]);
      const items = byTactic[tac];
      for (let j = 0; j < items.length; j += 1) {
        const item = items[j];
        const stLower = item.status.toLowerCase();
        const deltaNote = item.baselineStatus && item.baselineStatus !== item.status
          ? (item.baselineStatus + ' -> ' + item.status)
          : (item.ruleIds.length > 0 ? item.ruleIds.join(', ') : (item.name || 'No active rule'));

        col.appendChild(
          el('div', { className: 'tech-cell status-' + stLower }, [
            el('div', { className: 'tech-top' }, [
              el('span', { className: 'tech-id', text: item.technique }),
              el('span', { className: 'tech-status', text: item.status })
            ]),
            el('div', { className: 'tech-meta', text: deltaNote })
          ])
        );
      }
      dom.mitreMatrix.appendChild(col);
    }
  }

  /* ── Live SSE Event, Alert & SOAR Stream ───────────────────────────── */

  function pushStreamItem(category, payload) {
    const normCat = category === 'alert' || category === 'soar' || category === 'telemetry' || category === 'wargame'
      ? category
      : 'telemetry';
    const rawId = (payload && (payload.id || payload.evidence_event_id)) || '';
    const dedupeKey = rawId ? (normCat + ':' + rawId) : null;
    if (dedupeKey && state.streamSeen.has(dedupeKey)) {
      return;
    }
    if (dedupeKey) {
      state.streamSeen.add(dedupeKey);
    }

    let badgeText = normCat.toUpperCase();
    let badgeClass = 'badge-cyan';
    let headline = '';
    let detail = '';
    let ts = (payload && payload.timestamp_ms) || Date.now();

    if (normCat === 'alert') {
      const sev = String((payload && payload.severity) || 'HIGH').toUpperCase();
      badgeText = 'ALERT • ' + sev;
      badgeClass = sev === 'CRITICAL' ? 'badge-crimson' : (sev === 'HIGH' ? 'badge-amber' : 'badge-cyan');
      headline = ((payload && payload.rule_name) || 'Detection Alert') +
        (payload && payload.technique ? (' [' + payload.technique + ']') : '');
      detail = ((payload && payload.host) ? ('host=' + payload.host + ' | ') : '') +
        ((payload && payload.summary) || (payload && payload.rule_id) || '');
    } else if (normCat === 'soar') {
      badgeText = 'SOAR • ' + String((payload && payload.action_type) || 'CONTAIN');
      badgeClass = 'badge-emerald';
      headline = 'Target: ' + ((payload && (payload.target_host || payload.target_edge_id)) || 'digital-twin');
      detail = (payload && payload.reason) || 'Autonomous containment executed';
    } else if (normCat === 'wargame') {
      badgeText = 'WAR-GAME';
      badgeClass = 'badge-purple';
      headline = (payload && payload.headline) || 'Closed-Loop Purple-Team War-Game Completed';
      detail = (payload && payload.detail) || '';
    } else {
      const tKind = String((payload && payload.kind) || 'EVENT').toUpperCase();
      badgeText = 'TEL • ' + tKind;
      badgeClass = 'badge-cyan';
      const route = payload && payload.source_host && payload.dest_host
        ? (payload.source_host + ' -> ' + payload.dest_host)
        : ((payload && payload.source_host) || 'sensor');
      headline = route + (payload && payload.mitre_technique ? (' [' + payload.mitre_technique + ']') : '');
      detail = (payload && (payload.command_line || payload.dns_query || payload.process_name || payload.ja3_hash || payload.mitre_tactic)) || 'Synthetic telemetry ingested';
    }

    state.streamItems.unshift({
      category: normCat,
      badgeText: badgeText,
      badgeClass: badgeClass,
      headline: headline,
      detail: detail,
      time: formatTime(ts)
    });

    if (state.streamItems.length > MAX_STREAM_ITEMS) {
      state.streamItems.length = MAX_STREAM_ITEMS;
    }
    renderStream();
  }

  function renderStream() {
    if (!dom.streamFeed) return;

    let alertCount = 0;
    let soarCount = 0;
    let telCount = 0;
    for (let i = 0; i < state.streamItems.length; i += 1) {
      const c = state.streamItems[i].category;
      if (c === 'alert') alertCount += 1;
      else if (c === 'soar') soarCount += 1;
      else if (c === 'telemetry') telCount += 1;
    }

    if (dom.countAll) dom.countAll.textContent = String(state.streamItems.length);
    if (dom.countAlert) dom.countAlert.textContent = String(alertCount);
    if (dom.countSoar) dom.countSoar.textContent = String(soarCount);
    if (dom.countTelemetry) dom.countTelemetry.textContent = String(telCount);

    clearNode(dom.streamFeed);

    const visible = state.streamItems.filter(function (item) {
      if (state.activeFilter === 'all') return true;
      return item.category === state.activeFilter;
    });

    if (visible.length === 0) {
      dom.streamFeed.appendChild(
        el('li', {
          className: 'empty-cell',
          text: 'No live stream events in this filter yet. Launch an emulation or War-Game.'
        })
      );
      return;
    }

    for (let i = 0; i < visible.length; i += 1) {
      const item = visible[i];
      dom.streamFeed.appendChild(
        el('li', { className: 'stream-item kind-' + item.category }, [
          el('div', { className: 'stream-meta' }, [
            el('div', { className: 'stream-tags' }, [
              el('span', { className: 'mini-badge ' + item.badgeClass, text: item.badgeText })
            ]),
            el('span', { text: item.time })
          ]),
          el('div', { className: 'stream-headline', text: item.headline }),
          item.detail ? el('div', { className: 'stream-detail', text: item.detail }) : null
        ])
      );
    }
  }

  function ingestReportIntoStream(report) {
    if (!report) return;
    const events = Array.isArray(report.events) ? report.events : [];
    const alerts = Array.isArray(report.alerts) ? report.alerts : [];
    const soars = Array.isArray(report.soar_actions) ? report.soar_actions : [];

    for (let i = 0; i < events.length; i += 1) {
      pushStreamItem('telemetry', events[i]);
    }
    for (let i = 0; i < alerts.length; i += 1) {
      pushStreamItem('alert', alerts[i]);
    }
    for (let i = 0; i < soars.length; i += 1) {
      pushStreamItem('soar', soars[i]);
    }
  }

  function connectSSE() {
    if (typeof window.EventSource !== 'function') {
      if (dom.sseIndicator) {
        dom.sseIndicator.className = 'mini-badge badge-amber';
        dom.sseIndicator.textContent = 'POLLING';
      }
      return;
    }
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }

    const es = new EventSource('/api/v1/stream');
    state.eventSource = es;

    es.onopen = function () {
      state.sseRetryDelay = 1500;
      if (dom.sseIndicator) {
        dom.sseIndicator.className = 'mini-badge badge-emerald';
        dom.sseIndicator.textContent = 'LIVE SSE';
      }
    };

    function handleNamed(kind) {
      return function (ev) {
        if (!ev || !ev.data) return;
        try {
          const parsed = JSON.parse(ev.data);
          const body = (parsed && parsed.payload && typeof parsed.payload === 'object')
            ? parsed.payload
            : parsed;
          pushStreamItem(kind, body);
        } catch (_err) {
          pushStreamItem(kind, { detail: String(ev.data) });
        }
      };
    }

    es.addEventListener('telemetry', handleNamed('telemetry'));
    es.addEventListener('alert', handleNamed('alert'));
    es.addEventListener('soar', handleNamed('soar'));
    es.addEventListener('wargame', handleNamed('wargame'));
    es.addEventListener('hardening', handleNamed('wargame'));

    es.onmessage = function (ev) {
      if (!ev || !ev.data) return;
      try {
        const parsed = JSON.parse(ev.data);
        const kind = (parsed && parsed.event_type) || (parsed && parsed.type) || 'telemetry';
        pushStreamItem(kind, parsed.payload || parsed);
      } catch (_err) {
        pushStreamItem('telemetry', { command_line: String(ev.data) });
      }
    };

    es.onerror = function () {
      if (dom.sseIndicator) {
        dom.sseIndicator.className = 'mini-badge badge-amber';
        dom.sseIndicator.textContent = 'RECONNECTING';
      }
      es.close();
      state.eventSource = null;
      if (state.sseReconnectTimer) {
        window.clearTimeout(state.sseReconnectTimer);
      }
      const delay = state.sseRetryDelay;
      state.sseRetryDelay = Math.min(10000, Math.round(state.sseRetryDelay * 1.5));
      state.sseReconnectTimer = window.setTimeout(connectSSE, delay);
    };
  }

  /* ── Data Fetch & Command Handlers ─────────────────────────────────── */

  async function refreshAll() {
    const results = await Promise.allSettled([
      apiRequest('/api/v1/health'),
      apiRequest('/api/v1/control/status'),
      apiRequest('/api/v1/topology'),
      apiRequest('/api/v1/campaigns'),
      apiRequest('/api/v1/rules'),
      apiRequest('/api/v1/vault/verify')
    ]);

    if (results[0].status === 'fulfilled') state.health = results[0].value;
    if (results[1].status === 'fulfilled') {
      state.controlStatus = results[1].value;
      if (state.controlStatus && state.controlStatus.last_wargame && !state.lastWargame) {
        state.lastWargame = state.controlStatus.last_wargame;
      }
    }
    if (results[2].status === 'fulfilled') state.topology = results[2].value;
    if (results[3].status === 'fulfilled') {
      const cResp = results[3].value;
      state.campaigns = Array.isArray(cResp) ? cResp : (Array.isArray(cResp && cResp.campaigns) ? cResp.campaigns : []);
    }
    if (results[4].status === 'fulfilled') {
      const rResp = results[4].value;
      state.rules = Array.isArray(rResp) ? rResp : (Array.isArray(rResp && rResp.rules) ? rResp.rules : []);
    }
    if (results[5].status === 'fulfilled') state.vault = results[5].value;

    renderHealth();
    renderVault();
    renderTopology();
    renderCampaigns();
    renderRules();
    renderWargameBanner();
    renderMitreMatrix();
    renderKPIs();
    renderStream();
  }

  async function handleRunWargame() {
    if (state.busy) return;
    setBusy(true);
    showToast('Executing 3-phase Closed-Loop Purple-Team War-Game (Baseline -> Min-Cut + Rule Synthesis -> Post-Hardening)...', '');
    try {
      const seedVal = parseInt((dom.campaignSeed && dom.campaignSeed.value) || '2026', 10) || 2026;
      const campaignIds = state.campaigns.map(function (c) { return c.id; });
      const wg = await apiRequest('/api/v1/purple/wargame', {
        method: 'POST',
        body: { campaign_ids: campaignIds, seed: seedVal }
      });
      state.lastWargame = wg;
      state.lastCampaignReport = null;

      if (wg && wg.hardening && wg.hardening.topology) {
        state.topology = wg.hardening.topology;
      }
      if (wg && wg.vault_verify) {
        state.vault = wg.vault_verify;
      }

      if (wg && wg.post_hardening && Array.isArray(wg.post_hardening.campaigns)) {
        for (let i = 0; i < wg.post_hardening.campaigns.length; i += 1) {
          ingestReportIntoStream(wg.post_hardening.campaigns[i]);
        }
      }

      const bScore = wg && wg.baseline ? fmtNum(wg.baseline.defense_score, 0) : '--';
      const aScore = wg && wg.post_hardening ? fmtNum(wg.post_hardening.defense_score, 0) : '--';
      const cuts = wg && wg.hardening && Array.isArray(wg.hardening.choke_point_edges)
        ? wg.hardening.choke_point_edges.length
        : 0;
      const synth = wg && Array.isArray(wg.synthesized_rules) ? wg.synthesized_rules.length : 0;

      pushStreamItem('wargame', {
        id: 'wg-' + Date.now(),
        timestamp_ms: Date.now(),
        headline: 'Purple-Team War-Game: Defense Score ' + bScore + ' -> ' + aScore + '/100',
        detail: cuts + ' choke-point cut(s) applied, +' + synth + ' Blue-Team rule(s) auto-synthesized.'
      });

      await refreshAll();
      showToast('War-Game complete: Defense Score ' + bScore + ' -> ' + aScore + '/100, ' + cuts + ' choke-point cut(s), +' + synth + ' synthesized rule(s).', 'ok');
    } catch (err) {
      showToast('War-Game failed: ' + err.message, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleHardenGraph() {
    if (state.busy) return;
    setBusy(true);
    showToast('Solving Minimum-Cut Choke-Point remediation over Digital-Twin Attack Graph...', '');
    try {
      const report = await apiRequest('/api/v1/graph/harden', {
        method: 'POST',
        body: { max_cuts: 4, apply: true }
      });
      if (report && report.topology) {
        state.topology = report.topology;
      }
      const cuts = report && Array.isArray(report.choke_point_edges) ? report.choke_point_edges : [];
      pushStreamItem('soar', {
        id: 'harden-' + Date.now(),
        timestamp_ms: Date.now(),
        action_type: 'MIN_CUT_HARDEN',
        target_edge_id: cuts.join(', '),
        reason: 'Attack paths ' + report.before_attack_paths + ' -> ' + report.after_attack_paths +
          ', reachable crown jewels ' + report.before_reachable_crown_jewels + ' -> ' + report.after_reachable_crown_jewels
      });
      await refreshAll();
      showToast('Choke-Point Hardening applied: ' + cuts.length + ' edge(s) cut; reachable crown jewels ' + report.before_reachable_crown_jewels + ' -> ' + report.after_reachable_crown_jewels + '.', 'ok');
    } catch (err) {
      showToast('Graph hardening failed: ' + err.message, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyVault() {
    if (state.busy) return;
    setBusy(true);
    try {
      const v = await apiRequest('/api/v1/vault/verify');
      state.vault = v;
      renderVault();
      const ok = Boolean(v.valid) && !v.tamper_detected;
      showToast(
        ok
          ? ('Cryptographic Vault VERIFIED: ' + v.entry_count + ' entries, root ' + shortHex(v.root_hash_hex, 20) + ', Ed25519 STH valid.')
          : ('Cryptographic Vault ALERT: ' + (v.detail || 'Tamper detected!')),
        ok ? 'ok' : 'error'
      );
    } catch (err) {
      showToast('Vault verification failed: ' + err.message, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleResetTwin() {
    if (state.busy) return;
    setBusy(true);
    try {
      await apiRequest('/api/v1/reset', { method: 'POST', body: {} });
      state.lastWargame = null;
      state.lastCampaignReport = null;
      state.selectedNodeId = null;
      renderCampaignResult(null);
      await refreshAll();
      pushStreamItem('wargame', {
        id: 'reset-' + Date.now(),
        timestamp_ms: Date.now(),
        headline: 'Digital-Twin Topology & SOAR Ledger Reset',
        detail: 'Restored baseline unhardened graph and default Blue-Team sensor rules.'
      });
      showToast('Digital Twin reset to clean baseline posture.', 'ok');
    } catch (err) {
      showToast('Reset failed: ' + err.message, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleLaunchCampaign(ev) {
    ev.preventDefault();
    if (state.busy || !dom.campaignSelect) return;
    const campaignId = dom.campaignSelect.value;
    if (!campaignId) return;
    const seedVal = parseInt((dom.campaignSeed && dom.campaignSeed.value) || '2026', 10) || 2026;

    setBusy(true);
    showToast('Emulating synthetic campaign "' + campaignId + '" (Autonomous SOAR: ' + (state.autonomousSoar ? 'ON' : 'OFF') + ')...', '');
    try {
      const report = await apiRequest('/api/v1/red/emulate', {
        method: 'POST',
        body: {
          campaign_id: campaignId,
          seed: seedVal,
          autonomous_soar: state.autonomousSoar
        }
      });
      state.lastCampaignReport = report;
      renderCampaignResult(report);
      ingestReportIntoStream(report);
      await refreshAll();
      renderKPIs(report);
      showToast(
        'Emulation "' + campaignId + '" finished: ' + report.alerts_triggered + ' alerts, ' +
        report.soar_actions_taken + ' SOAR actions, Crown Jewel ' + (report.crown_jewel_reached ? 'EXPOSED' : 'SAFE') + '.',
        report.crown_jewel_reached ? 'error' : 'ok'
      );
    } catch (err) {
      showToast('Campaign emulation failed: ' + err.message, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleRule(ruleId) {
    try {
      const updated = await apiRequest('/api/v1/rules/' + encodeURIComponent(ruleId) + '/toggle', {
        method: 'POST',
        body: {}
      });
      const ruleObj = (updated && updated.rule) ? updated.rule : updated;
      if (ruleObj && ruleObj.id) {
        for (let i = 0; i < state.rules.length; i += 1) {
          if (state.rules[i].id === ruleObj.id) {
            state.rules[i] = ruleObj;
            break;
          }
        }
      } else {
        const rResp = await apiRequest('/api/v1/rules');
        state.rules = Array.isArray(rResp && rResp.rules) ? rResp.rules : state.rules;
      }
      renderRules();
      renderMitreMatrix();
      renderKPIs();
      showToast('Detection rule ' + ruleId + ' is now ' + (ruleObj && ruleObj.enabled ? 'ENABLED' : 'DISABLED') + '.', 'ok');
    } catch (err) {
      showToast('Failed to toggle rule ' + ruleId + ': ' + err.message, 'error');
    }
  }

  /* ── Initialization ────────────────────────────────────────────────── */

  function bindDOM() {
    dom.healthPill = byId('health-pill');
    dom.healthText = byId('health-text');
    dom.vaultPill = byId('vault-pill');
    dom.vaultText = byId('vault-text');
    dom.toast = byId('command-toast');

    dom.btnWargame = byId('btn-wargame');
    dom.btnHarden = byId('btn-harden');
    dom.btnVerifyVault = byId('btn-verify-vault');
    dom.btnReset = byId('btn-reset');

    dom.kpiScore = byId('kpi-defense-score');
    dom.kpiScoreBar = byId('kpi-defense-bar');
    dom.kpiScoreSub = byId('kpi-defense-sub');
    dom.kpiDetection = byId('kpi-detection-pct');
    dom.kpiDetectionSub = byId('kpi-detection-sub');
    dom.kpiPrevention = byId('kpi-prevention-pct');
    dom.kpiPreventionSub = byId('kpi-prevention-sub');
    dom.kpiMttd = byId('kpi-mttd');
    dom.kpiMttr = byId('kpi-mttr');
    dom.kpiBlast = byId('kpi-blast-radius');
    dom.kpiJewelCard = byId('kpi-jewel-card');
    dom.kpiCrownStatus = byId('kpi-crown-status');
    dom.kpiCrownSub = byId('kpi-crown-sub');

    dom.wargameBanner = byId('wargame-banner');
    dom.wargameBadges = byId('wargame-banner-badges');
    dom.wargameDeltaGrid = byId('wargame-delta-grid');

    dom.topoNodesBadge = byId('topo-nodes-badge');
    dom.topoEdgesBadge = byId('topo-edges-badge');
    dom.topoCutsBadge = byId('topo-cuts-badge');
    dom.svgZoneLayer = byId('svg-zone-layer');
    dom.svgEdgeLayer = byId('svg-edge-layer');
    dom.svgNodeLayer = byId('svg-node-layer');
    dom.nodeInspector = byId('node-inspector');

    dom.sseIndicator = byId('sse-indicator');
    dom.streamFeed = byId('stream-feed');
    dom.countAll = byId('count-all');
    dom.countAlert = byId('count-alert');
    dom.countSoar = byId('count-soar');
    dom.countTelemetry = byId('count-telemetry');
    dom.btnClearStream = byId('btn-clear-stream');

    dom.campaignForm = byId('campaign-form');
    dom.campaignSelect = byId('campaign-select');
    dom.campaignPreview = byId('campaign-preview');
    dom.campaignSeed = byId('campaign-seed');
    dom.soarToggle = byId('soar-toggle');
    dom.soarToggleText = byId('soar-toggle-text');
    dom.btnLaunchCampaign = byId('btn-launch-campaign');
    dom.campaignResultBox = byId('campaign-result-box');

    dom.rulesTbody = byId('rules-tbody');
    dom.rulesActiveBadge = byId('rules-active-badge');
    dom.rulesSynthBadge = byId('rules-synth-badge');
    dom.mitreMatrix = byId('mitre-matrix');

    dom.vaultPanelStatus = byId('vault-panel-status');
    dom.vaultRoot = byId('vault-root');
    dom.vaultSig = byId('vault-sig');
    dom.vaultEntries = byId('vault-entries');
    dom.vaultProofs = byId('vault-proofs');
  }

  function bindEvents() {
    if (dom.btnWargame) dom.btnWargame.addEventListener('click', handleRunWargame);
    if (dom.btnHarden) dom.btnHarden.addEventListener('click', handleHardenGraph);
    if (dom.btnVerifyVault) dom.btnVerifyVault.addEventListener('click', handleVerifyVault);
    if (dom.vaultPill) dom.vaultPill.addEventListener('click', handleVerifyVault);
    if (dom.btnReset) dom.btnReset.addEventListener('click', handleResetTwin);

    if (dom.campaignForm) dom.campaignForm.addEventListener('submit', handleLaunchCampaign);
    if (dom.campaignSelect) dom.campaignSelect.addEventListener('change', renderCampaignPreview);

    if (dom.soarToggle) {
      dom.soarToggle.addEventListener('click', function () {
        state.autonomousSoar = !state.autonomousSoar;
        dom.soarToggle.className = 'switch-btn' + (state.autonomousSoar ? ' is-on' : '');
        dom.soarToggle.setAttribute('aria-checked', state.autonomousSoar ? 'true' : 'false');
        if (dom.soarToggleText) {
          dom.soarToggleText.textContent = state.autonomousSoar ? 'ENABLED' : 'DISABLED';
        }
      });
    }

    const filterBtns = document.querySelectorAll('.filter-btn');
    for (let i = 0; i < filterBtns.length; i += 1) {
      filterBtns[i].addEventListener('click', function (ev) {
        const target = ev.currentTarget;
        const chosen = target.getAttribute('data-filter') || 'all';
        state.activeFilter = chosen;
        for (let j = 0; j < filterBtns.length; j += 1) {
          const active = filterBtns[j] === target;
          filterBtns[j].className = 'filter-btn' + (active ? ' is-active' : '');
          filterBtns[j].setAttribute('aria-pressed', active ? 'true' : 'false');
        }
        renderStream();
      });
    }

    if (dom.btnClearStream) {
      dom.btnClearStream.addEventListener('click', function () {
        state.streamItems = [];
        state.streamSeen.clear();
        renderStream();
      });
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    bindDOM();
    bindEvents();
    refreshAll();
    connectSSE();
    window.setInterval(function () {
      apiRequest('/api/v1/health')
        .then(function (h) {
          state.health = h;
          renderHealth();
        })
        .catch(function () {
          state.health = null;
          renderHealth();
        });
    }, 12000);
  });
})();
