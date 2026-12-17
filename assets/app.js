/* Rendering, the network map, packet animation, navigation, language and theme.
   Network rules in network.js, scenes in scenes.js, texts in i18n.js. */
(function () {
  'use strict';

  const I = window.I18N;
  const { tr, esc, md } = I;
  const NET = window.NET;
  const S = window.SCENES;
  const SVGNS = 'http://www.w3.org/2000/svg';

  const store = {
    get(k, d) { try { const v = localStorage.getItem('vpc-security.' + k); return v === null ? d : v; } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem('vpc-security.' + k, v); } catch (e) { /* private mode, file:// */ } },
  };

  const PAGES = ['menu'].concat(S.SCENES.map(s => s.id));
  const app = { page: 0, state: {}, ran: false, revealed: {}, sel: null, token: 0, timers: [], auto: false, autoStep: 0 };
  const root = document.getElementById('app');
  const reduced = (() => { try { return window.matchMedia('(prefers-reduced-motion: reduce)').matches; } catch (e) { return false; } })();

  const scene = () => S.SCENES[app.page - 1];
  const stateOf = sc => (app.state[sc.id] = app.state[sc.id] || S.defaults(sc));
  const result = () => S.run(scene(), stateOf(scene()));
  const nodeName = id => tr(I.NODE_NAMES[id]);
  const flowName = id => `${I.FLOWS[id].icon} ${tr(I.FLOWS[id].name)}`;

  // --- Map geometry (viewBox 1000 x 590) ----------------------------------------------------------

  const ROW = { public: 196, private: 330, isolated: 464 };
  const ROW_H = 104;
  const NY = { public: 246, private: 380, isolated: 514 };
  const COL = { a: [44, 478], b: [522, 956] };
  const POS = {
    client: [95, 42], office: [235, 42], scanner: [375, 42], payment: [655, 42], updates: [835, 42],
    igw: [500, 118], router: [500, 315],
    bastion: [130, NY.public], 'nat-a': [265, NY.public], 'alb-a': [400, NY.public],
    'alb-b': [600, NY.public], 'nat-b': [735, NY.public],
    rogue: [210, NY.private], 'app-a': [400, NY.private], 'app-b': [600, NY.private],
    'db-a': [400, NY.isolated], 'db-b': [600, NY.isolated],
    'acl:pub-a': [478, NY.public], 'acl:pub-b': [522, NY.public],
    'acl:app-a': [478, NY.private], 'acl:app-b': [522, NY.private],
    'acl:db-a': [478, NY.isolated], 'acl:db-b': [522, NY.isolated],
  };
  const ICON = { alb: '⚖️', nat: '🔀', bastion: '🗝️', app: '☕', rogue: '🕵️', rds: '🗄️' };
  const EXT_ICON = { client: '💻', office: '🏢', scanner: '🤖', payment: '💳', updates: '📦' };

  const iconOf = id => {
    const n = NET.NODES[id];
    if (id === 'bastion') return ICON.bastion;
    if (id === 'rogue') return ICON.rogue;
    if (n.kind === 'ec2') return ICON.app;
    return ICON[n.kind];
  };

  // Every table, ACL or security group a scene changes is outlined on the map.
  function focusSet(sc) {
    const f = {};
    sc.tables.forEach(t => { f[t] = true; });
    return f;
  }

  function defaultRoute(cfg, rt) {
    const r = cfg.routes[rt].find(x => x.dest === '0.0.0.0/0');
    return r ? r.target : null;
  }
  function targetDead(cfg, target) {
    if (target === 'igw') return !cfg.igw;
    if (target === 'nat-a' || target === 'nat-b') return !cfg.nat[NET.azOf(target)];
    return false;
  }

  function mapSvg(sc, res) {
    const cfg = res.cfg;
    const focus = focusSet(sc);
    const out = [];
    const T = (x, y, s, cls, extra) => `<text x="${x}" y="${y}" class="${cls || ''}" ${extra || 'text-anchor="middle"'}>${esc(s)}</text>`;

    // Internet band and external hosts.
    out.push(`<rect x="10" y="8" width="980" height="82" rx="14" class="m-inet"/>`);
    out.push(T(22, 26, tr(I.UI.map.internet), 'm-title', 'text-anchor="start"'));
    Object.keys(NET.EXTERNAL).forEach(id => {
      const [x, y] = POS[id];
      const ip = id === 'scanner' ? cfg.scannerIp : NET.EXTERNAL[id].ip;
      out.push(`<g class="m-ext">${T(x, y + 6, EXT_ICON[id], 'm-emoji')}${T(x, y + 26, nodeName(id), 'm-lbl')}${T(x, y + 39, ip, 'm-ip')}</g>`);
    });

    // VPC, spine (the VPC router), AZ columns.
    out.push(`<rect x="20" y="146" width="960" height="436" rx="14" class="m-vpc"/>`);
    out.push(T(32, 164, `VPC ${NET.VPC_CIDR}`, 'm-title', 'text-anchor="start"'));
    ['a', 'b'].forEach(az => {
      const [x0, x1] = COL[az];
      const down = !cfg.azUp[az];
      out.push(`<rect x="${x0 - 10}" y="172" width="${x1 - x0 + 20}" height="402" rx="10" class="m-az ${down ? 'down' : ''}"/>`);
      out.push(T(az === 'a' ? x0 + 4 : x1 - 4, 188, down ? '⚡ ' + tr(I.UI.map.azDown, { az }) : tr(I.UI.map.az, { az }), 'm-az-lbl' + (down ? ' bad' : ''), `text-anchor="${az === 'a' ? 'start' : 'end'}"`));
    });
    out.push(`<line x1="500" y1="${POS.igw[1] + 18}" x2="500" y2="${NY.isolated}" class="m-spine"/>`);

    // Subnets with their route chip.
    Object.keys(NET.SUBNETS).forEach(id => {
      const sn = NET.SUBNETS[id];
      const [x0, x1] = COL[sn.az];
      const y0 = ROW[sn.tier];
      const rt = cfg.subnetRt[id];
      const target = defaultRoute(cfg, rt);
      const dead = target && targetDead(cfg, target);
      const chip = target ? `0.0.0.0/0 → ${target}${dead ? ' ✖' : ''}` : tr(I.UI.map.noRoute);
      out.push(`<rect x="${x0}" y="${y0}" width="${x1 - x0}" height="${ROW_H}" rx="8" class="m-subnet t-${sn.tier}"/>`);
      const left = sn.az === 'a';
      // Subnet name on the outer side, route chip on the inner side.
      out.push(T(left ? x0 + 8 : x1 - 8, y0 + 16, `${tr(I.UI.map.tiers[sn.tier])} · ${id} · ${sn.cidr}`, 'm-sub-lbl', `text-anchor="${left ? 'start' : 'end'}"`));
      out.push(T(left ? x1 - 14 : x0 + 14, y0 + 16, `${rt}: ${chip}`, `m-rt ${focus[rt] ? 'focus' : ''} ${dead ? 'bad' : ''}`, `text-anchor="${left ? 'end' : 'start'}"`));
    });

    // IGW and router.
    const [gx, gy] = POS.igw;
    out.push(`<g class="m-igw ${cfg.igw ? '' : 'off'}"><rect x="${gx - 62}" y="${gy - 18}" width="124" height="36" rx="8"/>${T(gx, gy + 5, '🌐 IGW', 'm-lbl strong')}${cfg.igw ? '' : T(gx, gy + 32, tr(I.UI.map.igwOff), 'm-ip bad')}</g>`);
    const [rx, ry] = POS.router;
    out.push(`<g class="m-router"><circle cx="${rx}" cy="${ry}" r="11"/>${T(rx, ry + 4, 'R', 'm-r')}</g>`);

    // NACL gates on the inner edge of every subnet.
    Object.keys(NET.SUBNETS).forEach(id => {
      const [x, y] = POS['acl:' + id];
      const acl = cfg.subnetNacl[id];
      out.push(`<g class="m-gate ${focus[acl] ? 'focus' : ''}"><rect x="${x - 5}" y="${y - 22}" width="10" height="44" rx="3"/><title>${esc(acl)}</title></g>`);
    });

    // Nodes, with their security group ring.
    Object.keys(NET.NODES).forEach(id => {
      const n = NET.NODES[id];
      const [x, y] = POS[id];
      const gone = n.kind === 'nat' && !cfg.nat[NET.azOf(id)];
      const down = !cfg.azUp[NET.azOf(id)] || gone;
      const standby = id === 'db-b' && cfg.dbMultiAz === false;
      const ring = n.sg ? `<circle cx="${x}" cy="${y}" r="25" class="m-sg ${focus[n.sg] ? 'focus' : ''}"/>` : '';
      const pub = n.kind === 'ec2' && id !== 'bastion' && NET.hasPublicIp(cfg, id);
      const sub = gone ? tr(I.UI.map.deleted) : (n.sg || '') + (pub ? ' · ' + tr(I.UI.map.publicIp) : '');
      out.push(`<g class="m-node ${down ? 'down' : ''} ${standby ? 'ghost' : ''}">${ring}<circle cx="${x}" cy="${y}" r="19" class="m-dot"/>${T(x, y + 7, iconOf(id), 'm-emoji sm')}
        ${T(x, y + 37, `${nodeName(id)} ${n.ip.split('.').slice(2).join('.')}`, 'm-lbl')}${T(x, y + 49, sub, 'm-ip' + (gone ? ' bad' : ''))}${gone ? T(x, y + 7, '✖', 'm-x') : ''}</g>`);
    });

    // After a run: the selected flow's path, and a cross where each flow stopped.
    if (app.ran === true) {
      const r = res.results.find(x => x.id === app.sel);
      if (r) out.push(pathSvg(r));
      res.results.forEach((x, k) => {
        if (!x.blocked) return;
        const p = POS[x.blocked.at];
        if (!p) return;
        const dx = ((k % 3) - 1) * 9;
        out.push(`<g class="m-stop ${x.id === app.sel ? 'sel' : ''}">${T(p[0] + dx, p[1] - 26, '✖', 'm-x')}<title>${esc(tr(I.FLOWS[x.id].name))}</title></g>`);
      });
    }
    out.push('<g id="pkts"></g>');
    return `<svg class="map" viewBox="0 0 1000 590" role="img" aria-label="${esc(tr(I.UI.title))}">${out.join('')}</svg>`;
  }

  // Points the packet visits, without repeating a position; rep = reply part.
  function pathPoints(r) {
    let split = Infinity;
    r.hops.forEach((h, i) => { if (h.code === 'arrived' || h.code === 'arrived-ext') split = i + 1; });
    const pts = [];
    r.hops.forEach((h, i) => {
      const p = POS[h.at];
      if (!p) return;
      const last = pts[pts.length - 1];
      if (last && last.x === p[0] && last.y === p[1]) return;
      pts.push({ x: p[0], y: p[1], rep: i >= split });
    });
    return pts;
  }

  function pathSvg(r) {
    const pts = pathPoints(r);
    if (pts.length < 2) return '';
    const segs = [];
    for (let i = 1; i < pts.length; i++) {
      segs.push(`<line x1="${pts[i - 1].x}" y1="${pts[i - 1].y}" x2="${pts[i].x}" y2="${pts[i].y}" class="m-path ${pts[i].rep ? 'rep' : (r.wanted === false ? 'atk' : 'req')}"/>`);
    }
    return `<g class="m-paths">${segs.join('')}</g>`;
  }

  // --- Header / footer --------------------------------------------------------------------------

  function header() {
    const dark = document.documentElement.dataset.theme === 'dark';
    const pills = S.SCENES.map((s, i) => `<button type="button" class="pill" data-page="${i + 1}" aria-current="${app.page === i + 1}" title="${esc(tr(I.SCENES[s.id].title))}">${i + 1}${s.star ? '<span class="star">⭐</span>' : ''}</button>`).join('');
    return `<header class="top">
      <div class="brand"><span class="logo" aria-hidden="true">🏰</span>
        <div><div class="brand-title">${tr(I.UI.title)}</div><div class="brand-sub">${tr(I.UI.subtitle)}</div></div></div>
      <nav class="pills" aria-label="scenes"><button type="button" class="pill menu" data-page="0" aria-current="${app.page === 0}">☰ ${tr(I.UI.menu)}</button>${pills}</nav>
      <div class="tools">
        <div class="seg" role="group" aria-label="${tr(I.UI.language)}">
          <button type="button" data-lang="en" aria-pressed="${I.L.lang === 'en'}">EN</button>
          <button type="button" data-lang="fr" aria-pressed="${I.L.lang === 'fr'}">FR</button>
        </div>
        <button type="button" class="icon-btn" data-theme-toggle title="${tr(dark ? I.UI.themeToLight : I.UI.themeToDark)}" aria-label="${tr(dark ? I.UI.themeToLight : I.UI.themeToDark)}">${dark ? '☀️' : '🌙'}</button>
      </div>
    </header>`;
  }
  const footer = () => `<footer class="foot"><span>${tr(I.UI.disclaimer)}</span><span class="keys">${tr(I.UI.keys)}</span></footer>`;

  // --- Menu ---------------------------------------------------------------------------------------

  function pageMenu() {
    const M = I.MENU;
    const rows = S.SCENES.map((s, i) => `<tr data-page-row="${i + 1}" tabindex="0">
      <td class="c">${i + 1}</td><td><strong>${esc(tr(I.SCENES[s.id].title))}</strong> ${s.star ? '⭐' : ''}</td>
      <td class="c">${s.min}</td><td>${md(tr(I.SCENES[s.id].point))}</td></tr>`).join('');
    const flows = NET.FLOWS.map(f => `<li>${flowName(f.id)} <span class="muted">· ${esc(tr(I.FLOWS[f.id].path))}</span> ${wantBadge(f.wanted)}</li>`).join('');
    return `<main class="page menu">
      <h1>${tr(M.title)}</h1>
      <p class="lead">${md(tr(M.lead))}</p>
      <section class="card"><table class="menu-t">
        <thead><tr><th class="c">${M.cols.n}</th><th>${tr(M.cols.scene)}</th><th class="c">${M.cols.min}</th><th>${tr(M.cols.point)}</th></tr></thead>
        <tbody>${rows}</tbody></table></section>
      <div class="two">
        <section class="card"><h2>${tr(M.paths)}</h2><ul class="paths">${M.pathList.map(p => `<li>${md(tr(p))}</li>`).join('')}</ul></section>
        <section class="card"><h2>${tr(M.flows)}</h2><ul class="flows">${flows}</ul></section>
      </div>
    </main>`;
  }

  const wantBadge = w => (w === true ? `<span class="badge good">${tr(I.UI.wanted)}</span>`
    : w === false ? `<span class="badge bad">${tr(I.UI.unwanted)}</span>` : `<span class="badge">${tr(I.UI.tolerated)}</span>`);

  // --- Scene page ---------------------------------------------------------------------------------

  function controlsCard(sc) {
    if (!sc.controls.length) {
      return `<section class="card ctls"><div class="actions">${runButtons()}</div></section>`;
    }
    const T = I.SCENES[sc.id];
    const st = stateOf(sc);
    const radios = sc.controls.filter(c => !c.toggle).map(c => {
      const C = T.controls[c.id];
      const opts = c.values.map(v => `<button type="button" class="opt" data-ctl="${c.id}" data-val="${esc(v)}" aria-pressed="${String(st[c.id]) === String(v)}">${md(tr(C.options[v].label))}</button>`).join('');
      return `<div class="ctl"><div class="ctl-lbl">${md(tr(C.label))}</div><div class="opts">${opts}</div>
        <div class="how">${md(tr(C.options[st[c.id]].how))}</div></div>`;
    }).join('');
    const toggles = sc.controls.filter(c => c.toggle).map(c => `<label class="layer ${st[c.id] ? 'on' : ''}">
        <input type="checkbox" data-toggle="${c.id}" ${st[c.id] ? 'checked' : ''}><span>🧱 ${md(tr(I.LAYERS[c.id]))}</span></label>`).join('');
    return `<section class="card ctls"><h2>${tr(I.UI.controls)}</h2>${radios}
      ${toggles ? `<h2 class="sub">${tr(I.CASTLE.layersTitle)}</h2><div class="layers">${toggles}</div>` : ''}
      <div class="actions">${runButtons()}</div></section>`;
  }
  const runButtons = () => `<button type="button" class="btn primary" data-run>${tr(I.UI.run)}</button>
      <button type="button" class="btn ghost" data-reset>${tr(I.UI.reset)}</button>`;

  function stopLabel(r) {
    const b = r.blocked;
    if (!b) return r.notes.map(n => `<span class="note">${esc(tr(I.NOTES[n]))}</span>`).join(' ') || '—';
    const t = I.STOP[b.code];
    const layer = `<span class="layer-tag l-${b.layer}">${esc(tr(I.LAYER_NAMES[b.layer]))}</span>`;
    return `${layer} ${t ? md(tr(t, { ref: b.ref, rule: b.p.rule })) : esc(b.code)}`;
  }

  function resultRow(r) {
    const shown = app.revealed[r.id];
    const K = I.KINDS[r.kind];
    const res = shown ? `<span class="kind k-${r.kind}">${K.icon} ${esc(tr(K.label))}</span>` : '<span class="q">?</span>';
    return `<tr data-flow="${r.id}" class="${app.sel === r.id ? 'sel' : ''} ${shown ? 'shown k-' + r.kind : ''}" tabindex="0">
      <td><div class="fname">${flowName(r.id)}</div><div class="fpath">${esc(tr(I.FLOWS[r.id].path))} ${wantBadge(r.wanted)}</div></td>
      <td>${res}</td><td class="where">${shown ? stopLabel(r) : ''}</td></tr>`;
  }

  function banner(sc, res) {
    if (app.ran !== true) return `<div class="banner b-info">🤔 ${md(tr(I.UI.guess))}</div>`;
    const B = I.BANNERS;
    const names = k => res.results.filter(r => r.kind === k).map(r => tr(I.FLOWS[r.id].name)).join(', ');
    if (res.verdict === 'bad') {
      const parts = [];
      if (res.counts.broken) parts.push(tr(B.broken, { names: names('broken') }));
      if (res.counts.breach) parts.push(tr(B.breach, { names: names('breach') }));
      return `<div class="banner b-bad">❌ ${md(parts.join(' '))}</div>`;
    }
    if (sc.id === 'castle') {
      let thin = null;
      // The shop is public by design: the thinnest defense is looked for among the real attacks.
      res.results.filter(r => r.wanted === false && NET.FLOWS.find(f => f.id === r.id).wanted === false).forEach(r => {
        const w = S.walls(res.state, r.id);
        const n = w.walls.length + (w.builtin ? 1 : 0);
        if (!thin || n < thin.n) thin = { id: r.id, n };
      });
      if (thin) {
        const text = tr(I.CASTLE.thinnest, { flow: tr(I.FLOWS[thin.id].name), n: thin.n });
        return `<div class="banner ${thin.n > 1 ? 'b-ok' : 'b-warn'}">${thin.n > 1 ? '✅' : '⚠️'} ${md(text)}</div>`;
      }
    }
    const ok = `<div class="banner b-ok">✅ ${md(tr(B.ok, res.counts))}</div>`;
    return res.verdict === 'warn' ? ok + `<div class="banner b-warn">👁️ ${md(tr(B.exposed))}</div>` : ok;
  }

  function resultsCard(sc, res) {
    const C = I.UI.cols;
    return `<section class="card results"><h2>${tr(I.UI.results)}</h2>
      <table class="flows-t"><thead><tr><th>${tr(C.flow)}</th><th>${tr(C.result)}</th><th>${tr(C.where)}</th></tr></thead>
      <tbody>${res.results.map(resultRow).join('')}</tbody></table>
      <div class="banner-slot">${banner(sc, res)}</div></section>`;
  }

  // One line per hop of the selected flow.
  const LAYER_ICON = { sg: '🛡️', nacl: '🚧', rt: '🧭', igw: '🌐', nat: '🔀', node: '📍', net: '📍' };
  function sgRuleText(cfg, sg, dir, idx) {
    const r = cfg.sgs[sg][dir][idx];
    if (!r) return '';
    const ports = r.proto === 'all' ? tr(I.UI.allTraffic) : `${r.proto} ${r.from === r.to ? r.from : r.from + '-' + r.to}`;
    return `\`${ports} · ${r.peer}\``;
  }
  function hopText(cfg, h) {
    const p = h.p || {};
    const params = {
      ext: p.ext ? nodeName(p.ext) : '', node: p.node || '', port: p.port, rule: p.rule, acl: p.acl, sg: p.sg,
      dir: p.dir ? tr(I.UI.dir[p.dir]) : '', rt: p.rt, dest: p.dest, target: p.target, nat: p.nat, az: p.az,
    };
    if (h.code === 'sg-in-allow' || h.code === 'sg-out-allow') params.rule = sgRuleText(cfg, p.sg, p.dir, p.rule);
    return md(tr(I.CODES[h.code], params));
  }

  function traceCard(sc, res) {
    const r = res.results.find(x => x.id === app.sel);
    if (!r || app.ran !== true) {
      return `<section class="card trace"><h2>${tr(I.UI.trace, { flow: r ? flowName(r.id) : '' })}</h2><p class="note">${tr(app.ran === true ? I.UI.traceHint : I.UI.guess)}</p></section>`;
    }
    let split = Infinity;
    r.hops.forEach((h, i) => { if (h.code === 'arrived' || h.code === 'arrived-ext') split = i + 1; });
    const items = r.hops.map((h, i) => `<li class="${h.ok ? 'ok' : 'ko'} ${i >= split ? 'rep' : ''}">
      <span class="t-icon" aria-hidden="true">${LAYER_ICON[h.layer]}</span>
      <span class="t-dir">${i >= split ? '↩' : '→'}</span>
      <span class="t-text">${hopText(res.cfg, h)}</span><span class="t-mark">${h.ok ? '✔' : '✖'}</span></li>`).join('');
    return `<section class="card trace"><h2>${tr(I.UI.trace, { flow: esc(flowName(r.id)) })}</h2>
      <div class="legend"><span class="lg req">→ ${tr(I.UI.request)}</span> <span class="lg rep">↩ ${tr(I.UI.reply)}</span></div>
      <ol class="hops">${items}</ol></section>`;
  }

  // --- Rule tables, with the rules the selected flow hit -----------------------------------------

  function hitsOf(res) {
    const r = app.ran === true ? res.results.find(x => x.id === app.sel) : null;
    return r ? r.hops : [];
  }
  const portsText = r => (r.proto === 'all' ? tr(I.UI.allPorts) : (r.from === r.to ? String(r.from) : `${r.from}-${r.to}`));
  const protoText = r => (r.proto === 'all' ? tr(I.UI.allTraffic) : r.proto.toUpperCase());

  function naclTable(cfg, base, id, hops) {
    const T = I.UI.tblNacl;
    const dirs = ['in', 'out'].map(dir => {
      const baseRules = base.nacls[id][dir].map(x => JSON.stringify(x));
      const rows = cfg.nacls[id][dir].slice().sort((a, b) => a.n - b.n).map(r => {
        const hit = hops.filter(h => h.layer === 'nacl' && h.ref === id && h.p.dir === dir && h.p.rule === r.n);
        const cls = hit.length ? (hit.some(h => !h.ok) ? 'hit-bad' : 'hit-ok') : '';
        const changed = baseRules.indexOf(JSON.stringify(r)) === -1 ? ` <span class="badge warn">${tr(I.UI.changed)}</span>` : '';
        return `<tr class="${cls}"><td>${r.n}${changed}</td><td>${protoText(r)}</td><td>${portsText(r)}</td><td><code>${esc(r.cidr)}</code></td>
          <td class="${r.action === 'allow' ? 'good' : 'bad'}">${tr(I.UI[r.action])}</td></tr>`;
      });
      const star = hops.some(h => h.layer === 'nacl' && h.ref === id && h.p.dir === dir && h.p.rule === '*');
      rows.push(`<tr class="${star ? 'hit-bad' : ''} star"><td>*</td><td>${tr(I.UI.allTraffic)}</td><td>${tr(I.UI.allPorts)}</td><td><code>0.0.0.0/0</code></td><td class="bad">${tr(I.UI.deny)}</td></tr>`);
      return `<table class="rules"><caption>${tr(dir === 'in' ? I.UI.inbound : I.UI.outbound)}</caption>
        <thead><tr><th>${tr(T.rule)}</th><th>${tr(T.type)}</th><th>${tr(T.ports)}</th><th>${tr(dir === 'in' ? T.src : T.dst)}</th><th>${tr(T.action)}</th></tr></thead>
        <tbody>${rows.join('')}</tbody></table>`;
    }).join('');
    const subnets = Object.keys(cfg.subnetNacl).filter(s => cfg.subnetNacl[s] === id).join(', ');
    return `<div class="rtable"><h3>🚧 NACL <code>${id}</code> <span class="muted">(${esc(subnets)})</span></h3><div class="pair">${dirs}</div></div>`;
  }

  function sgTable(cfg, base, id, hops) {
    const T = I.UI.tblNacl;
    const dirs = ['in', 'out'].map(dir => {
      const baseRules = base.sgs[id][dir].map(x => JSON.stringify(x));
      const none = hops.some(h => h.layer === 'sg' && h.ref === id && h.p.dir === dir && !h.ok);
      const rows = cfg.sgs[id][dir].map((r, i) => {
        const hit = hops.some(h => h.layer === 'sg' && h.ref === id && h.p.dir === dir && h.ok && h.p.rule === i);
        const changed = baseRules.indexOf(JSON.stringify(r)) === -1 ? ` <span class="badge warn">${tr(I.UI.changed)}</span>` : '';
        return `<tr class="${hit ? 'hit-ok' : ''}"><td>${protoText(r)}${changed}</td><td>${portsText(r)}</td><td><code>${esc(r.peer)}</code></td></tr>`;
      });
      if (!rows.length) rows.push(`<tr class="${none ? 'hit-bad' : ''}"><td colspan="3" class="muted">${tr(I.UI.noRule)}${baseRules.length ? ` <span class="badge warn">${tr(I.UI.changed)}</span>` : ''}</td></tr>`);
      return `<table class="rules ${none ? 'nomatch' : ''}"><caption>${tr(dir === 'in' ? I.UI.inbound : I.UI.outbound)}</caption>
        <thead><tr><th>${tr(T.type)}</th><th>${tr(T.ports)}</th><th>${tr(dir === 'in' ? T.src : T.dst)}</th></tr></thead>
        <tbody>${rows.join('')}</tbody></table>`;
    }).join('');
    return `<div class="rtable"><h3>🛡️ SG <code>${id}</code></h3><div class="pair">${dirs}</div></div>`;
  }

  function rtTable(cfg, base, id, hops) {
    const T = I.UI.tblRt;
    const baseRoutes = base.routes[id].map(x => JSON.stringify(x));
    const noRoute = hops.some(h => h.layer === 'rt' && h.ref === id && h.code === 'no-route');
    const rows = cfg.routes[id].map(r => {
      const hit = hops.some(h => h.layer === 'rt' && h.p.rt === id && h.p.dest === r.dest);
      const dead = targetDead(cfg, r.target);
      const changed = baseRoutes.indexOf(JSON.stringify(r)) === -1 ? ` <span class="badge warn">${tr(I.UI.changed)}</span>` : '';
      return `<tr class="${hit ? (dead ? 'hit-bad' : 'hit-ok') : ''}"><td><code>${esc(r.dest)}</code>${changed}</td><td><code>${esc(r.target)}</code></td>
        <td class="${dead ? 'bad' : ''}">${tr(dead ? I.UI.blackhole : I.UI.active)}</td></tr>`;
    });
    const removed = base.routes[id].filter(r => !cfg.routes[id].some(x => x.dest === r.dest));
    removed.forEach(r => rows.push(`<tr class="removed ${noRoute ? 'hit-bad' : ''}"><td><s><code>${esc(r.dest)}</code></s> <span class="badge warn">${tr(I.UI.changed)}</span></td><td><s><code>${esc(r.target)}</code></s></td><td></td></tr>`));
    const subnets = Object.keys(cfg.subnetRt).filter(s => cfg.subnetRt[s] === id).join(', ');
    return `<div class="rtable"><h3>🧭 <code>${id}</code> <span class="muted">(${esc(subnets)})</span></h3>
      <table class="rules ${noRoute ? 'nomatch' : ''}"><thead><tr><th>${tr(T.dest)}</th><th>${tr(T.target)}</th><th>${tr(T.state)}</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
  }

  function rulesCard(sc, res) {
    const base = NET.baseConfig();
    const hops = hitsOf(res);
    const tables = (sc.show || sc.tables).map(id => (id.indexOf('acl-') === 0 ? naclTable(res.cfg, base, id, hops)
      : id.indexOf('sg-') === 0 ? sgTable(res.cfg, base, id, hops) : rtTable(res.cfg, base, id, hops))).join('');
    return `<section class="card rules-card"><h2>${tr(I.UI.rules)}</h2>${app.ran === true ? `<p class="note">${tr(I.UI.usedByFlow)}</p>` : ''}${tables}</section>`;
  }

  // Castle: the walls still standing between each attack and its target.
  function wallsCard(sc, res) {
    const C = I.CASTLE;
    const rows = res.results.filter(r => r.wanted !== true).map(r => {
      if (app.ran !== true) return `<tr><td>${flowName(r.id)}</td><td><span class="q">?</span></td></tr>`;
      const w = S.walls(res.state, r.id);
      const chips = w.walls.map((id, k) => `<span class="wall ${k === 0 ? 'first' : ''}">🧱 ${esc(tr(I.LAYERS_SHORT[id]))}</span>`)
        .concat(w.builtin ? [`<span class="wall builtin ${w.walls.length ? '' : 'first'}">🔒 ${esc(tr(I.LAYERS_SHORT[w.builtin] || { en: w.builtin, fr: w.builtin }))}</span>`] : []);
      const n = w.walls.length + (w.builtin ? 1 : 0);
      const tail = w.through && !n ? `<span class="bad">🔥 ${tr(C.none)}</span>` : chips.join('<span class="arrow">›</span>');
      return `<tr class="${n === 0 ? 'k-breach' : n === 1 ? 'k-thin' : ''}"><td>${flowName(r.id)}</td><td>${tail} <span class="muted">· ${tr(C.count, { n })}</span></td></tr>`;
    }).join('');
    return `<section class="card walls"><h2>${tr(C.tableTitle)}</h2>
      <table class="walls-t"><thead><tr><th>${tr(C.attack)}</th><th>${tr(C.walls)}</th></tr></thead><tbody>${rows}</tbody></table></section>`;
  }

  function pageScene() {
    const sc = scene();
    const T = I.SCENES[sc.id];
    const res = result();
    if (!app.sel || sc.focus.indexOf(app.sel) === -1) app.sel = sc.sel;
    const castle = sc.id === 'castle';
    return `<main class="page scene">
      <div class="scene-num">${app.page} / ${S.SCENES.length} · ${sc.min} ${I.UI.min}${sc.star ? ' · ⭐' : ''}</div>
      <h1>${tr(T.title)}</h1>
      <p class="lead">${md(tr(T.story))}</p>
      <div class="stage">
        <section class="card mapcard">${mapSvg(sc, res)}</section>
        <div class="side">${controlsCard(sc)}${resultsCard(sc, res)}</div>
      </div>
      <div class="two">${castle ? wallsCard(sc, res) : traceCard(sc, res)}${castle ? traceCard(sc, res) : rulesCard(sc, res)}</div>
      <section class="point"><p>${md(tr(T.point))}</p></section>
      <div class="two">
        <section class="card facts"><h2>${tr(I.UI.facts)}</h2><ul>${T.facts.map(f => `<li>${md(tr(f))}</li>`).join('')}</ul></section>
        <section class="card"><h2>${tr(I.UI.realCall)}</h2><pre class="code">${esc(S.callOf(sc, res.state))}</pre></section>
      </div>
    </main>`;
  }

  // --- Render and animation -----------------------------------------------------------------------

  function render() {
    root.innerHTML = header() + (app.page === 0 ? pageMenu() : pageScene()) + footer();
  }
  function renderKeepingFocus(selector) {
    render();
    const el = selector && root.querySelector(selector);
    if (el) el.focus();
  }

  function stop() {
    app.token += 1;
    app.timers.forEach(clearTimeout);
    app.timers = [];
  }

  function updateRow(r) {
    const el = root.querySelector(`tr[data-flow="${r.id}"]`);
    if (el) el.outerHTML = resultRow(r);
  }

  // Sends the packets of the given flows (all the scene's flows by default), then reveals the results.
  function run(done, only) {
    if (app.page === 0) return;
    stop();
    const token = app.token;
    const res = result();
    const ids = only || res.results.map(r => r.id);
    if (!only) { app.ran = 'running'; app.revealed = {}; }
    render();
    const finishAll = () => {
      if (token !== app.token) return;
      res.results.forEach(r => { app.revealed[r.id] = true; });
      app.ran = true;
      render();
      if (done) app.timers.push(setTimeout(done, 3500));
    };
    const layer = root.querySelector('#pkts');
    if (reduced || !layer || !window.requestAnimationFrame) { finishAll(); return; }

    let pending = ids.length;
    const SPEED = 0.75; // map units per ms
    ids.forEach((id, k) => {
      const r = res.results.find(x => x.id === id);
      const pts = pathPoints(r);
      const lens = [];
      let total = 0;
      for (let i = 1; i < pts.length; i++) { const l = Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y); lens.push(l); total += l; }
      const dot = document.createElementNS(SVGNS, 'circle');
      dot.setAttribute('r', '7');
      dot.setAttribute('class', 'pkt ' + (r.wanted === false ? 'atk' : 'req'));
      dot.setAttribute('cx', pts[0].x);
      dot.setAttribute('cy', pts[0].y);
      dot.style.opacity = '0';
      layer.appendChild(dot);
      const delay = k * 260;
      let t0 = null;
      let ended = false;
      const end = () => {
        if (token !== app.token || ended) return;
        ended = true;
        const last = pts[pts.length - 1];
        dot.setAttribute('cx', last.x);
        dot.setAttribute('cy', last.y);
        if (r.blocked) {
          const x = document.createElementNS(SVGNS, 'text');
          x.setAttribute('x', last.x); x.setAttribute('y', last.y - 26);
          x.setAttribute('class', 'm-x pop');
          x.textContent = '✖';
          layer.appendChild(x);
          dot.setAttribute('class', 'pkt dead');
        } else {
          dot.setAttribute('class', 'pkt done');
        }
        if (!only) { app.revealed[id] = true; updateRow(r); }
        pending -= 1;
        if (pending === 0) app.timers.push(setTimeout(only ? () => { if (token === app.token) render(); } : finishAll, 700));
      };
      const step = ts => {
        if (token !== app.token || ended) return;
        if (t0 === null) t0 = ts;
        const t = ts - t0 - delay;
        if (t < 0) { requestAnimationFrame(step); return; }
        dot.style.opacity = '1';
        let d = Math.min(total, t * SPEED);
        let i = 0;
        while (i < lens.length && d > lens[i]) { d -= lens[i]; i += 1; }
        if (i >= lens.length) { end(); return; }
        const a = pts[i];
        const b = pts[i + 1];
        const f = lens[i] ? d / lens[i] : 1;
        dot.setAttribute('cx', a.x + (b.x - a.x) * f);
        dot.setAttribute('cy', a.y + (b.y - a.y) * f);
        if (b.rep) dot.setAttribute('class', 'pkt rep');
        requestAnimationFrame(step);
      };
      // A timer ends the packet on time even when animation frames don't run (hidden tab, headless).
      app.timers.push(setTimeout(() => { dot.style.opacity = '1'; end(); }, delay + total / SPEED + 400));
      if (lens.length) requestAnimationFrame(step);
    });
  }

  function go(i) {
    stop();
    app.page = (i + PAGES.length) % PAGES.length;
    app.ran = false;
    app.revealed = {};
    app.sel = null;
    store.set('page', PAGES[app.page]);
    if (history.replaceState) history.replaceState(null, '', location.search + '#' + PAGES[app.page]);
    render();
    window.scrollTo(0, 0);
  }

  function reset() {
    stop();
    if (app.page > 0) app.state[scene().id] = S.defaults(scene());
    app.ran = false;
    app.revealed = {};
    app.sel = null;
    render();
  }

  function setControl(id, value) {
    const sc = scene();
    const c = sc.controls.find(x => x.id === id);
    if (!c) return;
    stop();
    stateOf(sc)[id] = c.toggle ? !!value : c.values.find(v => String(v) === String(value));
    app.ran = false;
    app.revealed = {};
  }

  function select(id) {
    if (app.sel === id) { if (app.ran === true) run(null, [id]); return; }
    app.sel = id;
    if (app.ran === true) run(null, [id]); else render();
  }

  // Waiting screen: every scene in its default state, then with its first control changed.
  function autoNext() {
    const k = app.autoStep % (S.SCENES.length * 2);
    app.autoStep += 1;
    const i = Math.floor(k / 2) + 1;
    if (k % 2 === 0) { go(i); reset(); run(autoNext); return; }
    const sc = scene();
    const c = sc.controls[0];
    if (!c) { autoNext(); return; }
    setControl(c.id, c.toggle ? false : c.values[1]);
    run(autoNext);
  }

  root.addEventListener('click', e => {
    const t = e.target.closest('button, tr[data-flow], tr[data-page-row]');
    if (!t) return;
    const d = t.dataset;
    if (d.flow) select(d.flow);
    else if (d.pageRow) go(Number(d.pageRow));
    else if (d.page !== undefined) go(Number(d.page));
    else if (d.lang) setLang(d.lang);
    else if (d.ctl) { setControl(d.ctl, d.val); renderKeepingFocus(`[data-ctl="${d.ctl}"][data-val="${d.val}"]`); }
    else if (t.hasAttribute('data-run')) run();
    else if (t.hasAttribute('data-reset')) reset();
    else if (t.hasAttribute('data-theme-toggle')) {
      setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
      renderKeepingFocus('[data-theme-toggle]');
    }
  });

  root.addEventListener('change', e => {
    const t = e.target;
    if (t.dataset.toggle) { setControl(t.dataset.toggle, t.checked); renderKeepingFocus(`[data-toggle="${t.dataset.toggle}"]`); }
  });

  function setLang(lang) {
    I.L.lang = lang === 'fr' ? 'fr' : 'en';
    document.documentElement.lang = I.L.lang;
    store.set('lang', I.L.lang);
    if (app.ran === 'running') app.ran = false;
    stop();
    render();
  }
  function setTheme(theme) {
    document.documentElement.dataset.theme = theme;
    store.set('theme', theme);
  }

  function digitOf(e) {
    if (/^[0-9]$/.test(e.key)) return Number(e.key);
    const m = /^(?:Digit|Numpad)([0-9])$/.exec(e.code || '');
    return m ? Number(m[1]) : null;
  }

  document.addEventListener('keydown', e => {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    const tag = (e.target.tagName || '').toLowerCase();
    if (['select', 'input', 'textarea'].indexOf(tag) !== -1) return;
    const d = digitOf(e);
    if (e.key === 'ArrowRight') { go(app.page + 1); e.preventDefault(); }
    else if (e.key === 'ArrowLeft') { go(app.page - 1); e.preventDefault(); }
    else if (e.key === 'Home') { go(0); e.preventDefault(); }
    else if (e.key === 'Enter' && tag === 'tr' && e.target.dataset.flow) { select(e.target.dataset.flow); e.preventDefault(); }
    else if (e.key === 'Enter' && tag === 'tr' && e.target.dataset.pageRow) { go(Number(e.target.dataset.pageRow)); e.preventDefault(); }
    else if (e.key === 'Enter' && tag !== 'button' && tag !== 'a') { run(); e.preventDefault(); }
    else if (e.key === 'r' || e.key === 'R') reset();
    else if (d !== null) go(d === 0 ? 10 : d);
  });

  // --- Boot ---------------------------------------------------------------------------------------

  let dark = false;
  try { dark = window.matchMedia('(prefers-color-scheme: dark)').matches; } catch (e) { /* old browser */ }
  document.documentElement.dataset.theme = store.get('theme', dark ? 'dark' : 'light');
  let lang = store.get('lang', '');
  if (!lang) lang = (navigator.language || 'en').toLowerCase().indexOf('fr') === 0 ? 'fr' : 'en';
  I.L.lang = lang === 'fr' ? 'fr' : 'en';

  // Addresses: #menu, #<scene>; ?lang=fr&theme=dark; ?run=1 (results shown, for screenshots);
  // ?set=<control>:<value>,... (scene controls); ?sel=<flow>; ?auto=1 (waiting screen, in a loop).
  const params = new URLSearchParams(location.search);
  const hash = (location.hash || '').replace(/^#/, '').split('?')[0];
  const hashParams = new URLSearchParams(location.hash.split('?')[1] || '');
  const param = k => params.get(k) || hashParams.get(k);
  const fromHash = PAGES.indexOf(hash);
  const fromStore = PAGES.indexOf(store.get('page', 'menu'));
  app.page = fromHash >= 0 ? fromHash : (fromStore >= 0 ? fromStore : 0);
  if (param('lang')) I.L.lang = param('lang') === 'fr' ? 'fr' : 'en';
  if (param('theme')) document.documentElement.dataset.theme = param('theme') === 'dark' ? 'dark' : 'light';
  document.documentElement.lang = I.L.lang;
  if (app.page > 0 && param('set')) {
    param('set').split(',').forEach(kv => {
      const [k, v] = kv.split(':');
      const c = scene().controls.find(x => x.id === k);
      if (c) setControl(k, c.toggle ? v === 'true' || v === 'on' : v);
    });
  }
  if (app.page > 0 && param('sel') && scene().focus.indexOf(param('sel')) !== -1) app.sel = param('sel');
  if (app.page > 0 && param('run')) {
    result().results.forEach(r => { app.revealed[r.id] = true; });
    app.ran = true;
  }

  window.addEventListener('hashchange', () => {
    const i = PAGES.indexOf((location.hash || '').replace(/^#/, '').split('?')[0]);
    if (i >= 0 && i !== app.page) go(i);
  });

  render();
  if (param('auto')) { app.auto = true; app.autoStep = 0; autoNext(); }
})();
