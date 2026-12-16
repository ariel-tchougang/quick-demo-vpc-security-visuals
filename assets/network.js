/* The Coffee Shop network and the rules that decide every packet. No DOM.
   Works in the browser (window.NET) and in Node (module.exports).

   Model (from the Amazon VPC documentation):
   - route tables: longest prefix match; the local route covers the VPC CIDR; a route whose target
     was deleted is a blackhole;
   - network ACLs: per subnet, stateless, rules in ascending number, first match wins, final '*' denies;
     traffic inside one subnet does not cross its ACL;
   - security groups: per ENI, allow rules only, stateful (responses of a tracked connection pass);
     a rule source can be another security group;
   - internet gateway: needs a public IPv4 address on the ENI and a route to the IGW;
   - NAT gateway: zonal, in a public subnet, never accepts unsolicited inbound connections. */
(function (global) {
  'use strict';

  // --- Addresses ------------------------------------------------------------------

  const ip2n = ip => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
  function inCidr(ip, cidr) {
    const [base, bits] = cidr.split('/');
    const b = Number(bits);
    if (b === 0) return true;
    const size = Math.pow(2, 32 - b);
    return Math.floor(ip2n(ip) / size) === Math.floor(ip2n(base) / size);
  }
  const prefixLen = cidr => Number(cidr.split('/')[1]);

  const VPC_CIDR = '10.0.0.0/16';

  const SUBNETS = {
    'pub-a': { az: 'a', cidr: '10.0.0.0/24', tier: 'public' },
    'pub-b': { az: 'b', cidr: '10.0.1.0/24', tier: 'public' },
    'app-a': { az: 'a', cidr: '10.0.10.0/24', tier: 'private' },
    'app-b': { az: 'b', cidr: '10.0.11.0/24', tier: 'private' },
    'db-a': { az: 'a', cidr: '10.0.20.0/24', tier: 'isolated' },
    'db-b': { az: 'b', cidr: '10.0.21.0/24', tier: 'isolated' },
  };

  // Ephemeral (client) ports, inside the documented ranges: Windows 49152-65535, Linux 32768-61000,
  // NAT gateway and Elastic Load Balancing 1024-65535.
  const NODES = {
    'alb-a': { kind: 'alb', subnet: 'pub-a', ip: '10.0.0.10', sg: 'sg-alb', eph: 23456 },
    'alb-b': { kind: 'alb', subnet: 'pub-b', ip: '10.0.1.10', sg: 'sg-alb', eph: 23457 },
    'nat-a': { kind: 'nat', subnet: 'pub-a', ip: '10.0.0.20', sg: null, eph: 61234 },
    'nat-b': { kind: 'nat', subnet: 'pub-b', ip: '10.0.1.20', sg: null, eph: 61235 },
    bastion: { kind: 'ec2', subnet: 'pub-a', ip: '10.0.0.30', sg: 'sg-bastion', eph: 39000 },
    'app-a': { kind: 'ec2', subnet: 'app-a', ip: '10.0.10.10', sg: 'sg-app', eph: 40112 },
    'app-b': { kind: 'ec2', subnet: 'app-b', ip: '10.0.11.10', sg: 'sg-app', eph: 40113 },
    rogue: { kind: 'ec2', subnet: 'app-a', ip: '10.0.10.66', sg: 'sg-rogue', eph: 41000 },
    'db-a': { kind: 'rds', subnet: 'db-a', ip: '10.0.20.10', sg: 'sg-db', eph: 39999 },
    'db-b': { kind: 'rds', subnet: 'db-b', ip: '10.0.21.10', sg: 'sg-db', eph: 39998 },
  };
  const azOf = id => SUBNETS[NODES[id].subnet].az;

  const EXTERNAL = {
    client: { ip: '198.51.100.25', eph: 50432 },   // a customer's Windows laptop
    office: { ip: '192.0.2.10', eph: 51000 },      // the Coffee Shop's office
    scanner: { ip: '203.0.113.66', eph: 45000 },   // scans everything it can see
    payment: { ip: '192.0.2.80' },                 // the payment provider's API
    updates: { ip: '192.0.2.120' },                // the OS package mirror
  };
  const FRESH_SCANNER_IP = '198.51.100.77';
  const BANNED_RANGE = '203.0.113.0/24';

  // --- The default configuration: a well-built network -------------------------------

  const tcp = (lo, hi) => ({ proto: 'tcp', from: lo, to: hi === undefined ? lo : hi });
  const ALL = { proto: 'all', from: 0, to: 65535 };

  function baseConfig() {
    return {
      igw: true,
      azUp: { a: true, b: true },
      nat: { a: true, b: true },
      appPublicIp: false,
      dbMultiAz: true,
      scannerIp: EXTERNAL.scanner.ip,
      routes: {
        'rt-public': [{ dest: VPC_CIDR, target: 'local' }, { dest: '0.0.0.0/0', target: 'igw' }],
        'rt-app-a': [{ dest: VPC_CIDR, target: 'local' }, { dest: '0.0.0.0/0', target: 'nat-a' }],
        'rt-app-b': [{ dest: VPC_CIDR, target: 'local' }, { dest: '0.0.0.0/0', target: 'nat-b' }],
        'rt-db': [{ dest: VPC_CIDR, target: 'local' }],
      },
      subnetRt: { 'pub-a': 'rt-public', 'pub-b': 'rt-public', 'app-a': 'rt-app-a', 'app-b': 'rt-app-b', 'db-a': 'rt-db', 'db-b': 'rt-db' },
      nacls: {
        'acl-public': {
          in: [
            Object.assign({ n: 100, cidr: '0.0.0.0/0', action: 'allow' }, tcp(443)),
            Object.assign({ n: 110, cidr: '0.0.0.0/0', action: 'allow' }, tcp(22)),
            Object.assign({ n: 120, cidr: '0.0.0.0/0', action: 'allow' }, tcp(1024, 65535)),
            Object.assign({ n: 130, cidr: VPC_CIDR, action: 'allow' }, ALL),
          ],
          out: [Object.assign({ n: 100, cidr: '0.0.0.0/0', action: 'allow' }, ALL)],
        },
        'acl-app': {
          in: [
            Object.assign({ n: 100, cidr: VPC_CIDR, action: 'allow' }, ALL),
            Object.assign({ n: 110, cidr: '0.0.0.0/0', action: 'allow' }, tcp(1024, 65535)),
          ],
          out: [Object.assign({ n: 100, cidr: '0.0.0.0/0', action: 'allow' }, ALL)],
        },
        'acl-db': {
          in: [Object.assign({ n: 100, cidr: '10.0.10.0/23', action: 'allow' }, tcp(3306))],
          out: [Object.assign({ n: 100, cidr: '10.0.10.0/23', action: 'allow' }, tcp(1024, 65535))],
        },
      },
      subnetNacl: { 'pub-a': 'acl-public', 'pub-b': 'acl-public', 'app-a': 'acl-app', 'app-b': 'acl-app', 'db-a': 'acl-db', 'db-b': 'acl-db' },
      // Security group rules: src/dst is a CIDR or another security group id.
      sgs: {
        'sg-alb': { in: [Object.assign({ peer: '0.0.0.0/0' }, tcp(443))], out: [Object.assign({ peer: '0.0.0.0/0' }, ALL)] },
        'sg-bastion': { in: [Object.assign({ peer: '192.0.2.10/32' }, tcp(22))], out: [Object.assign({ peer: '0.0.0.0/0' }, ALL)] },
        'sg-app': { in: [Object.assign({ peer: 'sg-alb' }, tcp(8080))], out: [Object.assign({ peer: '0.0.0.0/0' }, ALL)] },
        'sg-db': { in: [Object.assign({ peer: 'sg-app' }, tcp(3306))], out: [Object.assign({ peer: '0.0.0.0/0' }, ALL)] },
        'sg-rogue': { in: [], out: [Object.assign({ peer: '0.0.0.0/0' }, ALL)] },
      },
    };
  }

  const clone = x => JSON.parse(JSON.stringify(x));

  // --- Rule evaluation ------------------------------------------------------------------

  const portMatch = (r, port, proto) => r.proto === 'all' || (r.proto === proto && port >= r.from && port <= r.to);

  // NACL: ascending rule number, first match wins, '*' denies the rest.
  function naclCheck(cfg, aclId, dir, peerIp, port, proto) {
    const rules = cfg.nacls[aclId][dir].slice().sort((x, y) => x.n - y.n);
    for (const r of rules) {
      if (inCidr(peerIp, r.cidr) && portMatch(r, port, proto)) return { ok: r.action === 'allow', rule: r.n };
    }
    return { ok: false, rule: '*' };
  }

  // Security group: any allow rule that matches is enough; no deny rules exist.
  function sgCheck(cfg, sgId, dir, peerIp, peerNode, port, proto) {
    const rules = cfg.sgs[sgId][dir];
    for (let i = 0; i < rules.length; i++) {
      const r = rules[i];
      const peerOk = r.peer.indexOf('sg-') === 0
        ? !!(peerNode && NODES[peerNode] && NODES[peerNode].sg === r.peer)
        : inCidr(peerIp, r.peer);
      if (peerOk && portMatch(r, port, proto)) return { ok: true, rule: i };
    }
    return { ok: false, rule: null };
  }

  // Longest prefix match. Returns { target, dest } or null.
  function routeLookup(cfg, rtId, ip) {
    let best = null;
    cfg.routes[rtId].forEach(r => {
      if (inCidr(ip, r.dest) && (!best || prefixLen(r.dest) > prefixLen(best.dest))) best = r;
    });
    return best;
  }

  const nodeUp = (cfg, id) => cfg.azUp[azOf(id)] && (NODES[id].kind !== 'nat' || cfg.nat[azOf(id)]);
  const hasPublicIp = (cfg, id) => {
    const k = NODES[id].kind;
    if (k === 'alb' || k === 'nat' || id === 'bastion') return true;
    if (id === 'app-a' || id === 'app-b') return !!cfg.appPublicIp;
    return false;
  };
  const extIp = (cfg, ext) => (ext === 'scanner' ? cfg.scannerIp : EXTERNAL[ext].ip);

  // --- Connections ------------------------------------------------------------------------
  // A hop: { layer, ref, at, ok, code, p }. 'at' is a map position key for the animation.

  function Trace() {
    const hops = [];
    let blocked = false;
    return {
      hops,
      get blocked() { return blocked; },
      add(h) { if (blocked) return false; hops.push(h); if (!h.ok) blocked = true; return h.ok; },
    };
  }

  function natCheck(cfg, t, natId) {
    if (!cfg.nat[azOf(natId)]) return t.add({ layer: 'rt', ref: natId, at: 'router', ok: false, code: 'blackhole', p: { target: natId } });
    if (!cfg.azUp[azOf(natId)]) return t.add({ layer: 'nat', ref: natId, at: natId, ok: false, code: 'nat-down', p: { nat: natId, az: azOf(natId) } });
    return true;
  }

  /* Request from an internal node to an internal node or an external host, then the response.
     Every check is real: SG egress, NACL out, route, (NAT path), NACL in, SG ingress;
     the response crosses the NACLs again (stateless) but not the security groups (stateful). */
  function fromNode(cfg, t, srcId, dst, port) {
    const src = NODES[srcId];
    const proto = 'tcp';
    if (!nodeUp(cfg, srcId)) return t.add({ layer: 'node', ref: srcId, at: srcId, ok: false, code: 'az-down', p: { node: srcId, az: azOf(srcId) } });
    const dstIp = dst.node ? NODES[dst.node].ip : extIp(cfg, dst.ext);
    const dstNode = dst.node || null;
    if (src.sg) {
      const s = sgCheck(cfg, src.sg, 'out', dstIp, dstNode, port, proto);
      if (!t.add({ layer: 'sg', ref: src.sg, at: srcId, ok: s.ok, code: s.ok ? 'sg-out-allow' : 'sg-out-none', p: { sg: src.sg, rule: s.rule, dir: 'out' } })) return false;
    }
    const srcAcl = cfg.subnetNacl[src.subnet];
    const sameSubnet = dstNode && NODES[dstNode].subnet === src.subnet;
    if (!sameSubnet) {
      const a = naclCheck(cfg, srcAcl, 'out', dstIp, port, proto);
      if (!t.add({ layer: 'nacl', ref: srcAcl, at: 'acl:' + src.subnet, ok: a.ok, code: a.ok ? 'nacl-allow' : 'nacl-deny', p: { acl: srcAcl, dir: 'out', rule: a.rule, port } })) return false;
    }
    const rtId = cfg.subnetRt[src.subnet];
    const route = routeLookup(cfg, rtId, dstIp);
    if (!route) return t.add({ layer: 'rt', ref: rtId, at: 'router', ok: false, code: 'no-route', p: { rt: rtId, dest: dstIp } });

    if (route.target === 'local') {
      t.add({ layer: 'rt', ref: rtId, at: 'router', ok: true, code: 'route', p: { rt: rtId, dest: route.dest, target: 'local' } });
      const d = NODES[dstNode];
      const dAcl = cfg.subnetNacl[d.subnet];
      if (!sameSubnet) {
        const a = naclCheck(cfg, dAcl, 'in', src.ip, port, proto);
        if (!t.add({ layer: 'nacl', ref: dAcl, at: 'acl:' + d.subnet, ok: a.ok, code: a.ok ? 'nacl-allow' : 'nacl-deny', p: { acl: dAcl, dir: 'in', rule: a.rule, port } })) return false;
      }
      if (!nodeUp(cfg, dstNode)) return t.add({ layer: 'node', ref: dstNode, at: dstNode, ok: false, code: 'az-down', p: { node: dstNode, az: azOf(dstNode) } });
      if (d.sg) {
        const s = sgCheck(cfg, d.sg, 'in', src.ip, srcId, port, proto);
        if (!t.add({ layer: 'sg', ref: d.sg, at: dstNode, ok: s.ok, code: s.ok ? 'sg-in-allow' : 'sg-in-none', p: { sg: d.sg, rule: s.rule, dir: 'in' } })) return false;
      }
      t.add({ layer: 'node', ref: dstNode, at: dstNode, ok: true, code: 'arrived', p: { node: dstNode, port } });
      // Response: NACLs again (stateless), security groups let it through (tracked connection).
      if (d.sg) t.add({ layer: 'sg', ref: d.sg, at: dstNode, ok: true, code: 'sg-tracked', p: { sg: d.sg } });
      if (!sameSubnet) {
        const a1 = naclCheck(cfg, dAcl, 'out', src.ip, src.eph, proto);
        if (!t.add({ layer: 'nacl', ref: dAcl, at: 'acl:' + d.subnet, ok: a1.ok, code: a1.ok ? 'nacl-allow' : 'nacl-deny', p: { acl: dAcl, dir: 'out', rule: a1.rule, port: src.eph, reply: true } })) return false;
        const a2 = naclCheck(cfg, srcAcl, 'in', d.ip, src.eph, proto);
        if (!t.add({ layer: 'nacl', ref: srcAcl, at: 'acl:' + src.subnet, ok: a2.ok, code: a2.ok ? 'nacl-allow' : 'nacl-deny', p: { acl: srcAcl, dir: 'in', rule: a2.rule, port: src.eph, reply: true } })) return false;
      }
      if (src.sg) t.add({ layer: 'sg', ref: src.sg, at: srcId, ok: true, code: 'sg-tracked', p: { sg: src.sg } });
      return t.add({ layer: 'node', ref: srcId, at: srcId, ok: true, code: 'replied', p: { node: srcId } });
    }

    // To the internet: straight through the IGW, or through a NAT gateway.
    if (route.target === 'igw') {
      t.add({ layer: 'rt', ref: rtId, at: 'router', ok: true, code: 'route', p: { rt: rtId, dest: route.dest, target: 'igw' } });
      if (!cfg.igw) return t.add({ layer: 'igw', ref: 'igw', at: 'igw', ok: false, code: 'igw-missing', p: {} });
      if (!hasPublicIp(cfg, srcId)) return t.add({ layer: 'igw', ref: 'igw', at: 'igw', ok: false, code: 'no-public-ip', p: { node: srcId } });
      t.add({ layer: 'igw', ref: 'igw', at: 'igw', ok: true, code: 'igw-ok', p: {} });
      t.add({ layer: 'net', ref: dst.ext, at: dst.ext, ok: true, code: 'arrived-ext', p: { ext: dst.ext, port } });
      // Response back through the IGW into the subnet.
      t.add({ layer: 'igw', ref: 'igw', at: 'igw', ok: true, code: 'igw-ok', p: { reply: true } });
      const a = naclCheck(cfg, srcAcl, 'in', dstIp, src.eph, proto);
      if (!t.add({ layer: 'nacl', ref: srcAcl, at: 'acl:' + src.subnet, ok: a.ok, code: a.ok ? 'nacl-allow' : 'nacl-deny', p: { acl: srcAcl, dir: 'in', rule: a.rule, port: src.eph, reply: true } })) return false;
      if (src.sg) t.add({ layer: 'sg', ref: src.sg, at: srcId, ok: true, code: 'sg-tracked', p: { sg: src.sg } });
      return t.add({ layer: 'node', ref: srcId, at: srcId, ok: true, code: 'replied', p: { node: srcId } });
    }

    // NAT gateway in a public subnet.
    const natId = route.target;
    t.add({ layer: 'rt', ref: rtId, at: 'router', ok: true, code: 'route', p: { rt: rtId, dest: route.dest, target: natId } });
    if (!natCheck(cfg, t, natId)) return false;
    const nat = NODES[natId];
    const natAcl = cfg.subnetNacl[nat.subnet];
    let a = naclCheck(cfg, natAcl, 'in', src.ip, port, proto);
    if (!t.add({ layer: 'nacl', ref: natAcl, at: 'acl:' + nat.subnet, ok: a.ok, code: a.ok ? 'nacl-allow' : 'nacl-deny', p: { acl: natAcl, dir: 'in', rule: a.rule, port } })) return false;
    t.add({ layer: 'nat', ref: natId, at: natId, ok: true, code: 'nat-ok', p: { nat: natId } });
    a = naclCheck(cfg, natAcl, 'out', dstIp, port, proto);
    if (!t.add({ layer: 'nacl', ref: natAcl, at: 'acl:' + nat.subnet, ok: a.ok, code: a.ok ? 'nacl-allow' : 'nacl-deny', p: { acl: natAcl, dir: 'out', rule: a.rule, port } })) return false;
    const natRt = cfg.subnetRt[nat.subnet];
    const r2 = routeLookup(cfg, natRt, dstIp);
    if (!r2 || r2.target !== 'igw') return t.add({ layer: 'rt', ref: natRt, at: 'router', ok: false, code: 'no-route', p: { rt: natRt, dest: dstIp } });
    t.add({ layer: 'rt', ref: natRt, at: 'router', ok: true, code: 'route', p: { rt: natRt, dest: r2.dest, target: 'igw' } });
    if (!cfg.igw) return t.add({ layer: 'igw', ref: 'igw', at: 'igw', ok: false, code: 'igw-missing', p: {} });
    t.add({ layer: 'igw', ref: 'igw', at: 'igw', ok: true, code: 'igw-ok', p: {} });
    t.add({ layer: 'net', ref: dst.ext, at: dst.ext, ok: true, code: 'arrived-ext', p: { ext: dst.ext, port } });
    // Response: internet -> NAT (its own ephemeral port) -> the instance (its ephemeral port).
    t.add({ layer: 'igw', ref: 'igw', at: 'igw', ok: true, code: 'igw-ok', p: { reply: true } });
    a = naclCheck(cfg, natAcl, 'in', dstIp, nat.eph, proto);
    if (!t.add({ layer: 'nacl', ref: natAcl, at: 'acl:' + nat.subnet, ok: a.ok, code: a.ok ? 'nacl-allow' : 'nacl-deny', p: { acl: natAcl, dir: 'in', rule: a.rule, port: nat.eph, reply: true } })) return false;
    t.add({ layer: 'nat', ref: natId, at: natId, ok: true, code: 'nat-back', p: { nat: natId } });
    a = naclCheck(cfg, natAcl, 'out', src.ip, src.eph, proto);
    if (!t.add({ layer: 'nacl', ref: natAcl, at: 'acl:' + nat.subnet, ok: a.ok, code: a.ok ? 'nacl-allow' : 'nacl-deny', p: { acl: natAcl, dir: 'out', rule: a.rule, port: src.eph, reply: true } })) return false;
    a = naclCheck(cfg, srcAcl, 'in', dstIp, src.eph, proto);
    if (!t.add({ layer: 'nacl', ref: srcAcl, at: 'acl:' + src.subnet, ok: a.ok, code: a.ok ? 'nacl-allow' : 'nacl-deny', p: { acl: srcAcl, dir: 'in', rule: a.rule, port: src.eph, reply: true } })) return false;
    if (src.sg) t.add({ layer: 'sg', ref: src.sg, at: srcId, ok: true, code: 'sg-tracked', p: { sg: src.sg } });
    return t.add({ layer: 'node', ref: srcId, at: srcId, ok: true, code: 'replied', p: { node: srcId } });
  }

  // Request from the internet to a node's public address, then the response.
  function fromInternet(cfg, t, ext, dstId, port) {
    const proto = 'tcp';
    const srcIp = extIp(cfg, ext);
    const srcEph = EXTERNAL[ext].eph;
    t.add({ layer: 'net', ref: ext, at: ext, ok: true, code: 'start-ext', p: { ext } });
    if (!hasPublicIp(cfg, dstId)) return t.add({ layer: 'net', ref: dstId, at: ext, ok: false, code: 'no-public-address', p: { node: dstId } });
    if (!cfg.igw) return t.add({ layer: 'igw', ref: 'igw', at: 'igw', ok: false, code: 'igw-missing', p: {} });
    t.add({ layer: 'igw', ref: 'igw', at: 'igw', ok: true, code: 'igw-ok', p: {} });
    const d = NODES[dstId];
    const acl = cfg.subnetNacl[d.subnet];
    let a = naclCheck(cfg, acl, 'in', srcIp, port, proto);
    if (!t.add({ layer: 'nacl', ref: acl, at: 'acl:' + d.subnet, ok: a.ok, code: a.ok ? 'nacl-allow' : 'nacl-deny', p: { acl, dir: 'in', rule: a.rule, port } })) return false;
    if (!nodeUp(cfg, dstId)) return t.add({ layer: 'node', ref: dstId, at: dstId, ok: false, code: d.kind === 'nat' && !cfg.nat[azOf(dstId)] ? 'nat-missing' : 'az-down', p: { node: dstId, az: azOf(dstId) } });
    if (d.kind === 'nat') return t.add({ layer: 'nat', ref: dstId, at: dstId, ok: false, code: 'nat-unsolicited', p: { nat: dstId } });
    if (d.sg) {
      const s = sgCheck(cfg, d.sg, 'in', srcIp, null, port, proto);
      if (!t.add({ layer: 'sg', ref: d.sg, at: dstId, ok: s.ok, code: s.ok ? 'sg-in-allow' : 'sg-in-none', p: { sg: d.sg, rule: s.rule, dir: 'in' } })) return false;
    }
    t.add({ layer: 'node', ref: dstId, at: dstId, ok: true, code: 'arrived', p: { node: dstId, port } });
    if (d.sg) t.add({ layer: 'sg', ref: d.sg, at: dstId, ok: true, code: 'sg-tracked', p: { sg: d.sg } });
    a = naclCheck(cfg, acl, 'out', srcIp, srcEph, proto);
    if (!t.add({ layer: 'nacl', ref: acl, at: 'acl:' + d.subnet, ok: a.ok, code: a.ok ? 'nacl-allow' : 'nacl-deny', p: { acl, dir: 'out', rule: a.rule, port: srcEph, reply: true } })) return false;
    const rtId = cfg.subnetRt[d.subnet];
    const r = routeLookup(cfg, rtId, srcIp);
    if (!r || r.target !== 'igw') return t.add({ layer: 'rt', ref: rtId, at: 'router', ok: false, code: 'no-route', p: { rt: rtId, dest: srcIp, reply: true } });
    t.add({ layer: 'rt', ref: rtId, at: 'router', ok: true, code: 'route', p: { rt: rtId, dest: r.dest, target: 'igw', reply: true } });
    t.add({ layer: 'igw', ref: 'igw', at: 'igw', ok: true, code: 'igw-ok', p: { reply: true } });
    return t.add({ layer: 'net', ref: ext, at: ext, ok: true, code: 'replied-ext', p: { ext } });
  }

  // --- The flows of the story ---------------------------------------------------------------

  const activeDb = cfg => (cfg.azUp.a ? 'db-a' : (cfg.dbMultiAz && cfg.azUp.b ? 'db-b' : 'db-a'));

  const FLOWS = [
    { id: 'order', wanted: true },
    { id: 'payment', wanted: true },
    { id: 'updates', wanted: true },
    { id: 'admin', wanted: true },
    // The shop is public on purpose: a scanner reaching it is tolerated (wanted: null),
    // unless a scene asks to block a known bad range.
    { id: 'scan-shop', wanted: null },
    { id: 'scan-bastion', wanted: false },
    { id: 'scan-app', wanted: false },
    { id: 'scan-nat', wanted: false },
    { id: 'db-out', wanted: false },
    { id: 'rogue-db', wanted: false },
  ];

  function runFlow(cfg, id) {
    const t = Trace();
    let notes = [];
    switch (id) {
      case 'order': {
        // DNS gives the ALB nodes of the healthy zones; the ALB sends to a healthy target
        // (cross-zone load balancing is on for an ALB); the app queries the database.
        const alb = cfg.azUp.a ? 'alb-a' : (cfg.azUp.b ? 'alb-b' : 'alb-a');
        const same = 'app-' + azOf(alb);
        const other = same === 'app-a' ? 'app-b' : 'app-a';
        const app = nodeUp(cfg, same) ? same : other;
        if (app !== same) notes.push('cross-zone');
        const db = activeDb(cfg);
        if (db === 'db-b') notes.push('failover');
        // Requests first, then the responses, in the order the packets travel.
        const t1 = Trace(); fromInternet(cfg, t1, 'client', alb, 443);
        const t2 = Trace(); fromNode(cfg, t2, alb, { node: app }, 8080);
        const t3 = Trace(); fromNode(cfg, t3, app, { node: db }, 3306);
        const split = tr => {
          const i = tr.hops.findIndex(h => h.code === 'arrived' || h.code === 'arrived-ext');
          return i === -1 ? [tr.hops, []] : [tr.hops.slice(0, i + 1), tr.hops.slice(i + 1)];
        };
        const [q1, r1] = split(t1);
        const [q2, r2] = split(t2);
        const [q3, r3] = split(t3);
        for (const h of [].concat(q1, q2, q3, r3, r2, r1)) if (!t.add(h)) break;
        break;
      }
      // Any healthy app instance can make these calls: AZ a first for payments, AZ b for updates.
      case 'payment': fromNode(cfg, t, nodeUp(cfg, 'app-a') ? 'app-a' : 'app-b', { ext: 'payment' }, 443); break;
      case 'updates': fromNode(cfg, t, nodeUp(cfg, 'app-b') ? 'app-b' : 'app-a', { ext: 'updates' }, 443); break;
      case 'admin': fromInternet(cfg, t, 'office', 'bastion', 22); break;
      case 'scan-shop': fromInternet(cfg, t, 'scanner', 'alb-a', 443); break;
      case 'scan-bastion': fromInternet(cfg, t, 'scanner', 'bastion', 22); break;
      case 'scan-app': fromInternet(cfg, t, 'scanner', 'app-a', 22); break;
      case 'scan-nat': fromInternet(cfg, t, 'scanner', 'nat-a', 22); break;
      case 'db-out': fromNode(cfg, t, activeDb(cfg), { ext: 'updates' }, 443); break;
      case 'rogue-db': fromNode(cfg, t, 'rogue', { node: activeDb(cfg) }, 3306); break;
      default: throw new Error('unknown flow ' + id);
    }
    const blocked = t.hops.find(h => !h.ok) || null;
    const flow = FLOWS.find(f => f.id === id);
    const passed = !blocked;
    return {
      id, wanted: flow.wanted, passed,
      good: flow.wanted === null ? true : passed === flow.wanted,
      blocked, hops: t.hops, notes,
      // The source itself is down: nothing to judge.
      skipped: !!(blocked && blocked.code === 'az-down' && blocked === t.hops[0]),
    };
  }

  function evaluate(cfg) {
    return FLOWS.map(f => runFlow(cfg, f.id));
  }

  const NET = {
    VPC_CIDR, SUBNETS, NODES, EXTERNAL, FRESH_SCANNER_IP, BANNED_RANGE, FLOWS,
    tcp, ALL, inCidr, baseConfig, clone, naclCheck, sgCheck, routeLookup, runFlow, evaluate, activeDb, azOf, nodeUp, hasPublicIp,
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = NET;
  else global.NET = NET;
})(typeof window !== 'undefined' ? window : globalThis);
