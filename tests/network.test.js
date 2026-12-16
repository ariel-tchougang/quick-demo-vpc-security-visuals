// One test per VPC behaviour the page claims. Run with: node --test
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const NET = require('../assets/network.js');

const base = () => NET.baseConfig();
const flow = (cfg, id) => NET.runFlow(cfg, id);
const blockedAt = r => (r.blocked ? `${r.blocked.layer}:${r.blocked.ref}:${r.blocked.code}` : null);

test('the well-built network: wanted flows pass, attacks are stopped, the shop is public', () => {
  const byId = Object.fromEntries(NET.evaluate(base()).map(r => [r.id, r]));
  for (const id of ['order', 'payment', 'updates', 'admin']) assert.ok(byId[id].passed, id);
  assert.ok(byId['scan-shop'].passed, 'a public shop is reachable by anyone');
  assert.equal(blockedAt(byId['scan-bastion']), 'sg:sg-bastion:sg-in-none');
  assert.equal(blockedAt(byId['scan-app']), 'net:app-a:no-public-address');
  assert.equal(blockedAt(byId['scan-nat']), 'nat:nat-a:nat-unsolicited');
  assert.equal(blockedAt(byId['db-out']), 'nacl:acl-db:nacl-deny');
  assert.equal(blockedAt(byId['rogue-db']), 'sg:sg-db:sg-in-none');
  assert.ok(NET.evaluate(base()).every(r => r.good));
});

test('NACL: ascending order, first match wins, final * denies', () => {
  const cfg = base();
  const deny = n => Object.assign({ n, cidr: NET.BANNED_RANGE, action: 'deny' }, NET.ALL);
  cfg.nacls['acl-public'].in.push(deny(150));
  assert.deepEqual(NET.naclCheck(cfg, 'acl-public', 'in', '203.0.113.66', 443, 'tcp'), { ok: true, rule: 100 });
  cfg.nacls['acl-public'].in.push(deny(90));
  assert.deepEqual(NET.naclCheck(cfg, 'acl-public', 'in', '203.0.113.66', 443, 'tcp'), { ok: false, rule: 90 });
  assert.deepEqual(NET.naclCheck(base(), 'acl-db', 'in', '10.0.0.10', 3306, 'tcp'), { ok: false, rule: '*' });
});

test('NACL is stateless: the reply needs its own rule (ephemeral ports)', () => {
  const cfg = base();
  cfg.nacls['acl-public'].out = [
    Object.assign({ n: 100, cidr: '0.0.0.0/0', action: 'allow' }, NET.tcp(443)),
    Object.assign({ n: 110, cidr: NET.VPC_CIDR, action: 'allow' }, NET.ALL),
  ];
  const r = flow(cfg, 'order');
  assert.equal(blockedAt(r), 'nacl:acl-public:nacl-deny');
  assert.equal(r.blocked.p.dir, 'out');
  assert.equal(r.blocked.p.port, NET.EXTERNAL.client.eph);
  assert.ok(r.blocked.p.reply, 'blocked on the way back');
  assert.ok(r.hops.some(h => h.code === 'arrived'), 'the request itself arrived');
  assert.ok(flow(cfg, 'payment').passed, 'the NAT talks to port 443, its reply stays in the VPC');
});

test('security group: allow rules only, and an empty list denies', () => {
  assert.equal(NET.sgCheck(base(), 'sg-rogue', 'in', '10.0.10.10', 'app-a', 22, 'tcp').ok, false);
  assert.equal(NET.sgCheck(base(), 'sg-alb', 'in', '203.0.113.66', null, 443, 'tcp').ok, true);
});

test('security group is stateful: no outbound rule, the reply still gets out', () => {
  const cfg = base();
  cfg.sgs['sg-db'].out = [];
  const r = flow(cfg, 'order');
  assert.ok(r.passed);
  assert.ok(r.hops.some(h => h.code === 'sg-tracked' && h.ref === 'sg-db'));
  assert.equal(blockedAt(flow(cfg, 'db-out')), 'sg:sg-db:sg-out-none', 'but it cannot start a connection');
});

test('security group reference follows the role, a CIDR follows the address', () => {
  assert.ok(!flow(base(), 'rogue-db').passed);
  const cfg = base();
  cfg.sgs['sg-db'].in = [Object.assign({ peer: '10.0.10.0/23' }, NET.tcp(3306))];
  assert.ok(flow(cfg, 'rogue-db').passed, 'the forgotten VM has an IP in the range');
  assert.ok(flow(cfg, 'order').passed);
});

test('routing: longest prefix match, local route for the VPC', () => {
  assert.equal(NET.routeLookup(base(), 'rt-app-a', '10.0.20.10').target, 'local');
  assert.equal(NET.routeLookup(base(), 'rt-app-a', '192.0.2.80').target, 'nat-a');
  assert.equal(NET.routeLookup(base(), 'rt-db', '192.0.2.80'), null);
});

test('internet gateway: none attached cuts the internet both ways, not the VPC inside', () => {
  const cfg = base();
  cfg.igw = false;
  for (const id of ['order', 'payment', 'updates', 'admin', 'scan-shop']) assert.equal(blockedAt(flow(cfg, id)), 'igw:igw:igw-missing', id);
  assert.equal(blockedAt(flow(cfg, 'rogue-db')), 'sg:sg-db:sg-in-none');
});

test('a route to the IGW is not enough without a public IP', () => {
  const cfg = base();
  cfg.routes['rt-app-a'] = cfg.routes['rt-app-a'].map(r => (r.dest === '0.0.0.0/0' ? { dest: r.dest, target: 'igw' } : r));
  assert.equal(blockedAt(flow(cfg, 'payment')), 'igw:igw:no-public-ip');
});

test('no route back to the IGW: the request arrives, the reply cannot leave', () => {
  const cfg = base();
  cfg.routes['rt-public'] = cfg.routes['rt-public'].filter(r => r.dest !== '0.0.0.0/0');
  const r = flow(cfg, 'order');
  assert.equal(blockedAt(r), 'rt:rt-public:no-route');
  assert.ok(r.hops.some(h => h.code === 'arrived'));
});

test('NAT gateway: outbound only; deleted = blackhole; zonal', () => {
  assert.equal(blockedAt(flow(base(), 'scan-nat')), 'nat:nat-a:nat-unsolicited');
  let cfg = base();
  cfg.nat = { a: false, b: false };
  assert.equal(blockedAt(flow(cfg, 'payment')), 'rt:nat-a:blackhole');
  assert.ok(flow(cfg, 'order').passed, 'inbound through the ALB does not need the NAT');
  // One NAT gateway for both zones, and its zone goes down.
  cfg = base();
  cfg.nat.b = false;
  cfg.routes['rt-app-b'] = cfg.routes['rt-app-b'].map(r => (r.dest === '0.0.0.0/0' ? { dest: r.dest, target: 'nat-a' } : r));
  cfg.azUp.a = false;
  assert.equal(blockedAt(flow(cfg, 'updates')), 'nat:nat-a:nat-down');
});

test('AZ failure: ALB, app and RDS Multi-AZ keep orders flowing; single-AZ RDS does not', () => {
  const cfg = base();
  cfg.azUp.a = false;
  const r = flow(cfg, 'order');
  assert.ok(r.passed);
  assert.ok(r.notes.includes('failover'));
  assert.ok(r.hops.some(h => h.at === 'alb-b') && r.hops.some(h => h.at === 'db-b'));
  assert.ok(flow(cfg, 'payment').passed, 'per-AZ NAT: app-b goes out through nat-b');
  assert.equal(blockedAt(flow(cfg, 'admin')), 'node:bastion:az-down');
  cfg.dbMultiAz = false;
  assert.equal(blockedAt(flow(cfg, 'order')), 'node:db-a:az-down');
});

test('every hop is placed on the map', () => {
  const ats = new Set();
  const cfgs = [base(), Object.assign(base(), { igw: false }), Object.assign(base(), { azUp: { a: false, b: true } })];
  for (const cfg of cfgs) for (const r of NET.evaluate(cfg)) r.hops.forEach(h => ats.add(h.at));
  const known = new Set(Object.keys(NET.NODES).concat(Object.keys(NET.EXTERNAL), ['igw', 'router'], Object.keys(NET.SUBNETS).map(s => 'acl:' + s)));
  for (const at of ats) assert.ok(known.has(at), at);
});
