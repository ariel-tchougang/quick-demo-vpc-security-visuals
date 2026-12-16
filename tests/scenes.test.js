// Each scene, in its default state and with its alternatives, gives the verdict the README promises.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const S = require('../assets/scenes.js');

const kinds = (id, state) => Object.fromEntries(S.run(S.byId(id), state).results.map(r => [r.id, r.kind]));
const verdict = (id, state) => S.run(S.byId(id), state).verdict;

test('12 scenes, unique ids, every control has a default and an alternative', () => {
  assert.equal(S.SCENES.length, 12);
  assert.equal(new Set(S.SCENES.map(s => s.id)).size, 12);
  for (const sc of S.SCENES) {
    for (const c of sc.controls) assert.ok(c.values.length >= 2, `${sc.id}.${c.id}`);
    assert.ok(sc.focus.includes(sc.sel), sc.id);
    assert.ok(sc.call && sc.call.indexOf('aws ') !== -1, sc.id);
  }
});

test('the default state is the interesting case', () => {
  assert.equal(verdict('plan'), 'warn');
  for (const id of ['az', 'igw', 'nat', 'routes', 'naclProtect', 'naclStateless', 'naclOrder', 'sgExpose', 'sgChain']) assert.equal(verdict(id), 'bad', id);
  assert.equal(verdict('sgStateful'), 'ok', 'the surprise: no outbound rule, and it works');
});

test('az: per-AZ NAT fixes the internet calls, the single bastion stays down', () => {
  assert.deepEqual(kinds('az'), { order: 'ok', payment: 'broken', updates: 'broken', admin: 'broken' });
  assert.deepEqual(kinds('az', { nat: 'perAz' }), { order: 'ok', payment: 'ok', updates: 'ok', admin: 'broken' });
  assert.equal(kinds('az', { db: 'single' }).order, 'broken');
  assert.equal(verdict('az', { down: 'none' }), 'ok');
});

test('igw and nat', () => {
  assert.ok(Object.entries(kinds('igw')).every(([id, k]) => (['order', 'payment', 'updates', 'admin'].includes(id) ? k === 'broken' : k === 'stopped')));
  assert.deepEqual(kinds('nat'), { order: 'ok', payment: 'broken', updates: 'broken', 'scan-nat': 'stopped' });
  assert.equal(verdict('nat', { nat: 'perAz' }), 'ok');
});

test('routes: each mistake breaks what it should, dbToNat is caught by the ACL', () => {
  assert.equal(kinds('routes').payment, 'broken');
  assert.equal(kinds('routes').updates, 'ok');
  assert.ok(['order', 'payment', 'updates', 'admin'].every(id => kinds('routes', { mistake: 'pubNoIgw' })[id] === 'broken'));
  const db = S.run(S.byId('routes'), { mistake: 'dbToNat' }).results.find(r => r.id === 'db-out');
  assert.equal(db.blocked.ref, 'acl-db');
  assert.equal(verdict('routes', { mistake: 'none' }), 'ok');
});

test('NACL scenes: ban, stateless, order', () => {
  const ban = S.run(S.byId('naclProtect'), { ban: 'on' }).results;
  for (const id of ['scan-shop', 'scan-bastion', 'scan-nat']) assert.equal(ban.find(r => r.id === id).blocked.p.rule, 90, id);
  const db = S.run(S.byId('naclProtect'), { dbAcl: 'default' }).results.find(r => r.id === 'db-out');
  assert.equal(db.blocked.code, 'no-route', 'one wall less, not zero');
  assert.deepEqual(kinds('naclStateless'), { order: 'broken', admin: 'broken', payment: 'ok', updates: 'ok' });
  assert.deepEqual(kinds('naclStateless', { missing: 'appInEph' }), { order: 'ok', admin: 'ok', payment: 'broken', updates: 'broken' });
  assert.equal(verdict('naclStateless', { missing: 'none' }), 'ok');
  assert.equal(kinds('naclOrder')['scan-shop'], 'breach');
  assert.equal(verdict('naclOrder', { number: '90' }), 'ok');
});

test('SG scenes: expose, stateful, chain', () => {
  assert.equal(kinds('sgExpose')['scan-bastion'], 'breach');
  assert.equal(kinds('sgExpose', { ssh: 'office' })['scan-bastion'], 'stopped');
  assert.deepEqual(kinds('sgStateful', { appOut: 'none' }), { order: 'broken', 'db-out': 'stopped', payment: 'broken' });
  assert.equal(kinds('sgChain')['rogue-db'], 'breach');
  assert.equal(verdict('sgChain', { source: 'sg' }), 'ok');
});

test('castle: walls in the order the attack meets them', () => {
  const w = (id, st) => S.walls(st || {}, id);
  assert.deepEqual(w('scan-app').walls, ['privateApp', 'naclApp', 'sgApp']);
  assert.deepEqual(w('scan-bastion').walls, ['naclBan', 'sgBastion']);
  assert.deepEqual(w('scan-bastion', { ip: 'fresh' }).walls, ['sgBastion'], 'a deny list only knows yesterday');
  assert.deepEqual(w('db-out').walls, ['naclDb', 'isolatedDb']);
  assert.deepEqual(w('rogue-db').walls, ['sgChain'], 'the insider meets one wall');
  assert.equal(w('scan-nat', { ip: 'fresh' }).builtin, 'nat-unsolicited');
  assert.ok(w('rogue-db', { sgChain: false }).through);
  assert.equal(verdict('castle'), 'ok');
  assert.equal(kinds('castle', { sgChain: false })['rogue-db'], 'breach');
});
