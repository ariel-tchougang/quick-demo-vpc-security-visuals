// Every text exists in both languages, and every id or code the engine produces has a text.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const I = require('../assets/i18n.js');
const NET = require('../assets/network.js');
const S = require('../assets/scenes.js');

function walk(x, path, out) {
  if (Array.isArray(x)) x.forEach((v, i) => walk(v, `${path}[${i}]`, out));
  else if (x && typeof x === 'object') {
    if ('en' in x || 'fr' in x) out.push([path, x]);
    Object.keys(x).forEach(k => { if (k !== 'en' && k !== 'fr') walk(x[k], `${path}.${k}`, out); });
  }
}

test('every translated text has en and fr, same placeholders, balanced backticks', () => {
  const out = [];
  ['UI', 'NODE_NAMES', 'FLOWS', 'KINDS', 'LAYER_NAMES', 'CODES', 'STOP', 'NOTES', 'BANNERS', 'MENU', 'LAYERS', 'LAYERS_SHORT', 'CASTLE', 'SCENES'].forEach(k => walk(I[k], k, out));
  assert.ok(out.length > 250, String(out.length));
  for (const [path, x] of out) {
    assert.ok(typeof x.en === 'string' && x.en.trim(), `${path}.en`);
    assert.ok(typeof x.fr === 'string' && x.fr.trim(), `${path}.fr`);
    const ph = s => (s.match(/\{\w+\}/g) || []).sort().join(',');
    assert.equal(ph(x.en), ph(x.fr), `${path}: placeholders`);
    for (const s of [x.en, x.fr]) assert.equal((s.match(/`/g) || []).length % 2, 0, `${path}: backticks`);
  }
});

test('every scene, control and option has its texts', () => {
  for (const sc of S.SCENES) {
    const T = I.SCENES[sc.id];
    assert.ok(T && T.title && T.story && T.point && T.facts.length >= 2, sc.id);
    for (const c of sc.controls) {
      if (c.toggle) { assert.ok(I.LAYERS[c.id] && I.LAYERS_SHORT[c.id], c.id); continue; }
      assert.ok(T.controls[c.id], `${sc.id}.${c.id}`);
      for (const v of c.values) assert.ok(T.controls[c.id].options[v] && T.controls[c.id].options[v].how, `${sc.id}.${c.id}.${v}`);
    }
  }
});

test('every code, layer, node, flow and note the engine produces has a text', () => {
  for (const f of NET.FLOWS) assert.ok(I.FLOWS[f.id], f.id);
  for (const id of Object.keys(NET.NODES).concat(Object.keys(NET.EXTERNAL))) assert.ok(I.NODE_NAMES[id], id);
  for (const sc of S.SCENES) {
    const states = [{}].concat(...sc.controls.map(c => c.values.slice(1).map(v => ({ [c.id]: v }))));
    for (const st of states) {
      for (const r of S.run(sc, st).results) {
        assert.ok(I.KINDS[r.kind], r.kind);
        r.notes.forEach(n => assert.ok(I.NOTES[n], n));
        for (const h of r.hops) { assert.ok(I.CODES[h.code], h.code); assert.ok(I.LAYER_NAMES[h.layer], h.layer); }
        if (r.blocked) assert.ok(I.STOP[r.blocked.code], r.blocked.code);
      }
    }
  }
});
