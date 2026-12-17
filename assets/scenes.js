/* The 12 scenes: their controls, how each control changes the network, and the verdicts.
   No DOM. Works in the browser (window.SCENES) and in Node (module.exports).
   Every scene starts from NET.baseConfig() (a well-built network) and breaks or changes one thing.
   The default value of each control is the interesting case: press Run first. */
(function (global) {
  'use strict';

  const NET = global.NET || require('./network.js');
  const { tcp, ALL, VPC_CIDR, BANNED_RANGE, FRESH_SCANNER_IP, EXTERNAL } = NET;
  const rule = (n, cidr, action, ports) => Object.assign({ n, cidr, action }, ports);
  const sgRule = (peer, ports) => Object.assign({ peer }, ports);
  const setRoute = (cfg, rt, dest, target) => {
    cfg.routes[rt] = cfg.routes[rt].filter(r => r.dest !== dest);
    if (target) cfg.routes[rt].push({ dest, target });
  };
  const banRule = n => rule(n, BANNED_RANGE, 'deny', ALL);

  const ALL_FLOWS = NET.FLOWS.map(f => f.id);

  // Castle: the layers, in the order an attacker meets them.
  const LAYERS = ['naclBan', 'sgBastion', 'privateApp', 'naclApp', 'sgApp', 'isolatedDb', 'naclDb', 'sgChain'];

  const SCENES = [
    {
      id: 'plan', min: 2, star: false,
      controls: [],
      apply() {},
      focus: ALL_FLOWS,
      tables: ['rt-public', 'rt-app-a', 'rt-db'],
      sel: 'order',
      call: 'aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0123456789abcdef0 \\\n  --query "RouteTables[].{Id:RouteTableId,Routes:Routes[].[DestinationCidrBlock,GatewayId,NatGatewayId]}"',
    },
    {
      id: 'az', min: 4, star: true,
      controls: [
        { id: 'down', values: ['a', 'none'] },
        { id: 'nat', values: ['single', 'perAz'] },
        { id: 'db', values: ['multi', 'single'] },
      ],
      apply(cfg, s) {
        if (s.down === 'a') cfg.azUp.a = false;
        if (s.nat === 'single') { cfg.nat.b = false; setRoute(cfg, 'rt-app-b', '0.0.0.0/0', 'nat-a'); }
        if (s.db === 'single') cfg.dbMultiAz = false;
      },
      focus: ['order', 'payment', 'updates', 'admin'],
      tables: ['rt-app-a', 'rt-app-b'],
      sel: 'updates',
      call: '# One NAT gateway per AZ, and each private route table points to the NAT of its own AZ\naws ec2 create-nat-gateway --subnet-id subnet-pub-b --allocation-id eipalloc-0123456789abcdef0\naws ec2 replace-route --route-table-id rtb-app-b --destination-cidr-block 0.0.0.0/0 \\\n  --nat-gateway-id nat-0b0b0b0b0b0b0b0b0',
    },
    {
      id: 'igw', min: 2, star: false,
      controls: [{ id: 'igw', values: ['detached', 'attached'] }],
      apply(cfg, s) { if (s.igw === 'detached') cfg.igw = false; },
      focus: ALL_FLOWS,
      tables: ['rt-public'],
      sel: 'order',
      call: 'aws ec2 attach-internet-gateway --internet-gateway-id igw-0123456789abcdef0 \\\n  --vpc-id vpc-0123456789abcdef0',
    },
    {
      id: 'nat', min: 3, star: false,
      controls: [{ id: 'nat', values: ['none', 'perAz'] }],
      apply(cfg, s) { if (s.nat === 'none') { cfg.nat.a = false; cfg.nat.b = false; } },
      focus: ['order', 'payment', 'updates', 'scan-nat'],
      tables: ['rt-app-a', 'rt-app-b'],
      sel: 'payment',
      call: 'aws ec2 create-nat-gateway --subnet-id subnet-pub-a --allocation-id eipalloc-0123456789abcdef0\naws ec2 create-route --route-table-id rtb-app-a --destination-cidr-block 0.0.0.0/0 \\\n  --nat-gateway-id nat-0a0a0a0a0a0a0a0a0',
    },
    {
      id: 'routes', min: 4, star: false,
      controls: [{ id: 'mistake', values: ['appToIgw', 'pubNoIgw', 'dbToNat', 'none'] }],
      apply(cfg, s) {
        if (s.mistake === 'appToIgw') setRoute(cfg, 'rt-app-a', '0.0.0.0/0', 'igw');
        if (s.mistake === 'pubNoIgw') setRoute(cfg, 'rt-public', '0.0.0.0/0', null);
        if (s.mistake === 'dbToNat') setRoute(cfg, 'rt-db', '0.0.0.0/0', 'nat-a');
      },
      focus: ['order', 'payment', 'updates', 'admin', 'db-out'],
      tables: ['rt-public', 'rt-app-a', 'rt-db'],
      sel: 'payment',
      call: 'aws ec2 describe-route-tables --route-table-ids rtb-app-a \\\n  --query "RouteTables[].Routes[].[DestinationCidrBlock,GatewayId,NatGatewayId,State]" --output table',
    },
    {
      id: 'naclProtect', min: 3, star: false,
      want: () => ({ 'scan-shop': false }),
      controls: [
        { id: 'ban', values: ['off', 'on'] },
        { id: 'dbAcl', values: ['custom', 'default'] },
      ],
      apply(cfg, s) {
        if (s.ban === 'on') cfg.nacls['acl-public'].in.push(banRule(90));
        if (s.dbAcl === 'default') {
          cfg.nacls['acl-db'] = { in: [rule(100, '0.0.0.0/0', 'allow', ALL)], out: [rule(100, '0.0.0.0/0', 'allow', ALL)] };
        }
      },
      focus: ['order', 'scan-shop', 'scan-bastion', 'scan-nat', 'db-out', 'rogue-db'],
      tables: ['acl-public', 'acl-db'],
      sel: 'scan-shop',
      call: 'aws ec2 create-network-acl-entry --network-acl-id acl-public --ingress \\\n  --rule-number 90 --protocol -1 --cidr-block 203.0.113.0/24 --rule-action deny',
    },
    {
      id: 'naclStateless', min: 4, star: true,
      controls: [{ id: 'missing', values: ['pubOutEph', 'appInEph', 'none'] }],
      apply(cfg, s) {
        if (s.missing === 'pubOutEph') {
          // "Outbound: HTTPS only, and everything inside the VPC": looks tidy, forgets the replies.
          cfg.nacls['acl-public'].out = [rule(100, '0.0.0.0/0', 'allow', tcp(443)), rule(110, VPC_CIDR, 'allow', ALL)];
        }
        if (s.missing === 'appInEph') {
          cfg.nacls['acl-app'].in = cfg.nacls['acl-app'].in.filter(r => r.n !== 110);
        }
      },
      focus: ['order', 'admin', 'payment', 'updates'],
      tables: ['acl-public', 'acl-app'],
      sel: 'order',
      call: 'aws ec2 create-network-acl-entry --network-acl-id acl-public --egress \\\n  --rule-number 120 --protocol tcp --port-range From=1024,To=65535 \\\n  --cidr-block 0.0.0.0/0 --rule-action allow',
    },
    {
      id: 'naclOrder', min: 3, star: true,
      want: () => ({ 'scan-shop': false }),
      controls: [{ id: 'number', values: ['150', '90'] }],
      apply(cfg, s) { cfg.nacls['acl-public'].in.push(banRule(Number(s.number))); },
      focus: ['order', 'admin', 'scan-shop', 'scan-bastion'],
      tables: ['acl-public'],
      sel: 'scan-shop',
      call: 'aws ec2 create-network-acl-entry --network-acl-id acl-public --ingress \\\n  --rule-number 90 --protocol -1 --cidr-block 203.0.113.0/24 --rule-action deny',
    },
    {
      id: 'sgExpose', min: 3, star: false,
      controls: [{ id: 'ssh', values: ['anywhere', 'office'] }],
      apply(cfg, s) { if (s.ssh === 'anywhere') cfg.sgs['sg-bastion'].in = [sgRule('0.0.0.0/0', tcp(22))]; },
      focus: ['admin', 'scan-bastion', 'scan-shop'],
      tables: ['sg-bastion', 'acl-public'],
      sel: 'scan-bastion',
      call: 'aws ec2 revoke-security-group-ingress --group-id sg-bastion --protocol tcp --port 22 --cidr 0.0.0.0/0\naws ec2 authorize-security-group-ingress --group-id sg-bastion --protocol tcp --port 22 --cidr 192.0.2.10/32',
    },
    {
      id: 'sgStateful', min: 3, star: false,
      controls: [
        { id: 'dbOut', values: ['none', 'all'] },
        { id: 'appOut', values: ['all', 'none'] },
      ],
      apply(cfg, s) {
        if (s.dbOut === 'none') cfg.sgs['sg-db'].out = [];
        if (s.appOut === 'none') cfg.sgs['sg-app'].out = [];
      },
      focus: ['order', 'db-out', 'payment'],
      tables: ['sg-db', 'sg-app'],
      sel: 'order',
      call: '# Remove the default "all traffic" outbound rule of the database security group\naws ec2 revoke-security-group-egress --group-id sg-db --protocol -1 --cidr 0.0.0.0/0',
    },
    {
      id: 'sgChain', min: 3, star: true,
      controls: [{ id: 'source', values: ['cidr', 'sg'] }],
      apply(cfg, s) { if (s.source === 'cidr') cfg.sgs['sg-db'].in = [sgRule('10.0.10.0/23', tcp(3306))]; },
      focus: ['order', 'rogue-db'],
      tables: ['sg-db', 'acl-db'],
      // The rules card also shows the rest of the chain (sg-alb -> sg-app -> sg-db), unchanged.
      show: ['sg-alb', 'sg-app', 'sg-db', 'acl-db'],
      sel: 'rogue-db',
      call: s => (s.source === 'cidr'
        ? '# Source = an address range: any interface with an IP in the app subnets gets in\naws ec2 authorize-security-group-ingress --group-id sg-db \\\n  --protocol tcp --port 3306 --cidr 10.0.10.0/23'
        : '# Source = a security group: only interfaces that carry sg-app get in\naws ec2 authorize-security-group-ingress --group-id sg-db \\\n  --ip-permissions "IpProtocol=tcp,FromPort=3306,ToPort=3306,UserIdGroupPairs=[{GroupId=sg-app}]"'),
    },
    {
      id: 'castle', min: 4, star: false,
      want: s => (s.ip === 'banned' ? { 'scan-shop': false } : {}),
      controls: [{ id: 'ip', values: ['banned', 'fresh'] }].concat(LAYERS.map(id => ({ id, values: [true, false], toggle: true }))),
      apply(cfg, s) {
        cfg.scannerIp = s.ip === 'fresh' ? FRESH_SCANNER_IP : EXTERNAL.scanner.ip;
        if (s.naclBan) cfg.nacls['acl-public'].in.push(banRule(90));
        if (!s.sgBastion) cfg.sgs['sg-bastion'].in = [sgRule('0.0.0.0/0', tcp(22))];
        if (!s.privateApp) {
          cfg.appPublicIp = true;
          setRoute(cfg, 'rt-app-a', '0.0.0.0/0', 'igw');
          setRoute(cfg, 'rt-app-b', '0.0.0.0/0', 'igw');
        }
        if (!s.naclApp) cfg.nacls['acl-app'].in = [rule(100, '0.0.0.0/0', 'allow', ALL)];
        if (!s.sgApp) cfg.sgs['sg-app'].in = [sgRule('0.0.0.0/0', ALL)];
        if (!s.isolatedDb) setRoute(cfg, 'rt-db', '0.0.0.0/0', 'nat-a');
        if (!s.naclDb) cfg.nacls['acl-db'] = { in: [rule(100, '0.0.0.0/0', 'allow', ALL)], out: [rule(100, '0.0.0.0/0', 'allow', ALL)] };
        if (!s.sgChain) cfg.sgs['sg-db'].in = [sgRule(VPC_CIDR, tcp(3306))];
      },
      focus: ['order', 'scan-shop', 'scan-bastion', 'scan-app', 'scan-nat', 'db-out', 'rogue-db'],
      tables: [],
      sel: 'scan-app',
      call: '# Defense in depth: every layer is a separate API, a separate mistake to make\naws ec2 describe-network-acls   --filters Name=vpc-id,Values=vpc-0123456789abcdef0\naws ec2 describe-security-groups --filters Name=vpc-id,Values=vpc-0123456789abcdef0\naws ec2 describe-route-tables   --filters Name=vpc-id,Values=vpc-0123456789abcdef0',
    },
  ];

  const byId = id => SCENES.find(s => s.id === id);

  function defaults(scene) {
    const s = {};
    scene.controls.forEach(c => { s[c.id] = c.values[0]; });
    return s;
  }

  function configFor(scene, state) {
    const cfg = NET.baseConfig();
    scene.apply(cfg, Object.assign(defaults(scene), state || {}));
    return cfg;
  }

  /* kind: ok (wanted, passes), broken (wanted, blocked), stopped (attack blocked),
     breach (attack passes), exposed (tolerated and passes), skipped (source down). */
  function kindOf(r) {
    if (r.skipped) return 'skipped';
    if (r.wanted === true) return r.passed ? 'ok' : 'broken';
    if (r.wanted === false) return r.passed ? 'breach' : 'stopped';
    return r.passed ? 'exposed' : 'stopped';
  }

  function run(scene, state) {
    const st = Object.assign(defaults(scene), state || {});
    const cfg = configFor(scene, st);
    const want = scene.want ? scene.want(st) : {};
    const results = scene.focus.map(id => {
      const r = NET.runFlow(cfg, id);
      if (want[id] !== undefined) r.wanted = want[id];
      r.good = r.wanted === null ? true : (r.skipped ? true : r.passed === r.wanted);
      r.kind = kindOf(r);
      return r;
    });
    const count = k => results.filter(r => r.kind === k).length;
    const verdict = count('broken') || count('breach') ? 'bad' : (count('exposed') ? 'warn' : 'ok');
    return { cfg, state: st, results, verdict, counts: { ok: count('ok'), broken: count('broken'), stopped: count('stopped'), breach: count('breach'), exposed: count('exposed'), skipped: count('skipped') } };
  }

  // --- Castle: how many walls stand between an attack and its target ------------------------------

  // The castle layer that produced a blocked hop, or null when it is built in (not a toggle).
  function wallOf(h) {
    if (h.layer === 'nacl' && h.ref === 'acl-public' && h.p.rule === 90) return 'naclBan';
    if (h.layer === 'sg' && h.ref === 'sg-bastion') return 'sgBastion';
    if (h.code === 'no-public-address' || h.code === 'no-public-ip') return 'privateApp';
    if (h.layer === 'nacl' && h.ref === 'acl-app') return 'naclApp';
    if (h.layer === 'sg' && h.ref === 'sg-app') return 'sgApp';
    if (h.layer === 'rt' && h.ref === 'rt-db') return 'isolatedDb';
    if (h.layer === 'nacl' && h.ref === 'acl-db') return 'naclDb';
    if (h.layer === 'sg' && h.ref === 'sg-db') return 'sgChain';
    return null;
  }

  /* Starting from the current state, remove the wall that stops the attack, run again, and so on.
     Returns the walls still standing, in the order the attack meets them, ending with a built-in
     wall (e.g. a NAT gateway never accepts unsolicited connections) when there is one. */
  function walls(state, flowId) {
    const scene = byId('castle');
    const st = Object.assign(defaults(scene), state || {});
    const out = [];
    for (let i = 0; i <= LAYERS.length; i++) {
      const r = NET.runFlow(configFor(scene, st), flowId);
      if (r.passed) return { walls: out, builtin: null, through: true };
      const w = wallOf(r.blocked);
      if (!w || !st[w]) return { walls: out, builtin: r.blocked.code, through: false };
      out.push(w);
      st[w] = false;
    }
    return { walls: out, builtin: null, through: false };
  }

  // The real call shown for a scene: a fixed string, or one that follows the controls.
  function callOf(scene, state) {
    return typeof scene.call === 'function' ? scene.call(Object.assign(defaults(scene), state || {})) : scene.call;
  }

  const API = { SCENES, LAYERS, byId, defaults, configFor, run, walls, wallOf, kindOf, callOf };
  if (typeof module !== 'undefined' && module.exports) module.exports = API;
  else global.SCENES = API;
})(typeof window !== 'undefined' ? window : globalThis);
