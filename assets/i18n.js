/* Every text of the page (EN/FR) and the small helpers the other files use. */
(function (global) {
  'use strict';

  const L = { lang: 'en' };

  function tr(x, params) {
    let s = (x && typeof x === 'object') ? (x[L.lang] !== undefined ? x[L.lang] : x.en) : x;
    if (s === undefined || s === null) return '';
    s = String(s);
    if (params) s = s.replace(/\{(\w+)\}/g, (m, k) => (params[k] !== undefined ? params[k] : m));
    return s;
  }

  const esc = s => String(s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  const md = s => String(s).split(/(`[^`]+`)/).map(part => (
    part.length > 1 && part[0] === '`' && part[part.length - 1] === '`'
      ? `<code>${esc(part.slice(1, -1))}</code>`
      : esc(part)
        .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
        .replace(/\*([^*\s][^*]*)\*/g, '<em>$1</em>')
  )).join('');

  const UI = {
    title: { en: "VPC security, packet by packet", fr: "La sécurité du VPC, paquet par paquet" },
    subtitle: { en: "The Coffee Shop's network in 12 scenes", fr: "Le réseau du Coffee Shop en 12 scènes" },
    language: { en: "Language", fr: "Langue" },
    themeToDark: { en: "Night mode", fr: "Mode nuit" },
    themeToLight: { en: "Day mode", fr: "Mode jour" },
    menu: { en: "Menu", fr: "Menu" },
    disclaimer: { en: "Teaching animation, no AWS call. The rules are the real VPC rules; addresses and ports are examples.", fr: "Animation pédagogique, aucun appel AWS. Les règles sont celles du VPC ; adresses et ports sont des exemples." },
    keys: { en: "← → scenes · 1-9, 0 = 10 · Enter send · R reset · Home menu", fr: "← → scènes · 1-9, 0 = 10 · Entrée envoyer · R réinitialiser · Origine menu" },
    min: "min",
    run: { en: "▶ Send the packets", fr: "▶ Envoyer les paquets" },
    reset: { en: "Reset", fr: "Réinitialiser" },
    guess: { en: "Guess first: which flows get through, and where are the others stopped? Then send the packets.", fr: "Devinez d'abord : quels flux passent, et où les autres sont-ils arrêtés ? Puis envoyez les paquets." },
    controls: { en: "What you change", fr: "Ce que vous changez" },
    results: { en: "What happens", fr: "Ce qui se passe" },
    cols: {
      flow: { en: "Flow", fr: "Flux" },
      result: { en: "Result", fr: "Résultat" },
      where: { en: "Stopped by", fr: "Arrêté par" },
    },
    wanted: { en: "must pass", fr: "doit passer" },
    unwanted: { en: "must be stopped", fr: "doit être arrêté" },
    tolerated: { en: "public on purpose", fr: "public exprès" },
    trace: { en: "Packet trace: {flow}", fr: "Trace du paquet : {flow}" },
    traceHint: { en: "Click a flow to see its trace.", fr: "Cliquez sur un flux pour voir sa trace." },
    request: { en: "request", fr: "requête" },
    reply: { en: "reply", fr: "réponse" },
    rules: { en: "The rules involved", fr: "Les règles en jeu" },
    realCall: { en: "The real call", fr: "L'appel réel" },
    facts: { en: "Good to know", fr: "Bon à savoir" },
    inbound: { en: "Inbound", fr: "Entrant" },
    outbound: { en: "Outbound", fr: "Sortant" },
    dir: { in: { en: "inbound", fr: "entrant" }, out: { en: "outbound", fr: "sortant" } },
    noRule: { en: "(no rule)", fr: "(aucune règle)" },
    changed: { en: "changed", fr: "modifié" },
    allTraffic: { en: "All", fr: "Tout" },
    allPorts: { en: "All", fr: "Toutes" },
    allow: { en: "ALLOW", fr: "AUTORISER" },
    deny: { en: "DENY", fr: "REFUSER" },
    tblNacl: { rule: { en: "Rule", fr: "Règle" }, type: { en: "Type", fr: "Type" }, ports: { en: "Ports", fr: "Ports" }, src: { en: "Source", fr: "Source" }, dst: { en: "Destination", fr: "Destination" }, action: { en: "Action", fr: "Action" } },
    tblRt: { dest: { en: "Destination", fr: "Destination" }, target: { en: "Target", fr: "Cible" }, state: { en: "State", fr: "État" } },
    active: { en: "active", fr: "active" },
    blackhole: { en: "blackhole", fr: "blackhole" },
    usedByFlow: { en: "Highlighted: the rules the selected flow hit.", fr: "En surbrillance : les règles touchées par le flux sélectionné." },
    map: {
      internet: { en: "Internet", fr: "Internet" },
      igw: { en: "Internet gateway", fr: "Passerelle Internet" },
      igwOff: { en: "not attached", fr: "non attachée" },
      router: { en: "VPC router", fr: "Routeur du VPC" },
      az: { en: "AZ {az}", fr: "AZ {az}" },
      azDown: { en: "AZ {az} down", fr: "AZ {az} en panne" },
      tiers: { public: { en: "public", fr: "public" }, private: { en: "private", fr: "privé" }, isolated: { en: "isolated", fr: "isolé" } },
      noRoute: { en: "local only", fr: "local seulement" },
      deleted: { en: "deleted", fr: "supprimée" },
      publicIp: { en: "public IP", fr: "IP publique" },
    },
  };

  const NODE_NAMES = {
    'alb-a': { en: "ALB node", fr: "Nœud ALB" },
    'alb-b': { en: "ALB node", fr: "Nœud ALB" },
    'nat-a': { en: "NAT gateway", fr: "Passerelle NAT" },
    'nat-b': { en: "NAT gateway", fr: "Passerelle NAT" },
    bastion: { en: "Bastion", fr: "Bastion" },
    'app-a': { en: "App", fr: "Appli" },
    'app-b': { en: "App", fr: "Appli" },
    rogue: { en: "Forgotten test VM", fr: "VM de test oubliée" },
    'db-a': { en: "RDS", fr: "RDS" },
    'db-b': { en: "RDS", fr: "RDS" },
    client: { en: "Customer", fr: "Client" },
    office: { en: "Office", fr: "Bureau" },
    scanner: { en: "Scanner", fr: "Scanner" },
    payment: { en: "Payment API", fr: "API de paiement" },
    updates: { en: "Package mirror", fr: "Miroir de paquets" },
  };

  const FLOWS = {
    order: { icon: "☕", name: { en: "Order a coffee", fr: "Commander un café" }, path: { en: "Customer → ALB → app → database", fr: "Client → ALB → appli → base" } },
    payment: { icon: "💳", name: { en: "Charge the card", fr: "Débiter la carte" }, path: { en: "App → NAT → payment API :443", fr: "Appli → NAT → API de paiement :443" } },
    updates: { icon: "📦", name: { en: "Install updates", fr: "Installer les mises à jour" }, path: { en: "App → NAT → package mirror :443", fr: "Appli → NAT → miroir de paquets :443" } },
    admin: { icon: "🗝️", name: { en: "Admin over SSH", fr: "Admin en SSH" }, path: { en: "Office → bastion :22", fr: "Bureau → bastion :22" } },
    'scan-shop': { icon: "🤖", name: { en: "Scan the shop", fr: "Scanner la boutique" }, path: { en: "Scanner → ALB :443", fr: "Scanner → ALB :443" } },
    'scan-bastion': { icon: "🤖", name: { en: "Brute-force SSH", fr: "Forcer le SSH" }, path: { en: "Scanner → bastion :22", fr: "Scanner → bastion :22" } },
    'scan-app': { icon: "🤖", name: { en: "Reach the app directly", fr: "Atteindre l'appli en direct" }, path: { en: "Scanner → app :22", fr: "Scanner → appli :22" } },
    'scan-nat': { icon: "🤖", name: { en: "Knock on the NAT", fr: "Frapper à la NAT" }, path: { en: "Scanner → NAT gateway :22", fr: "Scanner → passerelle NAT :22" } },
    'db-out': { icon: "🗄️", name: { en: "Database phones home", fr: "La base appelle dehors" }, path: { en: "Database → internet :443", fr: "Base → Internet :443" } },
    'rogue-db': { icon: "🕵️", name: { en: "Forgotten VM → database", fr: "VM oubliée → base" }, path: { en: "Test VM (app subnet) → database :3306", fr: "VM de test (sous-réseau appli) → base :3306" } },
  };

  const KINDS = {
    ok: { icon: "✅", label: { en: "Passes", fr: "Passe" } },
    broken: { icon: "❌", label: { en: "Blocked, should pass", fr: "Bloqué, devrait passer" } },
    stopped: { icon: "🛡️", label: { en: "Stopped", fr: "Arrêté" } },
    breach: { icon: "🔥", label: { en: "Gets through!", fr: "Passe !" } },
    exposed: { icon: "👁️", label: { en: "Reaches it (public site)", fr: "L'atteint (site public)" } },
    skipped: { icon: "⏸️", label: { en: "Source down", fr: "Source en panne" } },
  };

  const LAYER_NAMES = {
    sg: { en: "Security group", fr: "Groupe de sécurité" },
    nacl: { en: "Network ACL", fr: "ACL réseau" },
    rt: { en: "Route table", fr: "Table de routage" },
    igw: { en: "Internet gateway", fr: "Passerelle Internet" },
    nat: { en: "NAT gateway", fr: "Passerelle NAT" },
    node: { en: "Availability Zone", fr: "Zone de disponibilité" },
    net: { en: "No public address", fr: "Pas d'adresse publique" },
  };

  // One line of the packet trace per code.
  const CODES = {
    'start-ext': { en: "{ext} sends the request", fr: "{ext} envoie la requête" },
    'no-public-address': { en: "{node} has no public IP address: nothing to reach from the internet", fr: "{node} n'a pas d'adresse IP publique : rien à atteindre depuis Internet" },
    'igw-missing': { en: "No internet gateway attached to the VPC", fr: "Aucune passerelle Internet attachée au VPC" },
    'igw-ok': { en: "Internet gateway", fr: "Passerelle Internet" },
    'no-public-ip': { en: "{node} has no public IPv4 address: the internet gateway can't translate it", fr: "{node} n'a pas d'adresse IPv4 publique : la passerelle Internet ne peut pas la traduire" },
    'nacl-allow': { en: "NACL `{acl}` {dir}, port {port}: rule {rule} ALLOW", fr: "ACL `{acl}` {dir}, port {port} : règle {rule} AUTORISER" },
    'nacl-deny': { en: "NACL `{acl}` {dir}, port {port}: rule {rule} DENY", fr: "ACL `{acl}` {dir}, port {port} : règle {rule} REFUSER" },
    'sg-out-allow': { en: "SG `{sg}` outbound: allowed by {rule}", fr: "SG `{sg}` sortant : autorisé par {rule}" },
    'sg-out-none': { en: "SG `{sg}` outbound: no rule allows it", fr: "SG `{sg}` sortant : aucune règle ne l'autorise" },
    'sg-in-allow': { en: "SG `{sg}` inbound: allowed by {rule}", fr: "SG `{sg}` entrant : autorisé par {rule}" },
    'sg-in-none': { en: "SG `{sg}` inbound: no rule allows it", fr: "SG `{sg}` entrant : aucune règle ne l'autorise" },
    'sg-tracked': { en: "SG `{sg}`: reply of a tracked connection, no rule needed", fr: "SG `{sg}` : réponse d'une connexion suivie, aucune règle nécessaire" },
    route: { en: "Route table `{rt}`: `{dest}` → {target}", fr: "Table `{rt}` : `{dest}` → {target}" },
    'no-route': { en: "Route table `{rt}`: no route to {dest}", fr: "Table `{rt}` : aucune route vers {dest}" },
    blackhole: { en: "Route to `{target}`: blackhole, the NAT gateway no longer exists", fr: "Route vers `{target}` : blackhole, la passerelle NAT n'existe plus" },
    'nat-down': { en: "`{nat}` is down with AZ {az}", fr: "`{nat}` est tombée avec l'AZ {az}" },
    'nat-ok': { en: "`{nat}` replaces the source address with its own", fr: "`{nat}` remplace l'adresse source par la sienne" },
    'nat-back': { en: "`{nat}` sends the reply back to the instance", fr: "`{nat}` renvoie la réponse à l'instance" },
    'nat-missing': { en: "`{node}`: no NAT gateway here anymore", fr: "`{node}` : plus de passerelle NAT ici" },
    'nat-unsolicited': { en: "`{nat}` never accepts a connection started from the internet", fr: "`{nat}` n'accepte jamais une connexion ouverte depuis Internet" },
    'az-down': { en: "`{node}`: Availability Zone {az} is down", fr: "`{node}` : la zone de disponibilité {az} est en panne" },
    arrived: { en: "`{node}` receives the request on port {port}", fr: "`{node}` reçoit la requête sur le port {port}" },
    'arrived-ext': { en: "{ext} receives the request on port {port}", fr: "{ext} reçoit la requête sur le port {port}" },
    replied: { en: "`{node}` gets the reply", fr: "`{node}` reçoit la réponse" },
    'replied-ext': { en: "{ext} gets the reply", fr: "{ext} reçoit la réponse" },
  };

  // Short label of the blocking hop, for the results table.
  // Short label of the blocking hop, for the results table (after the layer tag).
  const STOP = {
    'nacl-deny': { en: "`{ref}`, rule {rule}", fr: "`{ref}`, règle {rule}" },
    'sg-in-none': { en: "`{ref}`, inbound", fr: "`{ref}`, entrant" },
    'sg-out-none': { en: "`{ref}`, outbound", fr: "`{ref}`, sortant" },
    'no-route': { en: "`{ref}`: no route", fr: "`{ref}` : pas de route" },
    blackhole: { en: "→ `{ref}`: blackhole", fr: "→ `{ref}` : blackhole" },
    'igw-missing': { en: "not attached", fr: "non attachée" },
    'no-public-ip': { en: "`{ref}`", fr: "`{ref}`" },
    'no-public-address': { en: "`{ref}`", fr: "`{ref}`" },
    'nat-down': { en: "`{ref}` down", fr: "`{ref}` en panne" },
    'nat-missing': { en: "deleted", fr: "supprimée" },
    'nat-unsolicited': { en: "never accepts inbound", fr: "n'accepte rien en entrée" },
    'az-down': { en: "`{ref}` down", fr: "`{ref}` en panne" },
  };

  const NOTES = {
    failover: { en: "database failed over to AZ b", fr: "base basculée sur l'AZ b" },
    'cross-zone': { en: "ALB sent it to the other zone", fr: "l'ALB l'a envoyé dans l'autre zone" },
  };

  const BANNERS = {
    ok: { en: "Everything as intended: {ok} legitimate flow(s) pass, {stopped} unwanted flow(s) stopped.", fr: "Tout est comme prévu : {ok} flux légitime(s) passe(nt), {stopped} flux indésirable(s) arrêté(s)." },
    broken: { en: "Broken: {names}.", fr: "En panne : {names}." },
    breach: { en: "Gets through: {names}.", fr: "Passe : {names}." },
    exposed: { en: "The scanner reaches the shop: expected for a public site, unless you block its range.", fr: "Le scanner atteint la boutique : normal pour un site public, sauf à bloquer sa plage." },
  };

  const MENU = {
    title: { en: "The Coffee Shop network, packet by packet", fr: "Le réseau du Coffee Shop, paquet par paquet" },
    lead: { en: "Twelve scenes of 2 to 4 minutes. Each one starts from a well-built network and breaks or changes one thing. Guess first, then send the packets. ⭐ = must show.", fr: "Douze scènes de 2 à 4 minutes. Chacune part d'un réseau bien construit et casse ou change une seule chose. Devinez d'abord, puis envoyez les paquets. ⭐ = à montrer." },
    cols: { n: "#", scene: { en: "Scene", fr: "Scène" }, min: "min", point: { en: "The point", fr: "Le message" } },
    paths: { en: "Suggested paths", fr: "Parcours suggérés" },
    pathList: [
      { en: "**Cloud Practitioner, Discovery Day** (≈ 10 min): 1 → 2 → 3 → 4", fr: "**Cloud Practitioner, Discovery Day** (≈ 10 min) : 1 → 2 → 3 → 4" },
      { en: "**Security Essentials, network protection** (≈ 15 min): 6 → 7 → 8 → 11 → 12. Short (8 min): 7 → 8 → 11", fr: "**Security Essentials, protection du réseau** (≈ 15 min) : 6 → 7 → 8 → 11 → 12. Court (8 min) : 7 → 8 → 11" },
      { en: "**Technical Essentials, Architecting** (≈ 20 min): 1 → 2 → 4 → 5 → 7 → 10 → 11", fr: "**Technical Essentials, Architecting** (≈ 20 min) : 1 → 2 → 4 → 5 → 7 → 10 → 11" },
    ],
    flows: { en: "The ten flows", fr: "Les dix flux" },
  };

  // Castle layers (scene 12).
  const LAYERS = {
    naclBan: { en: "NACL `acl-public`: rule 90 denies 203.0.113.0/24", fr: "ACL `acl-public` : la règle 90 refuse 203.0.113.0/24" },
    sgBastion: { en: "SG `sg-bastion`: SSH from the office only", fr: "SG `sg-bastion` : SSH depuis le bureau seulement" },
    privateApp: { en: "App in private subnets: no public IP, no route to the IGW", fr: "Appli en sous-réseaux privés : ni IP publique, ni route vers l'IGW" },
    naclApp: { en: "NACL `acl-app`: the VPC and the replies only", fr: "ACL `acl-app` : le VPC et les réponses seulement" },
    sgApp: { en: "SG `sg-app`: 8080 from `sg-alb` only", fr: "SG `sg-app` : 8080 depuis `sg-alb` seulement" },
    isolatedDb: { en: "Database subnets: no route to the internet", fr: "Sous-réseaux base : aucune route vers Internet" },
    naclDb: { en: "NACL `acl-db`: 3306 from the app subnets only", fr: "ACL `acl-db` : 3306 depuis les sous-réseaux appli seulement" },
    sgChain: { en: "SG `sg-db`: 3306 from `sg-app` only", fr: "SG `sg-db` : 3306 depuis `sg-app` seulement" },
  };
  const LAYERS_SHORT = {
    naclBan: { en: "NACL deny list", fr: "Liste de refus ACL" },
    sgBastion: { en: "SG bastion", fr: "SG bastion" },
    privateApp: { en: "Private subnet", fr: "Sous-réseau privé" },
    naclApp: { en: "NACL app", fr: "ACL appli" },
    sgApp: { en: "SG app", fr: "SG appli" },
    isolatedDb: { en: "No route out", fr: "Pas de route sortante" },
    naclDb: { en: "NACL db", fr: "ACL base" },
    sgChain: { en: "SG chain", fr: "Chaîne de SG" },
    'nat-unsolicited': { en: "NAT gateway (built in)", fr: "Passerelle NAT (native)" },
  };
  const CASTLE = {
    layersTitle: { en: "The walls (untick to remove one)", fr: "Les murs (décochez pour en retirer un)" },
    tableTitle: { en: "Walls between each attack and its target", fr: "Murs entre chaque attaque et sa cible" },
    attack: { en: "Attack", fr: "Attaque" },
    walls: { en: "Walls still standing, in the order it meets them", fr: "Murs encore debout, dans l'ordre où elle les rencontre" },
    none: { en: "none: it gets through", fr: "aucun : elle passe" },
    builtin: { en: "built in", fr: "natif" },
    count: { en: "{n} wall(s)", fr: "{n} mur(s)" },
    thinnest: { en: "Every attack is stopped. Thinnest defense: **{flow}**, {n} wall(s).", fr: "Toutes les attaques sont arrêtées. Défense la plus mince : **{flow}**, {n} mur(s)." },
    legit: { en: "Legitimate", fr: "Légitime" },
  };

  const SCENES = {
    plan: {
      title: { en: "The Coffee Shop's network", fr: "Le réseau du Coffee Shop" },
      story: { en: "The Coffee Shop takes its online orders in one VPC, `10.0.0.0/16`, over two Availability Zones. Three tiers: **public** subnets (load balancer, NAT gateways, bastion), **private** subnets (the app), **isolated** subnets (the database). Four flows must pass, five must be stopped, and the shop is public on purpose. Send the packets and watch each one cross its checkpoints.", fr: "Le Coffee Shop prend ses commandes en ligne dans un VPC, `10.0.0.0/16`, sur deux zones de disponibilité. Trois étages : des sous-réseaux **publics** (répartiteur de charge, passerelles NAT, bastion), **privés** (l'appli), **isolés** (la base de données). Quatre flux doivent passer, cinq doivent être arrêtés, et la boutique est publique exprès. Envoyez les paquets et regardez chacun franchir ses points de contrôle." },
      point: { en: "A packet crosses up to five checkpoints: route table, network ACL, security group, and the gateways. One closed checkpoint is enough to stop it.", fr: "Un paquet franchit jusqu'à cinq points de contrôle : table de routage, ACL réseau, groupe de sécurité et les passerelles. Un seul point fermé suffit à l'arrêter." },
      facts: [
        { en: "A subnet is **public** when its route table has a route to an internet gateway. Nothing else makes it public.", fr: "Un sous-réseau est **public** quand sa table de routage a une route vers une passerelle Internet. Rien d'autre ne le rend public." },
        { en: "The `local` route covers the whole VPC CIDR: every subnet can reach every other one, unless an ACL or a security group says no.", fr: "La route `local` couvre tout le CIDR du VPC : chaque sous-réseau peut joindre tous les autres, sauf si une ACL ou un groupe de sécurité dit non." },
        { en: "The reply of a connection crosses the network ACLs again, but not the security groups: ACLs are stateless, security groups are stateful.", fr: "La réponse d'une connexion retraverse les ACL réseau, mais pas les groupes de sécurité : les ACL sont sans état, les groupes de sécurité avec état." },
      ],
      controls: {},
    },
    az: {
      title: { en: "An Availability Zone goes down", fr: "Une zone de disponibilité tombe" },
      story: { en: "A power incident takes **AZ a** down. The load balancer, the app and the database exist in both zones. But to save money, one NAT gateway serves both private subnets, and the bastion runs only in AZ a.", fr: "Un incident électrique fait tomber l'**AZ a**. Le répartiteur de charge, l'appli et la base existent dans les deux zones. Mais pour économiser, une seule passerelle NAT sert les deux sous-réseaux privés, et le bastion ne tourne que dans l'AZ a." },
      point: { en: "Multi-AZ only protects what you actually replicated: one NAT gateway or one bastion is still a single point of failure in its zone.", fr: "Le multi-AZ ne protège que ce que vous avez vraiment dupliqué : une seule passerelle NAT ou un seul bastion reste un point de défaillance unique dans sa zone." },
      facts: [
        { en: "A NAT gateway is created in one AZ, with redundancy inside that zone only. AWS recommends one per AZ: if its zone goes down, resources in the other zones lose internet access.", fr: "Une passerelle NAT est créée dans une AZ, redondante dans cette zone seulement. AWS recommande une par AZ : si sa zone tombe, les ressources des autres zones perdent l'accès à Internet." },
        { en: "An Application Load Balancer needs subnets in at least two AZs, and only sends traffic to healthy targets.", fr: "Un Application Load Balancer exige des sous-réseaux dans au moins deux AZ, et n'envoie le trafic qu'aux cibles saines." },
        { en: "RDS Multi-AZ keeps a synchronous standby in another AZ and fails over to it automatically.", fr: "RDS Multi-AZ garde une instance de secours synchrone dans une autre AZ et bascule dessus automatiquement." },
      ],
      controls: {
        down: { label: { en: "Zone down", fr: "Zone en panne" }, options: {
          a: { label: { en: "AZ a", fr: "AZ a" }, how: { en: "Everything in AZ a stops: ALB node, NAT gateway, bastion, app, database primary.", fr: "Tout ce qui est dans l'AZ a s'arrête : nœud ALB, passerelle NAT, bastion, appli, base principale." } },
          none: { label: { en: "None", fr: "Aucune" }, how: { en: "Both zones are up.", fr: "Les deux zones fonctionnent." } } } },
        nat: { label: { en: "NAT gateways", fr: "Passerelles NAT" }, options: {
          single: { label: { en: "One, in AZ a (cheaper)", fr: "Une seule, dans l'AZ a (moins cher)" }, how: { en: "`rt-app-b` also sends `0.0.0.0/0` to `nat-a`.", fr: "`rt-app-b` envoie aussi `0.0.0.0/0` vers `nat-a`." } },
          perAz: { label: { en: "One per AZ (recommended)", fr: "Une par AZ (recommandé)" }, how: { en: "Each private route table points to the NAT gateway of its own zone.", fr: "Chaque table privée pointe vers la passerelle NAT de sa propre zone." } } } },
        db: { label: { en: "Database", fr: "Base de données" }, options: {
          multi: { label: { en: "RDS Multi-AZ", fr: "RDS Multi-AZ" }, how: { en: "Synchronous standby in AZ b, automatic failover.", fr: "Secours synchrone dans l'AZ b, bascule automatique." } },
          single: { label: { en: "Single-AZ", fr: "Mono-AZ" }, how: { en: "One instance, in AZ a.", fr: "Une seule instance, dans l'AZ a." } } } },
      },
    },
    igw: {
      title: { en: "No internet gateway", fr: "Pas de passerelle Internet" },
      story: { en: "The VPC was built from a template that never attached the internet gateway. Public IPs, route tables and security groups are all in place.", fr: "Le VPC a été créé par un modèle qui n'a jamais attaché la passerelle Internet. IP publiques, tables de routage et groupes de sécurité sont tous en place." },
      point: { en: "Without an internet gateway, the VPC is cut off from the internet in both directions, whatever the public IPs and the rules say.", fr: "Sans passerelle Internet, le VPC est coupé d'Internet dans les deux sens, quoi que disent les IP publiques et les règles." },
      facts: [
        { en: "To talk to the internet, an instance needs a public IPv4 address (or an Elastic IP) **and** a route to the internet gateway.", fr: "Pour parler à Internet, une instance a besoin d'une adresse IPv4 publique (ou d'une IP Elastic) **et** d'une route vers la passerelle Internet." },
        { en: "Without a route to an internet gateway, instances can't communicate with the internet, even if they have public IP addresses.", fr: "Sans route vers une passerelle Internet, les instances ne peuvent pas communiquer avec Internet, même avec des adresses IP publiques." },
        { en: "Traffic inside the VPC doesn't use the internet gateway: the forgotten VM is still stopped by the database's security group.", fr: "Le trafic interne au VPC n'utilise pas la passerelle Internet : la VM oubliée est toujours arrêtée par le groupe de sécurité de la base." },
      ],
      controls: {
        igw: { label: { en: "Internet gateway", fr: "Passerelle Internet" }, options: {
          detached: { label: { en: "Not attached", fr: "Non attachée" }, how: { en: "The `0.0.0.0/0 → igw` route leads nowhere: no way in, no way out.", fr: "La route `0.0.0.0/0 → igw` ne mène nulle part : ni entrée, ni sortie." } },
          attached: { label: { en: "Attached", fr: "Attachée" }, how: { en: "The VPC's one door to the internet.", fr: "L'unique porte du VPC vers Internet." } } } },
      },
    },
    nat: {
      title: { en: "No NAT gateway", fr: "Pas de passerelle NAT" },
      story: { en: "To cut costs, someone deletes the NAT gateways. The shop keeps taking orders... but the app can no longer call the payment API or download its updates.", fr: "Pour réduire les coûts, quelqu'un supprime les passerelles NAT. La boutique prend toujours des commandes... mais l'appli ne peut plus appeler l'API de paiement ni télécharger ses mises à jour." },
      point: { en: "A NAT gateway lets private instances start connections to the internet, and never lets the internet start one toward them.", fr: "Une passerelle NAT permet aux instances privées d'ouvrir des connexions vers Internet, et ne laisse jamais Internet en ouvrir une vers elles." },
      facts: [
        { en: "A public NAT gateway sits in a public subnet, with an Elastic IP, and goes out through the internet gateway.", fr: "Une passerelle NAT publique se place dans un sous-réseau public, avec une IP Elastic, et sort par la passerelle Internet." },
        { en: "A route whose target no longer exists stays in the table with the state `blackhole`.", fr: "Une route dont la cible n'existe plus reste dans la table avec l'état `blackhole`." },
        { en: "For AWS services only, VPC endpoints avoid the NAT gateway (gateway endpoints for S3 and DynamoDB cost nothing).", fr: "Pour les seuls services AWS, des points de terminaison VPC évitent la passerelle NAT (les points de terminaison de type passerelle pour S3 et DynamoDB sont gratuits)." },
      ],
      controls: {
        nat: { label: { en: "NAT gateways", fr: "Passerelles NAT" }, options: {
          none: { label: { en: "Deleted", fr: "Supprimées" }, how: { en: "The routes `0.0.0.0/0 → nat-…` become blackholes.", fr: "Les routes `0.0.0.0/0 → nat-…` deviennent des blackholes." } },
          perAz: { label: { en: "One per AZ", fr: "Une par AZ" }, how: { en: "Private instances start connections to the internet; nobody can start one toward them.", fr: "Les instances privées ouvrent des connexions vers Internet ; personne ne peut en ouvrir une vers elles." } } } },
      },
    },
    routes: {
      title: { en: "A route goes wrong", fr: "Une route se trompe" },
      story: { en: "Three classic route table mistakes. Pick one, guess which flows break, then send the packets.", fr: "Trois erreurs classiques de table de routage. Choisissez-en une, devinez quels flux cassent, puis envoyez les paquets." },
      point: { en: "Route tables decide where packets can go: a wrong route silently breaks flows, and one extra route can open a path that only another layer still closes.", fr: "Les tables de routage décident où les paquets peuvent aller : une mauvaise route casse des flux sans bruit, et une route de trop peut ouvrir un chemin que seule une autre couche referme encore." },
      facts: [
        { en: "The most specific route wins (longest prefix match): `10.0.0.0/16 → local` beats `0.0.0.0/0` for traffic inside the VPC.", fr: "La route la plus précise gagne (plus long préfixe) : `10.0.0.0/16 → local` l'emporte sur `0.0.0.0/0` pour le trafic interne au VPC." },
        { en: "With no route to the internet gateway, the request still comes in, but the reply has no way out.", fr: "Sans route vers la passerelle Internet, la requête entre encore, mais la réponse n'a plus de chemin pour sortir." },
        { en: "With `rt-db → nat-a`, the database is still cut off by its network ACL: two layers had to fail, only one did.", fr: "Avec `rt-db → nat-a`, la base reste coupée par son ACL réseau : il fallait que deux couches lâchent, une seule l'a fait." },
      ],
      controls: {
        mistake: { label: { en: "The mistake", fr: "L'erreur" }, options: {
          appToIgw: { label: { en: "`rt-app-a`: `0.0.0.0/0 → igw` instead of the NAT", fr: "`rt-app-a` : `0.0.0.0/0 → igw` au lieu de la NAT" }, how: { en: "The app has no public IP: the internet gateway can't translate its address, its packets go nowhere.", fr: "L'appli n'a pas d'IP publique : la passerelle Internet ne peut pas traduire son adresse, ses paquets ne vont nulle part." } },
          pubNoIgw: { label: { en: "`rt-public`: route to the IGW deleted", fr: "`rt-public` : route vers l'IGW supprimée" }, how: { en: "Requests still come in, but the replies have no way out.", fr: "Les requêtes entrent encore, mais les réponses n'ont plus de chemin pour sortir." } },
          dbToNat: { label: { en: "`rt-db`: route `0.0.0.0/0 → nat-a` added", fr: "`rt-db` : route `0.0.0.0/0 → nat-a` ajoutée" }, how: { en: "The database could now reach the internet... if its network ACL let it.", fr: "La base pourrait maintenant joindre Internet... si son ACL réseau la laissait faire." } },
          none: { label: { en: "No mistake", fr: "Aucune erreur" }, how: { en: "The well-built network.", fr: "Le réseau bien construit." } } } },
      },
    },
    naclProtect: {
      title: { en: "A network ACL guards a subnet", fr: "Une ACL réseau garde un sous-réseau" },
      story: { en: "A scanner from `203.0.113.0/24` hammers everything public: the shop, the bastion, the NAT gateways. Security groups can only allow. One network ACL rule can push the whole range away from every instance of the public subnets at once.", fr: "Un scanner de `203.0.113.0/24` martèle tout ce qui est public : la boutique, le bastion, les passerelles NAT. Les groupes de sécurité ne savent qu'autoriser. Une seule règle d'ACL réseau peut repousser toute la plage, pour toutes les instances des sous-réseaux publics à la fois." },
      point: { en: "A network ACL guards the whole subnet: it is the only VPC layer that can say **deny**, and it applies to every instance inside.", fr: "Une ACL réseau garde tout le sous-réseau : c'est la seule couche du VPC qui sait dire **refuser**, et elle s'applique à toutes les instances dedans." },
      facts: [
        { en: "The default network ACL allows all inbound and outbound traffic. A custom one denies everything until you add rules.", fr: "L'ACL réseau par défaut autorise tout le trafic entrant et sortant. Une ACL personnalisée refuse tout tant que vous n'ajoutez pas de règles." },
        { en: "To refuse one address range, you need a network ACL deny rule (or AWS WAF in front of the load balancer).", fr: "Pour refuser une plage d'adresses, il faut une règle de refus d'ACL réseau (ou AWS WAF devant le répartiteur de charge)." },
        { en: "With the default ACL on the database subnets, the database still can't phone home: its route table has no way out. One wall less, not zero.", fr: "Avec l'ACL par défaut sur les sous-réseaux base, la base ne peut toujours pas appeler dehors : sa table de routage n'a pas de sortie. Un mur de moins, pas zéro." },
      ],
      controls: {
        ban: { label: { en: "Rule 90: deny 203.0.113.0/24", fr: "Règle 90 : refuser 203.0.113.0/24" }, options: {
          off: { label: { en: "Not added", fr: "Pas ajoutée" }, how: { en: "Nothing in the VPC refuses this range in particular.", fr: "Rien dans le VPC ne refuse cette plage en particulier." } },
          on: { label: { en: "Added to `acl-public`", fr: "Ajoutée à `acl-public`" }, how: { en: "One rule, for every instance of every subnet associated with `acl-public`.", fr: "Une seule règle, pour toutes les instances de tous les sous-réseaux associés à `acl-public`." } } } },
        dbAcl: { label: { en: "ACL of the database subnets", fr: "ACL des sous-réseaux base" }, options: {
          custom: { label: { en: "Custom: 3306 from the app subnets", fr: "Personnalisée : 3306 depuis les sous-réseaux appli" }, how: { en: "In: 3306 from `10.0.10.0/23`. Out: ephemeral ports to the same range. Everything else: `*` deny.", fr: "Entrant : 3306 depuis `10.0.10.0/23`. Sortant : ports éphémères vers la même plage. Le reste : `*` refus." } },
          default: { label: { en: "Default ACL: allows everything", fr: "ACL par défaut : autorise tout" }, how: { en: "All traffic in, all traffic out.", fr: "Tout le trafic entre, tout le trafic sort." } } } },
      },
    },
    naclStateless: {
      title: { en: "The ACL that forgets", fr: "L'ACL qui oublie" },
      story: { en: "The security team tightens the public ACL: outbound, only HTTPS and the VPC. It looks clean. An hour later, customers complain that their orders hang.", fr: "L'équipe sécurité resserre l'ACL publique : en sortie, seulement HTTPS et le VPC. Ça a l'air propre. Une heure plus tard, les clients se plaignent que leurs commandes restent bloquées." },
      point: { en: "A network ACL remembers nothing: the reply is a new packet, to a random high port, and it needs its own rule.", fr: "Une ACL réseau ne se souvient de rien : la réponse est un nouveau paquet, vers un port haut aléatoire, et il lui faut sa propre règle." },
      facts: [
        { en: "Network ACLs are stateless: replies to allowed inbound traffic are subject to the outbound rules, and the other way round.", fr: "Les ACL réseau sont sans état : les réponses au trafic entrant autorisé sont soumises aux règles sortantes, et inversement." },
        { en: "Ephemeral ports depend on the client: Linux 32768-61000, Windows Server 2008+ 49152-65535, NAT gateway and Elastic Load Balancing 1024-65535. Hence the usual 1024-65535.", fr: "Les ports éphémères dépendent du client : Linux 32768-61000, Windows Server 2008+ 49152-65535, passerelle NAT et Elastic Load Balancing 1024-65535. D'où le classique 1024-65535." },
        { en: "Payments still work with the first mistake: the NAT gateway talks to port 443, and its reply goes back inside the VPC, which rule 110 allows.", fr: "Les paiements marchent encore avec la première erreur : la passerelle NAT parle au port 443, et sa réponse revient dans le VPC, ce que la règle 110 autorise." },
      ],
      controls: {
        missing: { label: { en: "Missing rule", fr: "Règle manquante" }, options: {
          pubOutEph: { label: { en: "`acl-public` outbound: no ephemeral ports to the internet", fr: "`acl-public` sortant : pas de ports éphémères vers Internet" }, how: { en: "Outbound: `100 tcp 443 0.0.0.0/0`, `110 all 10.0.0.0/16`. The reply to a customer goes to port 50432 of their laptop.", fr: "Sortant : `100 tcp 443 0.0.0.0/0`, `110 tout 10.0.0.0/16`. La réponse à un client part vers le port 50432 de son portable." } },
          appInEph: { label: { en: "`acl-app` inbound: no ephemeral ports from the internet", fr: "`acl-app` entrant : pas de ports éphémères depuis Internet" }, how: { en: "The reply of the payment API comes back to port 40112 of the app. Rule 110 used to allow it.", fr: "La réponse de l'API de paiement revient au port 40112 de l'appli. La règle 110 l'autorisait." } },
          none: { label: { en: "Nothing missing", fr: "Rien ne manque" }, how: { en: "Both ACLs allow the ephemeral ports 1024-65535 in the direction of the replies.", fr: "Les deux ACL autorisent les ports éphémères 1024-65535 dans le sens des réponses." } } } },
      },
    },
    naclOrder: {
      title: { en: "Rule 150 comes too late", fr: "La règle 150 arrive trop tard" },
      story: { en: "Same scanner. This time the team adds the deny rule themselves... as rule **150**, after the existing allow rules.", fr: "Même scanner. Cette fois, l'équipe ajoute elle-même la règle de refus... en règle **150**, après les règles d'autorisation existantes." },
      point: { en: "Network ACL rules are read in ascending order and the first match wins: a deny placed after a matching allow does nothing.", fr: "Les règles d'ACL réseau sont lues par numéro croissant et la première qui correspond gagne : un refus placé après une autorisation qui correspond ne sert à rien." },
      facts: [
        { en: "Rule numbers go from 1 to 32766. Leave gaps (100, 110, 120...) to insert a rule later.", fr: "Les numéros vont de 1 à 32766. Laissez des trous (100, 110, 120...) pour insérer une règle plus tard." },
        { en: "The last rule, `*`, denies any packet that matched no numbered rule. It can't be deleted.", fr: "La dernière règle, `*`, refuse tout paquet qui ne correspond à aucune règle numérotée. Elle ne peut pas être supprimée." },
        { en: "Security groups have no order: every rule is evaluated, and any allow is enough.", fr: "Les groupes de sécurité n'ont pas d'ordre : toutes les règles sont évaluées, et une seule autorisation suffit." },
      ],
      controls: {
        number: { label: { en: "Number of the deny rule", fr: "Numéro de la règle de refus" }, options: {
          150: { label: { en: "150, after the allows", fr: "150, après les autorisations" }, how: { en: "Rule 100 (tcp 443 from anywhere) matches first: the scanner is allowed, rule 150 is never read.", fr: "La règle 100 (tcp 443 de partout) correspond d'abord : le scanner est autorisé, la règle 150 n'est jamais lue." } },
          90: { label: { en: "90, before the allows", fr: "90, avant les autorisations" }, how: { en: "Rule 90 matches first: denied, whatever comes after.", fr: "La règle 90 correspond d'abord : refusé, quoi qu'il y ait après." } } } },
      },
    },
    sgExpose: {
      title: { en: "SSH open to the world", fr: "SSH ouvert au monde entier" },
      story: { en: "Friday night, an admin can't connect from a hotel. Quick fix: SSH to the bastion from `0.0.0.0/0`. The scanner finds it within minutes.", fr: "Vendredi soir, un admin n'arrive pas à se connecter depuis un hôtel. Solution rapide : SSH vers le bastion depuis `0.0.0.0/0`. Le scanner le trouve en quelques minutes." },
      point: { en: "A security group is the door of each network interface: `0.0.0.0/0` on port 22 opens it to the whole internet.", fr: "Un groupe de sécurité est la porte de chaque interface réseau : `0.0.0.0/0` sur le port 22 l'ouvre à tout Internet." },
      facts: [
        { en: "A security group is attached to network interfaces (ENIs), not to subnets: two instances in the same subnet can have different doors.", fr: "Un groupe de sécurité s'attache aux interfaces réseau (ENI), pas aux sous-réseaux : deux instances du même sous-réseau peuvent avoir des portes différentes." },
        { en: "Here the public ACL allows port 22 from anywhere (rule 110): the security group was the only lock.", fr: "Ici l'ACL publique autorise le port 22 de partout (règle 110) : le groupe de sécurité était le seul verrou." },
        { en: "No bastion at all: AWS Systems Manager Session Manager opens a shell without any inbound port.", fr: "Pas de bastion du tout : AWS Systems Manager Session Manager ouvre un shell sans aucun port entrant." },
      ],
      controls: {
        ssh: { label: { en: "`sg-bastion` inbound, port 22", fr: "`sg-bastion` entrant, port 22" }, options: {
          anywhere: { label: { en: "From 0.0.0.0/0", fr: "Depuis 0.0.0.0/0" }, how: { en: "Any address on the internet can try passwords and keys.", fr: "N'importe quelle adresse d'Internet peut essayer mots de passe et clés." } },
          office: { label: { en: "From the office, 192.0.2.10/32", fr: "Depuis le bureau, 192.0.2.10/32" }, how: { en: "Only the office's address gets in.", fr: "Seule l'adresse du bureau entre." } } } },
      },
    },
    sgStateful: {
      title: { en: "The database without outbound rules", fr: "La base sans règle sortante" },
      story: { en: "The database's security group has **no outbound rule** at all. Will the app still get its answers? And what if the *app's* outbound rules disappear?", fr: "Le groupe de sécurité de la base n'a **aucune règle sortante**. L'appli aura-t-elle encore ses réponses ? Et si ce sont les règles sortantes de l'*appli* qui disparaissent ?" },
      point: { en: "A security group is stateful: the reply to an allowed connection always gets out, even with no outbound rule. Outbound rules only govern the connections the interface starts.", fr: "Un groupe de sécurité est avec état : la réponse à une connexion autorisée sort toujours, même sans règle sortante. Les règles sortantes ne régissent que les connexions que l'interface ouvre." },
      facts: [
        { en: "Security groups track connections: removing a rule doesn't cut a tracked connection that is already open.", fr: "Les groupes de sécurité suivent les connexions : retirer une règle ne coupe pas une connexion suivie déjà ouverte." },
        { en: "A new security group has one outbound rule that allows all traffic, and no inbound rule.", fr: "Un nouveau groupe de sécurité a une règle sortante qui autorise tout, et aucune règle entrante." },
        { en: "With the database's outbound rule back, it still can't phone home: its network ACL stops it this time.", fr: "Avec la règle sortante de la base rétablie, elle ne peut toujours pas appeler dehors : c'est son ACL réseau qui l'arrête cette fois." },
      ],
      controls: {
        dbOut: { label: { en: "`sg-db` outbound", fr: "`sg-db` sortant" }, options: {
          none: { label: { en: "No rule", fr: "Aucune règle" }, how: { en: "The database can't start any connection.", fr: "La base ne peut ouvrir aucune connexion." } },
          all: { label: { en: "All traffic (default)", fr: "Tout le trafic (par défaut)" }, how: { en: "The rule every new security group comes with.", fr: "La règle avec laquelle naît tout groupe de sécurité." } } } },
        appOut: { label: { en: "`sg-app` outbound", fr: "`sg-app` sortant" }, options: {
          all: { label: { en: "All traffic (default)", fr: "Tout le trafic (par défaut)" }, how: { en: "The app opens connections to the database and through the NAT gateway.", fr: "L'appli ouvre des connexions vers la base et à travers la passerelle NAT." } },
          none: { label: { en: "No rule", fr: "Aucune règle" }, how: { en: "The app can still answer the load balancer, but can't start a connection.", fr: "L'appli peut encore répondre au répartiteur, mais ne peut ouvrir aucune connexion." } } } },
      },
    },
    sgChain: {
      title: { en: "Chain the security groups", fr: "Chaîner les groupes de sécurité" },
      story: { en: "The database accepts 3306 from `10.0.10.0/23`, the two app subnets. Then someone launches a test VM in an app subnet and forgets it. Its IP is in the right range... Send the packets, then switch the source to the security group `sg-app` and send them again.", fr: "La base accepte le 3306 depuis `10.0.10.0/23`, les deux sous-réseaux appli. Puis quelqu'un lance une VM de test dans un sous-réseau appli et l'oublie. Son IP est dans la bonne plage... Envoyez les paquets, puis passez la source sur le groupe de sécurité `sg-app` et renvoyez-les." },
      point: { en: "Reference a security group, not an address range: the rule follows the role of the instance, not where it happens to sit.", fr: "Référencez un groupe de sécurité, pas une plage d'adresses : la règle suit le rôle de l'instance, pas l'endroit où elle se trouve." },
      facts: [
        { en: "A rule's source can be another security group: it then allows the private IPs of the interfaces that carry that group.", fr: "La source d'une règle peut être un autre groupe de sécurité : elle autorise alors les IP privées des interfaces qui portent ce groupe." },
        { en: "The network ACL of the database subnets can't tell the forgotten VM from the app: same subnet, same range.", fr: "L'ACL réseau des sous-réseaux base ne distingue pas la VM oubliée de l'appli : même sous-réseau, même plage." },
        { en: "The chain: `sg-alb` (443 from the internet) → `sg-app` (8080 from `sg-alb`) → `sg-db` (3306 from `sg-app`).", fr: "La chaîne : `sg-alb` (443 depuis Internet) → `sg-app` (8080 depuis `sg-alb`) → `sg-db` (3306 depuis `sg-app`)." },
      ],
      controls: {
        source: { label: { en: "`sg-db` inbound 3306, source", fr: "`sg-db` entrant 3306, source" }, options: {
          cidr: { label: { en: "CIDR 10.0.10.0/23 (app subnets)", fr: "CIDR 10.0.10.0/23 (sous-réseaux appli)" }, how: { en: "Any interface with an IP in the range gets in, whoever it is.", fr: "Toute interface avec une IP dans la plage entre, quelle qu'elle soit." } },
          sg: { label: { en: "Security group `sg-app`", fr: "Groupe de sécurité `sg-app`" }, how: { en: "Only interfaces that carry `sg-app` get in, whatever their IP.", fr: "Seules les interfaces qui portent `sg-app` entrent, quelle que soit leur IP." } } } },
      },
    },
    castle: {
      title: { en: "The castle: defense in depth", fr: "Le château fort : la défense en profondeur" },
      story: { en: "All the layers together. The outer wall: network ACLs. The moat: private subnets with no way in. The keep's doors: security groups. Remove walls one by one and count what is left between each attack and its target.", fr: "Toutes les couches ensemble. Le rempart : les ACL réseau. Les douves : des sous-réseaux privés sans accès. Les portes du donjon : les groupes de sécurité. Retirez les murs un par un et comptez ce qui reste entre chaque attaque et sa cible." },
      point: { en: "Defense in depth: every attack should meet more than one wall, so that one mistake is never enough.", fr: "Défense en profondeur : chaque attaque doit rencontrer plus d'un mur, pour qu'une seule erreur ne suffise jamais." },
      facts: [
        { en: "The forgotten VM meets a single wall: it sits inside the right subnet, so only the security group chain can stop it.", fr: "La VM oubliée ne rencontre qu'un mur : elle est dans le bon sous-réseau, seule la chaîne de groupes de sécurité peut l'arrêter." },
        { en: "A deny list only stops addresses you already know: a fresh address walks past rule 90.", fr: "Une liste de refus n'arrête que les adresses déjà connues : une adresse neuve passe la règle 90." },
        { en: "Some walls are built in: a NAT gateway never accepts a connection started from the internet.", fr: "Certains murs sont natifs : une passerelle NAT n'accepte jamais une connexion ouverte depuis Internet." },
      ],
      controls: {
        ip: { label: { en: "The scanner's address", fr: "L'adresse du scanner" }, options: {
          banned: { label: { en: "203.0.113.66 (known range)", fr: "203.0.113.66 (plage connue)" }, how: { en: "Rule 90 of `acl-public` knows this range.", fr: "La règle 90 d'`acl-public` connaît cette plage." } },
          fresh: { label: { en: "198.51.100.77 (new address)", fr: "198.51.100.77 (adresse neuve)" }, how: { en: "A new address: no deny list knows it yet.", fr: "Une adresse neuve : aucune liste de refus ne la connaît encore." } } } },
      },
    },
  };

  const I18N = { L, tr, esc, md, UI, NODE_NAMES, FLOWS, KINDS, LAYER_NAMES, CODES, STOP, NOTES, BANNERS, MENU, LAYERS, LAYERS_SHORT, CASTLE, SCENES };

  if (typeof module !== 'undefined' && module.exports) module.exports = I18N;
  else global.I18N = I18N;
})(typeof window !== 'undefined' ? window : globalThis);
