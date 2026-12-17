# VPC security, packet by packet

🇫🇷 [Version française](README.fr.md)

**Online:** <https://ariel-tchougang.github.io/quick-demo-vpc-security-visuals/> (GitHub Pages, the same page; it still works offline from a copy).

**Budget:** 2 to 4 minutes per scene; 10 minutes for the Cloud Practitioner path, 15 for the
Security Essentials path. **The point:** *a packet crosses up to five checkpoints (route table,
network ACL, security group, internet gateway, NAT gateway), and one closed checkpoint is enough to
stop it. Security is knowing which checkpoint does what.*

The Coffee Shop takes its online orders in one VPC over two Availability Zones: a load balancer and
NAT gateways in public subnets, the app in private subnets, the database in isolated subnets. Ten
flows travel on the map: four must pass (an order, a card payment, updates, admin over SSH), five
must be stopped (a scanner, a database that phones home, a forgotten VM), and the shop itself is
public on purpose. Each of the 12 scenes starts from a well-built network and breaks or changes one
thing. The class guesses, then the packets go.

No AWS account, no network, no install: a static page that opens by double-click, offline.

> [!WARNING]
> This is an animation, not a client for AWS. The rules (longest prefix match, ordered and stateless
> network ACLs, stateful security groups that only allow, zonal NAT gateways, public IPs) are taken
> from the Amazon VPC documentation and computed by a rules engine. Addresses, ports and resource
> IDs are examples.

| Scene 2: an Availability Zone goes down | Scene 7: the ACL that forgets |
|---|---|
| ![AZ a down: orders still flow, the single NAT gateway takes the internet calls with it](docs/03-az.png) | ![The reply to the customer is blocked by the public ACL](docs/08-naclStateless.png) |
| **Scene 11: chain the security groups** | **Scene 12: the castle** |
| ![The forgotten VM reaches the database through a CIDR rule](docs/12-sgChain.png) | ![The walls between each attack and its target](docs/13-castle.png) |

Night mode, scene 8 (rule 150 comes too late):

![Scene 8 in night mode](docs/09-naclOrder-dark.png)

**Audience:** AWS Security Essentials (module 4: VPC, network ACLs, security groups, defense in
depth, before Lab 2), Cloud Practitioner Essentials and AWS Discovery Day (scenes 1 to 4),
Technical Essentials and Architecting on AWS (the whole menu, in blocks). No prerequisite beyond
"a VPC is a private network in AWS".

## Run it

Double-click `index.html` (Chrome, Edge or Firefox), or serve the folder from any static host.

| Address | Opens |
|---|---|
| `index.html#menu` | The menu: 12 scenes, their point, the suggested paths, the ten flows |
| `index.html#az` (`plan`, `igw`, `nat`, `routes`, `naclProtect`, `naclStateless`, `naclOrder`, `sgExpose`, `sgStateful`, `sgChain`, `castle`) | That scene |
| `?set=nat:perAz,db:single` | The scene with those controls (`<control>:<value>`; castle layers take `true` or `false`) |
| `?sel=payment` | Selects that flow (trace and rules) |
| `?lang=fr` or `?lang=en` | Forces the language (otherwise remembered, then the browser's) |
| `?theme=dark` or `?theme=light` | Forces the theme (otherwise remembered, then the system's) |
| `?run=1` | Packets already sent, results shown (used for the screenshots) |
| `?auto=1` | Waiting screen: every scene in its default state, then with its first control changed, in a loop |

Keyboard: `←` `→` scenes, `1` to `9` jump to a scene, `0` scene 10, `Enter` sends the packets,
`R` resets the scene, `Home` the menu. Changing a control hides the results until the next send:
time for the class to guess. Click a flow (or `Enter` on its row) to see its trace and the rules it
hit, and to replay it alone.

## Pre-flight (the day before)

1. Open the page on the projecting machine, choose the language and the theme (day mode for a
   bright room), check the zoom: the layout holds at 1280 px and at 110-125 %.
2. Check the emojis on the map (Windows 10 has them all; an empty square means a missing glyph).
3. Play your path once. `R` resets a scene to its default, which is always the broken case.
4. Copy the folder to a USB stick, with `fallback/` (the menu and the 12 scenes, EN and FR).

## The map

| On screen | In AWS |
|---|---|
| The blue frame, `VPC 10.0.0.0/16` | One VPC, its CIDR |
| Two dashed columns, AZ a and AZ b | Two Availability Zones |
| Green, blue, purple bands | Public, private and isolated subnets (two of each, one per AZ) |
| `rt-public: 0.0.0.0/0 → igw` on a subnet | Its route table's default route. Public = a route to an internet gateway |
| 🌐 IGW | The internet gateway attached to the VPC |
| The dotted spine and Ⓡ | The VPC router (the `local` route) |
| Orange bars on the subnet edges | The subnet's network ACL, checked on the way in and on the way out |
| Dashed green ring around a node | Its security group (on the network interface) |
| ⚖️ ALB node, 🔀 NAT gateway, 🗝️ bastion, ☕ app, 🗄️ RDS, 🕵️ forgotten VM | The resources, with the end of their private IP |
| Blue (or orange, for an attack) dot | The request; it turns green on the way back (the reply) |
| ✖ | Where the flow stopped. The table says which layer and which rule |

The ten flows:

| Flow | Path | Expected |
|---|---|---|
| ☕ Order a coffee | Customer → ALB :443 → app :8080 → RDS :3306, and back | Pass |
| 💳 Charge the card | App → NAT gateway → payment API :443 | Pass |
| 📦 Install updates | App → NAT gateway → package mirror :443 | Pass |
| 🗝️ Admin over SSH | Office (192.0.2.10) → bastion :22 | Pass |
| 🤖 Scan the shop | Scanner → ALB :443 | Public on purpose (blocked only when a scene bans the range) |
| 🤖 Brute-force SSH | Scanner → bastion :22 | Stopped |
| 🤖 Reach the app directly | Scanner → app :22 | Stopped |
| 🤖 Knock on the NAT | Scanner → NAT gateway :22 | Stopped |
| 🗄️ Database phones home | RDS → internet :443 | Stopped |
| 🕵️ Forgotten VM → database | Test VM in an app subnet → RDS :3306 | Stopped |

## The 12 scenes

Each scene opens in its broken (or surprising) state: press `Enter` first, then follow the click
path.

| # | Scene | Min | Click path from the default | What to say |
|---|---|---|---|---|
| 1 | The Coffee Shop's network | 2 | `Enter`, then click a few flows | "Every packet crosses checkpoints. Follow the order: its reply crosses the ACLs again, not the security groups." |
| 2 ⭐ | An Availability Zone goes down | 4 | `Enter` → NAT gateways: *One per AZ* → `Enter` → Database: *Single-AZ* → `Enter` | "ALB, app and RDS Multi-AZ survive. The single NAT and the single bastion don't: Multi-AZ protects only what you replicated." |
| 3 | No internet gateway | 2 | `Enter` → *Attached* → `Enter` | "No IGW: nothing comes in, nothing goes out, whatever the public IPs. The VPC inside still works." |
| 4 | No NAT gateway | 3 | `Enter` → *One per AZ* → `Enter` | "Orders still flow (they come in through the ALB). Outbound calls die. And the NAT never lets anyone in." |
| 5 | A route goes wrong | 4 | `Enter` → *route to the IGW deleted* → `Enter` → *`rt-db → nat-a` added* → `Enter` | "No public IP, no internet even with a route to the IGW. No route back, the request arrives and the reply is lost. An extra route: the ACL still holds." |
| 6 | A network ACL guards a subnet | 3 | `Enter` → Rule 90: *Added* → `Enter` → database ACL: *Default* → `Enter` | "Only the ACL can say deny, for the whole subnet at once. The default ACL allows everything: the route table is the last wall." |
| 7 ⭐ | The ACL that forgets | 4 | `Enter` → *`acl-app` inbound* → `Enter` → *Nothing missing* → `Enter` | "The request came in, the reply died: a reply is a new packet to port 50432. Stateless means a rule for each direction." |
| 8 ⭐ | Rule 150 comes too late | 3 | `Enter` → *90* → `Enter` | "First match wins. Rule 100 allowed 443 from anywhere, rule 150 was never read." |
| 9 | SSH open to the world | 3 | `Enter` → *From the office* → `Enter` | "The ACL let port 22 in: the security group was the only lock. Better: no port 22 at all, Session Manager." |
| 10 | The database without outbound rules | 3 | `Enter` → `sg-app` outbound: *No rule* → `Enter` | "No outbound rule on the database, and the order works: the reply is tracked. Outbound rules only govern what the interface starts." |
| 11 ⭐ | Chain the security groups | 3 | `Enter` → *Security group `sg-app`* → `Enter` | "A CIDR trusts an address. A group trusts a role. The forgotten VM has the address, not the role." |
| 12 | The castle: defense in depth | 4 | `Enter` → address: *new address* → `Enter` → untick *SG `sg-db`* → `Enter` | "Count the walls in front of each attack. The forgotten VM has one. A deny list only knows yesterday's attackers." |

## Suggested paths

- **Cloud Practitioner, Discovery Day** (≈ 10 min): 1 → 2 → 3 → 4.
- **Security Essentials, module 4** (≈ 15 min): 6 → 7 → 8 → 11 → 12. Short (8 min): 7 → 8 → 11.
- **Technical Essentials, Architecting** (≈ 20 min): 1 → 2 → 4 → 5 → 7 → 10 → 11.

Security Essentials, minute by minute (15 min):

1. **0:00 Scene 6.** `Enter`: the scanner reaches the shop. "A security group can't refuse one
   range." Add rule 90, `Enter`: shop, bastion and NAT all stopped at the same ACL.
2. **3:00 Scene 7.** "The team tightens the public ACL." Ask: will orders still work? `Enter`. The
   order dies *on the way back*. Click the order: the trace shows port 50432. Switch to *Nothing
   missing*, `Enter`.
3. **7:00 Scene 8.** "Same scanner, the team adds the deny as rule 150." Ask, `Enter`. Look at the
   table: rule 100 matched first. Switch to 90.
4. **10:00 Scene 11.** "A test VM, forgotten in the app subnet." `Enter`: it reads the database.
   Switch to `sg-app`, `Enter`.
5. **13:00 Scene 12.** The walls table: every attack meets two or three walls, except the forgotten
   VM. New address: one wall less. Say the point.

Cut order when time runs short: scene 12 (say the point aloud), then scene 6 (keep rule 90 for
scene 8).

## Fallback

The `fallback/en/` and `fallback/fr/` folders hold the menu and the 12 scenes, packets already sent,
in their default state, plus scene 11 once fixed (`14-sgChain-sg.png`, source `sg-app`). To regenerate them (headless Chrome, Chromium or Edge):

```bash
./make-fallback.sh                    # Linux, macOS, Git Bash
./make-fallback.sh --theme dark --width 1920
./make-fallback.sh --only naclStateless,castle
```

```powershell
powershell -ExecutionPolicy Bypass -File .\make-fallback.ps1
powershell -ExecutionPolicy Bypass -File .\make-fallback.ps1 -Theme dark
```

## How faithful is it?

| In the animation | In reality |
|---|---|
| Rules evaluated as on screen | Same rules as the documentation: longest prefix match; network ACL rules in ascending order, first match wins, final `*` deny; security groups allow only, all rules evaluated, stateful; the default network ACL allows everything |
| Ephemeral ports 50432, 40112, 23456, 61234... | Examples inside the documented ranges: Windows 49152-65535, Linux 32768-61000, NAT gateway and Elastic Load Balancing 1024-65535 |
| The packet goes SG → ACL → route → ACL → SG | The order of the checks is a reading aid. What matters, and what is real: which layer would refuse it |
| One ALB node per AZ, the customer lands on AZ a | DNS returns the load balancer nodes of the enabled zones; cross-zone load balancing is on for an ALB |
| RDS fails over at once | RDS Multi-AZ fails over automatically, in about a minute or two, not instantly |
| AZ a is "down", everything in it stops | A real zone incident is often partial |
| The NAT gateway of a dead zone stops | A NAT gateway is redundant inside its zone only; AWS recommends one per AZ |
| A deleted NAT gateway leaves a `blackhole` route | The route stays in the table with the state `blackhole` until you remove it |
| "No public IP: the IGW can't translate it" | An instance needs a public IPv4 address (or an Elastic IP) and a route to the IGW to reach the internet |
| Security group connection tracking | Real, with nuances: a flow allowed by `0.0.0.0/0` both ways on all ports is not tracked, and removing a rule does not cut tracked connections |
| The scanner and its range | Example ranges from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) |

Deliberately not shown: IPv6 and egress-only internet gateways, VPC endpoints (mentioned as a fact),
AWS WAF and Shield in front of the ALB, VPC Flow Logs, prefix lists, Network Firewall, Transit
Gateway, the security group rule quotas.

## Questions you'll get

- **"Why not just security groups?"** They can't deny, and they're per interface: you can't push a
  range away from a whole subnet with one rule. The ACL is the coarse outer wall, the security group
  the precise door.
- **"Why not just ACLs?"** They're stateless (a rule for each direction, ephemeral ports included),
  ordered, and they can't tell two instances of the same subnet apart (scene 11).
- **"Does a NAT gateway protect my instances?"** It never accepts a connection started from the
  internet, yes. It's not a firewall for what goes out: an instance can still reach any address.
- **"If I remove a security group rule, are open connections cut?"** Not for tracked connections:
  they continue. Untracked flows are cut at once.
- **"What about the default VPC?"** Its subnets are public (route to an IGW, public IPs by default),
  with the default ACL that allows everything: scene 9 is its everyday risk.

## Going further

- Pairs with: [quick-demo-elb-asg-visuals](https://github.com/ariel-tchougang/quick-demo-elb-asg-visuals)
  (the same Coffee Shop, load balancing) and
  [quick-demo-breach-rewind-visuals](https://github.com/ariel-tchougang/quick-demo-breach-rewind-visuals)
  (defense in depth at the account level).
- [Control subnet traffic with network ACLs](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)
  and [custom network ACLs, ephemeral ports](https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html)
- [Security groups](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)
  and [security group connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html)
- [Compare security groups and network ACLs](https://docs.aws.amazon.com/vpc/latest/userguide/infrastructure-security.html)
- [Route tables](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Route_Tables.html),
  [internet gateways](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html),
  [NAT gateways](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html)
- [RDS Multi-AZ](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZSingleStandby.html)

## Under the hood

```
index.html             the page; applies the theme before first paint
assets/network.js      the network and its rules: routes, ACLs, security groups, IGW, NAT, AZs (no DOM)
assets/scenes.js       the 12 scenes: controls, how they change the network, verdicts, castle walls
assets/i18n.js         every text in English and French
assets/app.js          the map (SVG), packet animation, traces, rule tables, navigation, keyboard
assets/styles.css      day and night themes
tests/                 node --test: one test per VPC behaviour, every scene, the translations
make-fallback.sh/.ps1  screenshots of the menu and the 12 scenes into fallback/<lang>/
docs/                  README screenshots (docs/fr/ for the French README)
```

Run the tests (Node 18 or later, nothing to install):

```bash
node --test
```

The whole network is one object, `baseConfig()` in `assets/network.js`; each scene changes a copy of
it in `apply()` (`assets/scenes.js`).

## License

[MIT](LICENSE)
