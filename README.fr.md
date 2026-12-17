# La sécurité du VPC, paquet par paquet

🇬🇧 [English version](README.md)

**En ligne :** <https://ariel-tchougang.github.io/quick-demo-vpc-security-visuals/?lang=fr> (GitHub Pages, la même page ; une copie locale marche aussi hors ligne).

**Budget :** 2 à 4 minutes par scène ; 10 minutes pour le parcours Cloud Practitioner, 15 pour le
parcours Security Essentials. **Le message :** *un paquet franchit jusqu'à cinq points de contrôle
(table de routage, ACL réseau, groupe de sécurité, passerelle Internet, passerelle NAT), et un seul
point fermé suffit à l'arrêter. La sécurité, c'est savoir quel point de contrôle fait quoi.*

Le Coffee Shop prend ses commandes en ligne dans un VPC sur deux zones de disponibilité : un
répartiteur de charge et des passerelles NAT dans des sous-réseaux publics, l'appli dans des
sous-réseaux privés, la base de données dans des sous-réseaux isolés. Dix flux circulent sur la
carte : quatre doivent passer (une commande, un paiement par carte, les mises à jour, l'admin en
SSH), cinq doivent être arrêtés (un scanner, une base qui appelle dehors, une VM oubliée), et la
boutique elle-même est publique exprès. Chacune des 12 scènes part d'un réseau bien construit et
casse ou change une seule chose. La salle devine, puis les paquets partent.

Pas de compte AWS, pas de réseau, rien à installer : une page statique qui s'ouvre par double-clic,
hors ligne.

> [!WARNING]
> Ceci est une animation, pas un client AWS. Les règles (plus long préfixe, ACL réseau ordonnées et
> sans état, groupes de sécurité avec état qui ne savent qu'autoriser, passerelles NAT zonales, IP
> publiques) viennent de la documentation Amazon VPC et sont calculées par un moteur de règles.
> Adresses, ports et identifiants de ressources sont des exemples.

| Scène 2 : une zone de disponibilité tombe | Scène 7 : l'ACL qui oublie |
|---|---|
| ![AZ a en panne : les commandes passent, la NAT unique emporte les appels vers Internet](docs/fr/03-az.png) | ![La réponse au client est bloquée par l'ACL publique](docs/fr/08-naclStateless.png) |
| **Scène 11 : chaîner les groupes de sécurité** | **Scène 12 : le château fort** |
| ![La VM oubliée atteint la base grâce à une règle CIDR](docs/fr/12-sgChain.png) | ![Les murs entre chaque attaque et sa cible](docs/fr/13-castle.png) |

Mode nuit, scène 8 (la règle 150 arrive trop tard) :

![Scène 8 en mode nuit](docs/fr/09-naclOrder-dark.png)

**Public :** AWS Security Essentials (module 4 : VPC, ACL réseau, groupes de sécurité, défense en
profondeur, avant le Lab 2), Cloud Practitioner Essentials et AWS Discovery Day (scènes 1 à 4),
Technical Essentials et Architecting on AWS (tout le menu, par blocs). Aucun prérequis au-delà de
« un VPC est un réseau privé dans AWS ».

## Lancer la page

Double-cliquez sur `index.html` (Chrome, Edge ou Firefox), ou servez le dossier depuis n'importe quel
hébergement statique.

| Adresse | Ouvre |
|---|---|
| `index.html#menu` | Le menu : 12 scènes, leur message, les parcours suggérés, les dix flux |
| `index.html#az` (`plan`, `igw`, `nat`, `routes`, `naclProtect`, `naclStateless`, `naclOrder`, `sgExpose`, `sgStateful`, `sgChain`, `castle`) | Cette scène |
| `?set=nat:perAz,db:single` | La scène avec ces contrôles (`<contrôle>:<valeur>` ; les murs du château prennent `true` ou `false`) |
| `?sel=payment` | Sélectionne ce flux (trace et règles) |
| `?lang=fr` ou `?lang=en` | Force la langue (sinon celle mémorisée, puis celle du navigateur) |
| `?theme=dark` ou `?theme=light` | Force le thème (sinon celui mémorisé, puis celui du système) |
| `?run=1` | Paquets déjà envoyés, résultats affichés (utilisé pour les captures) |
| `?auto=1` | Écran d'attente : chaque scène dans son état par défaut, puis avec son premier contrôle changé, en boucle |

Clavier : `←` `→` scènes, `1` à `9` aller à une scène, `0` scène 10, `Entrée` envoie les paquets,
`R` réinitialise la scène, `Origine` le menu. Changer un contrôle masque les résultats jusqu'au
prochain envoi : le temps pour la salle de deviner. Cliquez sur un flux (ou `Entrée` sur sa ligne)
pour voir sa trace et les règles qu'il a touchées, et le rejouer seul.

## La veille

1. Ouvrez la page sur la machine de projection, choisissez la langue et le thème (mode jour pour une
   salle claire), vérifiez le zoom : la mise en page tient à 1280 px et à 110-125 %.
2. Vérifiez les emojis de la carte (Windows 10 les a tous ; un carré vide signale un glyphe manquant).
3. Jouez votre parcours une fois. `R` remet une scène dans son état par défaut, toujours le cas cassé.
4. Copiez le dossier sur une clé USB, avec `fallback/` (le menu et les 12 scènes, EN et FR).

## La carte

| À l'écran | Dans AWS |
|---|---|
| Le cadre bleu, `VPC 10.0.0.0/16` | Un VPC, son CIDR |
| Deux colonnes en pointillés, AZ a et AZ b | Deux zones de disponibilité |
| Bandes verte, bleue, violette | Sous-réseaux publics, privés et isolés (deux de chaque, un par AZ) |
| `rt-public: 0.0.0.0/0 → igw` sur un sous-réseau | La route par défaut de sa table. Public = une route vers une passerelle Internet |
| 🌐 IGW | La passerelle Internet attachée au VPC |
| L'axe pointillé et Ⓡ | Le routeur du VPC (la route `local`) |
| Barres orange au bord des sous-réseaux | L'ACL réseau du sous-réseau, vérifiée à l'entrée et à la sortie |
| Anneau vert pointillé autour d'un nœud | Son groupe de sécurité (sur l'interface réseau) |
| ⚖️ nœud ALB, 🔀 passerelle NAT, 🗝️ bastion, ☕ appli, 🗄️ RDS, 🕵️ VM oubliée | Les ressources, avec la fin de leur IP privée |
| Point bleu (ou orange pour une attaque) | La requête ; il devient vert au retour (la réponse) |
| ✖ | Là où le flux s'est arrêté. Le tableau dit quelle couche et quelle règle |

Les dix flux :

| Flux | Chemin | Attendu |
|---|---|---|
| ☕ Commander un café | Client → ALB :443 → appli :8080 → RDS :3306, et retour | Passe |
| 💳 Débiter la carte | Appli → passerelle NAT → API de paiement :443 | Passe |
| 📦 Installer les mises à jour | Appli → passerelle NAT → miroir de paquets :443 | Passe |
| 🗝️ Admin en SSH | Bureau (192.0.2.10) → bastion :22 | Passe |
| 🤖 Scanner la boutique | Scanner → ALB :443 | Public exprès (bloqué seulement quand une scène refuse la plage) |
| 🤖 Forcer le SSH | Scanner → bastion :22 | Arrêté |
| 🤖 Atteindre l'appli en direct | Scanner → appli :22 | Arrêté |
| 🤖 Frapper à la NAT | Scanner → passerelle NAT :22 | Arrêté |
| 🗄️ La base appelle dehors | RDS → Internet :443 | Arrêté |
| 🕵️ VM oubliée → base | VM de test dans un sous-réseau appli → RDS :3306 | Arrêté |

## Les 12 scènes

Chaque scène s'ouvre dans son état cassé (ou surprenant) : appuyez d'abord sur `Entrée`, puis suivez
le chemin de clics.

| # | Scène | Min | Clics depuis l'état par défaut | Ce qu'on dit |
|---|---|---|---|---|
| 1 | Le réseau du Coffee Shop | 2 | `Entrée`, puis cliquez sur quelques flux | « Chaque paquet franchit des points de contrôle. Suivez la commande : sa réponse retraverse les ACL, pas les groupes de sécurité. » |
| 2 ⭐ | Une zone de disponibilité tombe | 4 | `Entrée` → Passerelles NAT : *Une par AZ* → `Entrée` → Base : *Mono-AZ* → `Entrée` | « ALB, appli et RDS Multi-AZ survivent. La NAT unique et le bastion unique, non : le multi-AZ ne protège que ce qu'on a dupliqué. » |
| 3 | Pas de passerelle Internet | 2 | `Entrée` → *Attachée* → `Entrée` | « Sans IGW, rien n'entre et rien ne sort, quelles que soient les IP publiques. L'intérieur du VPC marche toujours. » |
| 4 | Pas de passerelle NAT | 3 | `Entrée` → *Une par AZ* → `Entrée` | « Les commandes passent (elles entrent par l'ALB). Les appels sortants meurent. Et la NAT ne laisse jamais entrer personne. » |
| 5 | Une route se trompe | 4 | `Entrée` → *route vers l'IGW supprimée* → `Entrée` → *`rt-db → nat-a` ajoutée* → `Entrée` | « Sans IP publique, pas d'Internet même avec une route vers l'IGW. Sans route de retour, la requête arrive et la réponse se perd. Une route de trop : l'ACL tient encore. » |
| 6 | Une ACL réseau garde un sous-réseau | 3 | `Entrée` → Règle 90 : *Ajoutée* → `Entrée` → ACL base : *par défaut* → `Entrée` | « Seule l'ACL sait refuser, pour tout le sous-réseau d'un coup. L'ACL par défaut autorise tout : la table de routage est le dernier mur. » |
| 7 ⭐ | L'ACL qui oublie | 4 | `Entrée` → *`acl-app` entrant* → `Entrée` → *Rien ne manque* → `Entrée` | « La requête est entrée, la réponse est morte : une réponse est un nouveau paquet, vers le port 50432. Sans état, c'est une règle pour chaque sens. » |
| 8 ⭐ | La règle 150 arrive trop tard | 3 | `Entrée` → *90* → `Entrée` | « La première qui correspond gagne. La règle 100 autorisait le 443 de partout, la 150 n'a jamais été lue. » |
| 9 | SSH ouvert au monde entier | 3 | `Entrée` → *Depuis le bureau* → `Entrée` | « L'ACL laissait entrer le port 22 : le groupe de sécurité était le seul verrou. Mieux : pas de port 22 du tout, Session Manager. » |
| 10 | La base sans règle sortante | 3 | `Entrée` → `sg-app` sortant : *Aucune règle* → `Entrée` | « Aucune règle sortante sur la base, et la commande passe : la réponse est suivie. Les règles sortantes ne régissent que ce que l'interface ouvre. » |
| 11 ⭐ | Chaîner les groupes de sécurité | 3 | `Entrée` → *Groupe de sécurité `sg-app`* → `Entrée` | « Un CIDR fait confiance à une adresse. Un groupe fait confiance à un rôle. La VM oubliée a l'adresse, pas le rôle. » |
| 12 | Le château fort : la défense en profondeur | 4 | `Entrée` → adresse : *adresse neuve* → `Entrée` → décochez *SG `sg-db`* → `Entrée` | « Comptez les murs devant chaque attaque. La VM oubliée n'en a qu'un. Une liste de refus ne connaît que les attaquants d'hier. » |

## Parcours suggérés

- **Cloud Practitioner, Discovery Day** (≈ 10 min) : 1 → 2 → 3 → 4.
- **Security Essentials, module 4** (≈ 15 min) : 6 → 7 → 8 → 11 → 12. Court (8 min) : 7 → 8 → 11.
- **Technical Essentials, Architecting** (≈ 20 min) : 1 → 2 → 4 → 5 → 7 → 10 → 11.

Security Essentials, minute par minute (15 min) :

1. **0:00 Scène 6.** `Entrée` : le scanner atteint la boutique. « Un groupe de sécurité ne sait pas
   refuser une plage. » Ajoutez la règle 90, `Entrée` : boutique, bastion et NAT arrêtés par la même
   ACL.
2. **3:00 Scène 7.** « L'équipe resserre l'ACL publique. » Demandez : les commandes vont-elles encore
   passer ? `Entrée`. La commande meurt *au retour*. Cliquez sur la commande : la trace montre le
   port 50432. Passez à *Rien ne manque*, `Entrée`.
3. **7:00 Scène 8.** « Même scanner, l'équipe ajoute le refus en règle 150. » Demandez, `Entrée`.
   Regardez la table : la règle 100 a correspondu d'abord. Passez à 90.
4. **10:00 Scène 11.** « Une VM de test, oubliée dans le sous-réseau appli. » `Entrée` : elle lit la
   base. Passez à `sg-app`, `Entrée`.
5. **13:00 Scène 12.** Le tableau des murs : chaque attaque rencontre deux ou trois murs, sauf la VM
   oubliée. Adresse neuve : un mur de moins. Dites le message.

Ordre de coupe si le temps manque : la scène 12 (dites le message à voix haute), puis la scène 6
(gardez la règle 90 pour la scène 8).

## Plan B

Les dossiers `fallback/en/` et `fallback/fr/` contiennent le menu et les 12 scènes, paquets déjà
envoyés, dans leur état par défaut, plus la scène 11 corrigée (`14-sgChain-sg.png`, source `sg-app`). Pour les régénérer (Chrome, Chromium ou Edge sans interface) :

```bash
./make-fallback.sh                    # Linux, macOS, Git Bash
./make-fallback.sh --theme dark --width 1920
./make-fallback.sh --only naclStateless,castle
```

```powershell
powershell -ExecutionPolicy Bypass -File .\make-fallback.ps1
powershell -ExecutionPolicy Bypass -File .\make-fallback.ps1 -Theme dark
```

## Quelle fidélité ?

| Dans l'animation | En réalité |
|---|---|
| Règles évaluées comme à l'écran | Mêmes règles que la documentation : plus long préfixe ; règles d'ACL par numéro croissant, la première qui correspond gagne, refus final `*` ; groupes de sécurité en autorisations seulement, toutes les règles évaluées, avec état ; l'ACL par défaut autorise tout |
| Ports éphémères 50432, 40112, 23456, 61234... | Des exemples dans les plages documentées : Windows 49152-65535, Linux 32768-61000, passerelle NAT et Elastic Load Balancing 1024-65535 |
| Le paquet passe SG → ACL → route → ACL → SG | L'ordre des vérifications est une aide à la lecture. Ce qui compte, et qui est réel : quelle couche le refuserait |
| Un nœud ALB par AZ, le client arrive dans l'AZ a | Le DNS renvoie les nœuds du répartiteur dans les zones activées ; la répartition entre zones est active pour un ALB |
| RDS bascule tout de suite | RDS Multi-AZ bascule automatiquement, en une à deux minutes environ, pas instantanément |
| L'AZ a est « en panne », tout s'y arrête | Un vrai incident de zone est souvent partiel |
| La passerelle NAT d'une zone morte s'arrête | Une passerelle NAT n'est redondante que dans sa zone ; AWS recommande une par AZ |
| Une passerelle NAT supprimée laisse une route `blackhole` | La route reste dans la table avec l'état `blackhole` jusqu'à ce que vous la retiriez |
| « Pas d'IP publique : l'IGW ne peut pas la traduire » | Une instance a besoin d'une adresse IPv4 publique (ou d'une IP Elastic) et d'une route vers l'IGW pour joindre Internet |
| Suivi des connexions par les groupes de sécurité | Réel, avec des nuances : un flux autorisé par `0.0.0.0/0` dans les deux sens sur tous les ports n'est pas suivi, et retirer une règle ne coupe pas les connexions suivies |
| Le scanner et sa plage | Plages d'exemple de la RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) |

Volontairement absent : IPv6 et les passerelles Internet de sortie uniquement, les points de
terminaison VPC (cités dans un fait), AWS WAF et Shield devant l'ALB, les journaux de flux VPC, les
listes de préfixes, Network Firewall, Transit Gateway, les quotas de règles des groupes de sécurité.

## Les questions qu'on vous posera

- **« Pourquoi pas seulement des groupes de sécurité ? »** Ils ne savent pas refuser, et ils sont par
  interface : impossible de repousser une plage de tout un sous-réseau en une règle. L'ACL est le
  rempart grossier, le groupe de sécurité la porte précise.
- **« Pourquoi pas seulement des ACL ? »** Elles sont sans état (une règle pour chaque sens, ports
  éphémères compris), ordonnées, et elles ne distinguent pas deux instances du même sous-réseau
  (scène 11).
- **« Une passerelle NAT protège-t-elle mes instances ? »** Elle n'accepte jamais une connexion
  ouverte depuis Internet, oui. Ce n'est pas un pare-feu pour ce qui sort : une instance peut encore
  joindre n'importe quelle adresse.
- **« Si je retire une règle de groupe de sécurité, les connexions ouvertes sont-elles coupées ? »**
  Pas les connexions suivies : elles continuent. Les flux non suivis sont coupés tout de suite.
- **« Et le VPC par défaut ? »** Ses sous-réseaux sont publics (route vers une IGW, IP publiques par
  défaut), avec l'ACL par défaut qui autorise tout : la scène 9 est son risque quotidien.

## Pour aller plus loin

- Va avec : [quick-demo-elb-asg-visuals](https://github.com/ariel-tchougang/quick-demo-elb-asg-visuals)
  (le même Coffee Shop, la répartition de charge) et
  [quick-demo-breach-rewind-visuals](https://github.com/ariel-tchougang/quick-demo-breach-rewind-visuals)
  (la défense en profondeur au niveau du compte).
- [Contrôler le trafic des sous-réseaux avec les ACL réseau](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)
  et [ACL personnalisées, ports éphémères](https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html)
- [Groupes de sécurité](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)
  et [suivi des connexions](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html)
- [Comparer groupes de sécurité et ACL réseau](https://docs.aws.amazon.com/vpc/latest/userguide/infrastructure-security.html)
- [Tables de routage](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Route_Tables.html),
  [passerelles Internet](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html),
  [passerelles NAT](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html)
- [RDS Multi-AZ](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZSingleStandby.html)

## Sous le capot

```
index.html             la page ; applique le thème avant le premier affichage
assets/network.js      le réseau et ses règles : routes, ACL, groupes de sécurité, IGW, NAT, AZ (sans DOM)
assets/scenes.js       les 12 scènes : contrôles, ce qu'ils changent au réseau, verdicts, murs du château
assets/i18n.js         tous les textes en anglais et en français
assets/app.js          la carte (SVG), l'animation des paquets, les traces, les tables de règles, la navigation, le clavier
assets/styles.css      thèmes jour et nuit
tests/                 node --test : un test par comportement du VPC, chaque scène, les traductions
make-fallback.sh/.ps1  captures du menu et des 12 scènes dans fallback/<langue>/
docs/                  captures des README (docs/fr/ pour le README français)
```

Lancer les tests (Node 18 ou plus, rien à installer) :

```bash
node --test
```

Tout le réseau tient dans un objet, `baseConfig()` dans `assets/network.js` ; chaque scène en modifie
une copie dans `apply()` (`assets/scenes.js`).

## Licence

[MIT](LICENSE)
