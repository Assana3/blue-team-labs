# 🛡️ SIEM Lab — Wazuh + Docker

Labo de détection d'intrusions entièrement conteneurisé : infrastructure vulnérable simulée, chaîne d'attaque réaliste (MITRE ATT&CK), et détection de chaque étape avec Wazuh, jusqu'à l'écriture d'une règle de corrélation personnalisée.

> ⚠️ **Environnement isolé, destiné uniquement à l'apprentissage.** Ne jamais exposer ces identifiants ou cette configuration sur un réseau de production.

## 🎯 Compétences démontrées

- Déploiement d'un SIEM (Wazuh) en conteneurs
- Ingestion et **normalisation** de logs (rsyslog, formats BSD/ISO 8601)
- Écriture et **corrélation** de règles de détection
- **Infrastructure as Code** avec Docker (reproductibilité totale)
- Diagnostic et résolution de pannes réseau/applicatives

## 🏗️ Architecture

```mermaid
flowchart LR
  subgraph attack["attack_net 172.30.10.0/24"]
    A[Attaquant<br/>nmap · hydra · gobuster · sshpass<br/>172.30.10.10]
  end
  subgraph target["target_net 172.30.20.0/24"]
    W[WEB<br/>nginx :80<br/>172.30.20.10]
    S[SSH<br/>OpenSSH :22<br/>compte weakuser<br/>172.30.20.11]
  end
  subgraph sup["supervision_net 172.30.30.0/24"]
    M[Wazuh Manager]
    IDX[Indexer]
    DASH[Dashboard<br/>https://localhost]
  end
  R[Routeur<br/>ip_forward<br/>172.30.10.254 / 172.30.20.254]
  A --> R --> W
  R --> S
  W -.->|agent 019| M
  S -.->|agent 020| M
  M --> IDX --> DASH
```

| Réseau | CIDR | Rôle | Isolation |
|---|---|---|---|
| `attack_net` | 172.30.10.0/24 | Attaquant ↔ routeur | L'attaquant n'accède aux cibles que via le routeur |
| `target_net` | 172.30.20.0/24 | Routeur ↔ cibles | Les cibles ne voient pas l'attaquant directement |
| `supervision_net` | 172.30.30.0/24 | Cibles ↔ Wazuh | Canal de télémétrie isolé des réseaux "sales" |

## 📋 Prérequis

- Docker Engine ≥ 24 + Docker Compose v2 (plugin `docker compose`)
- ~4 Go de RAM libres pour la stack Wazuh
- Aucun port hôte occupé sur 443, 9200, 55000 (bindés sur 127.0.0.1)
- Git

```bash
docker --version && docker compose version
```

## 🚀 Démarrage pas à pas (runbook)

Suivez dans l'ordre : chaque étape se termine par une vérification.

**Étape 0 — Cloner le dépôt**

```bash
git clone https://github.com/Assana3/blue-team-labs.git
cd blue-team-labs/projects/siem-lab
```

**Étape 1 — Lancer Wazuh (manager / indexer / dashboard)**

```bash
cd wazuh/single-node
# Si les certificats SSL ne sont PAS dans config/wazuh_indexer_ssl_certs/ :
#   docker compose -f generate-indexer-certs.yml run --rm generator
docker compose -f docker-compose.yml -f ../override.yml up -d
cd ../..
```

✅ Vérification (attendre ~60 s que l'indexer s'initialise) :

```bash
docker compose -f wazuh/single-node/docker-compose.yml -f wazuh/override.yml ps
```

→ Les 3 conteneurs `wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard` doivent être `Up`.

**Étape 2 — Lancer le labo (routeur, cibles, attaquant)**

```bash
docker compose up -d --build
```

⚠️ Toujours lancer le labo **après** Wazuh : les agents se connectent au démarrage du conteneur. Si Wazuh n'est pas encore prêt, ils échouent puis se reconnectent seuls (`time-reconnect: 60`).

✅ Vérification :

```bash
docker compose ps
```

→ `router`, `attacker`, `web`, `ssh` en `Up`.

**Étape 3 — Enregistrer les agents Wazuh (première fois uniquement)**

Au premier lancement, les volumes `ssh_etc` / `web_etc` sont vides : pas encore de `client.keys`.

```bash
docker compose exec ssh /var/ossec/bin/agent-auth -m wazuh.manager -A ssh
docker compose exec web /var/ossec/bin/agent-auth -m wazuh.manager -A web
docker compose exec ssh /var/ossec/bin/wazuh-control restart
docker compose exec web /var/ossec/bin/wazuh-control restart
```

✅ Vérification (depuis le manager) :

```bash
docker compose -f wazuh/single-node/docker-compose.yml -f wazuh/override.yml exec wazuh.manager /var/ossec/bin/agent_control -l
```

→ `ID: 019, Name: web, Active` et `ID: 020, Name: ssh, Active`.

💡 Ces clés sont persistées dans les volumes nommés `ssh_etc` / `web_etc` : après un simple `down`/`up` ou un redémarrage de la VM, ne refaites pas cette étape, les agents se reconnectent seuls.

**Étape 4 — Créer le compte faible sur la cible SSH**

```bash
docker compose exec ssh sh -c 'useradd -m -s /bin/bash weakuser && echo "weakuser:password123" | chpasswd'
```

⚠️ Ce compte est volontairement **non pérennisé** dans l'image (un mot de passe faible codé en dur dans une image Docker est une mauvaise pratique). À recréer après chaque `docker compose down -v`.

**Étape 5 — Lancer le scénario d'attaque**

```bash
docker compose exec attacker bash /attacks/run_attack.sh
```

Le dossier `attacks/` de l'hôte est monté dans `/attacks` du conteneur via `docker-compose.yml` : aucun `docker cp` nécessaire.

✅ Vérification : le script s'achève sur `SCÉNARIO D'ATTAQUE TERMINÉ.` et Hydra affiche `1 valid password found`.

**Étape 6 — Consulter les alertes**

Ouvrir `https://localhost` (certificat auto-signé → accepter l'avertissement). Connexion : `admin` / mot de passe du labo.

Onglet **Threat Hunting → Discover**, filtre :
