# Forensic mémoire Windows — Lab « RedLine » (CyberDefenders)

> Analyse d'un dump mémoire d'un poste Windows compromis : identification du processus malveillant, reconstitution des actions de l'attaquant et explication de la façon dont il a pu contourner le système de détection d'intrusion réseau (NIDS).

| | |
|---|---|
| **Plateforme** | CyberDefenders (Blue Team Labs) |
| **Catégorie** | Memory Forensics / Endpoint Forensics (Windows) |
| **Preuve analysée** | `MemoryDump.mem` |
| **Outils principaux** | Volatility 3 (2.28.0), Kali Linux, `strings`, `grep` |
| **Résultat** | 7 questions sur 7 résolues |
| **Auteure** | ALI Assanatou — Licence Sécurité Informatique, IFRI (Université d'Abomey-Calavi) |

---

## Sommaire

1. [Résumé exécutif](#1-résumé-exécutif)
2. [Contexte, objectifs et lecture du scénario](#2-contexte-objectifs-et-lecture-du-scénario)
3. [Preuve et intégrité](#3-preuve-et-intégrité)
4. [Méthodologie et plugins utilisés](#4-méthodologie-et-plugins-utilisés)
5. [Synthèse des résultats](#5-synthèse-des-résultats)
6. [Analyse détaillée](#6-analyse-détaillée)
7. [Chronologie reconstituée](#7-chronologie-reconstituée)
8. [Synthèse : comment l'attaquant a procédé](#8-synthèse--comment-lattaquant-a-procédé)
9. [Indicateurs de compromission](#9-indicateurs-de-compromission)
10. [Correspondance MITRE ATT&CK](#10-correspondance-mitre-attck)
11. [Limites de l'analyse](#11-limites-de-lanalyse)
12. [Recommandations et traces à supprimer](#12-recommandations-et-traces-à-supprimer)
13. [Conclusion](#13-conclusion)
14. [Annexe : reproduire l'analyse](#14-annexe--reproduire-lanalyse)

---

## 1. Résumé exécutif

Le dump a été capturé le **21 mai 2023 à 23:02:39 UTC** sur un poste **Windows 10** (build 19041) utilisé par le compte **`Tammam`**. L'analyse montre que :

- un programme **`oneetx.exe`** (PID 5896) s'exécute depuis un dossier aléatoire de `Temp`, **`C:\Users\Tammam\AppData\Local\Temp\c3912af058\oneetx.exe`** ; il contient en mémoire un **exécutable complet caché dans une zone `PAGE_EXECUTE_READWRITE`** ;
- il a lancé un processus enfant, **`rundll32.exe`** (PID 7732) ;
- un client VPN, **`Outline.exe`** (PID 6724), a démarré **`tun2socks.exe`** (PID 4628), un composant qui fait passer le trafic de la machine par un tunnel ;
- à 23:01:22, **`oneetx.exe` a contacté `77.91.124.20` en HTTP (port 80)** et la page **`http://77.91.124.20/store/games/index.php`** figure dans la mémoire.

Le fait que la communication du malware passe **à l'intérieur d'un tunnel VPN chiffré** explique pourquoi un NIDS placé sur le réseau n'a pas pu l'analyser (voir la [synthèse](#8-synthèse--comment-lattaquant-a-procédé)).

## 2. Contexte, objectifs et lecture du scénario

**Scénario.** En tant que membre de l'équipe Blue Team, il faut analyser un dump mémoire (avec Redline et Volatility) pour retracer les étapes de l'attaquant, déterminer **comment il a contourné le NIDS**, identifier la famille du logiciel malveillant et ses caractéristiques, puis identifier et supprimer les traces laissées.

**Questions du lab :** processus suspect, processus enfant, protection mémoire de la région suspecte, processus VPN, IP de l'attaquant, URL du fichier PHP, chemin de l'exécutable malveillant.

**Comment les questions se rattachent au scénario :**

| Ce que demande le scénario | Questions qui y répondent |
|---|---|
| Retracer les étapes de l'attaquant | Q1, Q2, Q3 (le malware et ce qu'il a lancé), Q5, Q6 (ses communications) |
| Comprendre le contournement du NIDS | Q4 (le tunnel VPN), Q5 (la destination réelle) |
| Identifier et supprimer les traces | Q7 (le chemin du fichier à supprimer), plus les IOC |
| Famille du malware et caractéristiques | Non couvert par les 7 questions : voir les [limites](#11-limites-de-lanalyse) |

Ce rapport a été réalisé avec **Volatility 3** uniquement ; l'outil Redline n'a pas été utilisé.

## 3. Preuve et intégrité

| Élément | Valeur |
|---|---|
| Archive `106-RedLine.zip` — SHA256 | `bf360cf8b6ecaf46dd0e894a6aed481e059d0ff3a6de2edcaa610fe20f9b454e` |
| Fichier `MemoryDump.mem` — SHA256 | `2b3cedfd0b0573e174ab97d38f8cde09fa7c8d3154205cde514aee6e7cc4c9d2` |

L'archive est protégée par un mot de passe fourni par la plateforme.

![Hachage de l'archive, extraction et hachage du dump](screenshots/redline_q00_hash_extraction.png)

> **Remarque.** La commande `file` décrit le dump comme « Windows Event Trace Log ». C'est une **erreur de détection** : `file` se base sur les premiers octets du fichier, alors que `MemoryDump.mem` est une image mémoire brute. Volatility la lit correctement (couche `FileLayer`), ce que confirme `windows.info`.

**Informations système** (`windows.info`) :

| Élément | Valeur |
|---|---|
| Outil | Volatility 3 Framework 2.28.0 |
| Système | Windows 10, build 19041, 64 bits |
| Processeurs | 4 |
| Racine système | `C:\Windows` |
| **Heure de capture** | **2023-05-21 23:02:39 UTC** |

![windows.info](screenshots/redline_q00_windows_info.png)

## 4. Méthodologie et plugins utilisés

| Étape | Objectif | Outil |
|---|---|---|
| 1 | Vérifier l'intégrité, identifier le système, fixer l'heure de capture | `sha256sum`, `file`, `windows.info` |
| 2 | Voir qui a lancé quoi et d'où | `windows.pstree` |
| 3 | Isoler les processus liés (enfants, parents) | `windows.pslist` + `grep` |
| 4 | Détecter du code injecté et sa protection mémoire | `windows.malware.malfind` |
| 5 | Retrouver les connexions réseau | `windows.netscan` |
| 6 | Retrouver des traces textuelles (URL) dans la mémoire | `strings` + `grep` |

### À quoi servent les plugins et comment lire leur sortie

**`windows.info` : la carte d'identité du dump.**
Il indique le système, la version et l'**heure de capture** (`SystemTime`). Sa réussite prouve aussi que Volatility a trouvé les bons symboles. L'heure de capture sert de repère pour situer tous les événements.

**`windows.pstree` : l'arbre des processus.**
Il montre **qui a lancé qui** (les enfants sont décalés sous leur parent, marqués par `*`). Au-delà du PID et du PPID, les colonnes utiles ici sont :
- `CreateTime` : l'heure de lancement ;
- `Wow64` : `True` pour un programme 32 bits sur un système 64 bits ;
- `Audit` / `Path` : le **chemin complet de l'exécutable**, ce qui permet de repérer un programme lancé depuis un dossier inhabituel (`Temp`, `AppData`).

C'est le bon premier plugin : un malware se repère souvent à son **emplacement** et à sa **filiation**, avant même d'analyser son contenu.

**`windows.pslist` : la liste à plat des processus.**
Même information que `pstree`, mais avec des colonnes simples (`PID`, `PPID`, `CreateTime`, `ExitTime`). Combiné à `grep`, il permet de **retrouver tous les processus d'un PID donné** (parents et enfants). Un `ExitTime` renseigné signifie que le processus **s'était déjà terminé** à la capture, ce que `pstree` ne met pas autant en avant.

**`windows.malware.malfind` : le détecteur de code caché.**
Il cherche, dans la mémoire des processus, des zones **à la fois lisibles, modifiables et exécutables**, qui ne correspondent à aucun fichier sur le disque (ce qui est typique d'une injection de code). Colonnes à retenir :

| Colonne | Signification |
|---|---|
| `Start VPN` / `End VPN` | Début et fin de la zone (VPN = *Virtual Page Number*, sans rapport avec un VPN réseau) |
| `Tag` | `VadS` : zone privée, allouée par le processus lui-même |
| **`Protection`** | Droits de la zone ; `PAGE_EXECUTE_READWRITE` = exécutable **et** modifiable |
| `PrivateMemory` | `1` : pas chargée depuis un fichier |
| `Notes` | `MZ header` : la zone commence par la signature d'un exécutable Windows |

Le désassemblage affiché sous l'hexdump n'a aucun sens quand la zone débute par un en-tête `MZ` (l'outil lit des données comme du code) : il ne faut pas en tirer de conclusion.

**`windows.netscan` : les connexions réseau.**
Il trouve les connexions et ports **par balayage de la mémoire**, y compris des connexions **déjà fermées** (état `CLOSED`) dont la trace reste en mémoire. Colonnes : adresses et ports locaux et distants, état TCP, PID et propriétaire. L'UDP n'a pas d'état (pas de connexion). Un `CLOSED` signifie « terminée avant la capture », pas « jamais établie ».

**`strings` + `grep` : les traces textuelles.**
Ce ne sont pas des plugins Volatility. `strings` extrait tous les textes lisibles d'un fichier ; `grep` filtre ceux qui contiennent l'adresse IP. Utile pour retrouver une **URL complète** que `netscan` ne donne pas (il ne connaît que l'IP et le port). Limite : `strings` lit par défaut l'ASCII, pas l'UTF-16 courant sous Windows (option `-e l`).

**Les deux adresses locales à connaître**
- `192.168.190.141` : la **vraie carte réseau** de la machine.
- `10.0.85.2` : une **carte virtuelle**, vraisemblablement celle du tunnel. C'est par elle que sortent les connexions de `oneetx.exe`.

## 5. Synthèse des résultats

| # | Question | Réponse | Source principale |
|---|---|---|---|
| 1 | Processus suspect | **`oneetx.exe`** (PID 5896) | `windows.pstree` |
| 2 | Processus enfant | **`rundll32.exe`** (PID 7732) | `windows.pstree` / `pslist` |
| 3 | Protection mémoire | **`PAGE_EXECUTE_READWRITE`** | `windows.malware.malfind` |
| 4 | Processus du VPN | **`Outline.exe`** (PID 6724), parent de `tun2socks.exe` (PID 4628) | `windows.pslist` |
| 5 | IP de l'attaquant | **`77.91.124.20`** (port 80) | `windows.netscan` |
| 6 | URL du fichier PHP | **`http://77.91.124.20/store/games/index.php`** | `strings` + `grep` |
| 7 | Chemin de l'exécutable | **`C:\Users\Tammam\AppData\Local\Temp\c3912af058\oneetx.exe`** | `windows.pstree` |

## 6. Analyse détaillée

### Q1 — Processus suspect

**Méthode.** Lecture de l'arbre des processus : `vol -f MemoryDump.mem windows.pstree`.

**Constat.** Dans la partie de l'arbre capturée, les processus système sont lancés depuis `C:\Windows\System32` ; un seul s'exécute depuis un dossier utilisateur :

| PID | PPID | Nom | Création (UTC) | Wow64 | Chemin |
|---|---|---|---|---|---|
| **5896** | 8844 | **`oneetx.exe`** | 2023-05-21 22:30:56 | True | `…\Users\Tammam\AppData\Local\Temp\c3912af058\oneetx.exe` |

![pstree](screenshots/redline_q01_pstree_oneetx.png)

**Réponse.** **`oneetx.exe`**.

**Analyse.**
- Le programme est lancé depuis un **dossier aléatoire de `Temp`** (`c3912af058`), un emplacement où un logiciel légitime installé ne s'exécute normalement pas.
- Son nom n'est pas celui d'un programme connu.
- `Wow64 = True` : c'est un programme **32 bits** sur un système 64 bits.
- Il apparaît en haut de l'arbre (sans `*`) : son parent, le PID 8844, ne figure plus dans la liste, il s'était vraisemblablement terminé.
- Les résultats de `malfind` (Q3) et du réseau (Q5) confirment qu'il s'agit bien du processus malveillant.

---

### Q2 — Processus enfant du processus suspect

**Méthode.** Recherche des processus qui ont pour parent le PID 5896 : `vol -f MemoryDump.mem windows.pstree | grep 5896`.

**Constat.**

| PID | PPID | Nom | Création (UTC) | Chemin |
|---|---|---|---|---|
| 7732 | **5896** | **`rundll32.exe`** | 2023-05-21 22:31:53 | `\Windows\SysWOW64\rundll32.exe` |

![Processus enfant](screenshots/redline_q02_enfant_rundll32.png)

**Réponse.** **`rundll32.exe`**.

**Analyse.**
- `rundll32.exe` est un programme Windows légitime qui sert à **exécuter une fonction contenue dans une DLL**. Les malwares l'utilisent pour exécuter du code sans lancer de nouvel exécutable.
- Il est situé dans `SysWOW64` : c'est la version **32 bits**, cohérente avec le parent 32 bits.
- Il a été lancé **57 secondes** après le parent : le malware a d'abord démarré, puis a exécuté un composant supplémentaire.

---

### Q3 — Protection mémoire de la région suspecte

**Méthode.** `vol -f MemoryDump.mem windows.malware.malfind --pid 5896`.

**Constat.**

| Champ | Valeur |
|---|---|
| Zone | `0x400000` → `0x437fff` (224 Ko, 56 pages de 4 Ko) |
| Tag | `VadS` (mémoire privée) |
| **Protection** | **`PAGE_EXECUTE_READWRITE`** |
| Notes | `MZ header` (hexdump débutant par `4d 5a`) |

![malfind](screenshots/redline_q03_malfind_rwx.png)

**Réponse.** **`PAGE_EXECUTE_READWRITE`**.

**Analyse.**
- Un programme normal sépare ses droits : son code est **exécutable mais non modifiable**, ses données sont modifiables mais non exécutables. Une zone qui cumule les trois droits permet d'**écrire du code puis de l'exécuter**.
- L'en-tête `MZ` indique qu'un **exécutable Windows complet** est présent dans cette zone privée, sans fichier d'origine sur le disque.
- Cela correspond à une technique d'**injection de code** ou à un programme **« emballé »** qui se déchiffre en mémoire pour échapper aux antivirus. Le dump ne permet pas de dire laquelle.
- `0x400000` est l'adresse de base habituelle d'un exécutable 32 bits.

---

### Q4 — Processus responsable de la connexion VPN

**Méthode.** Identification de `tun2socks.exe` dans `windows.pslist`, puis recherche de son parent : `vol -f MemoryDump.mem windows.pslist | grep 6724`.

**Constat.**

| PID | PPID | Nom | Création (UTC) | Fin (UTC) |
|---|---|---|---|---|
| 6724 | 3580 | **`Outline.exe`** | 2023-05-21 22:36:09 | 2023-05-21 23:01:24 |
| 4224 | 6724 | `Outline.exe` | 22:36:23 | 23:01:24 |
| 4628 | 6724 | `tun2socks.exe` | 22:40:10 | 23:01:24 |

![pslist — tun2socks](screenshots/redline_q04_pslist_tun2socks.png)

![Parent de tun2socks](screenshots/redline_q04_parent_outline.png)

**Réponse.** **`Outline.exe`** (PID 6724), le client VPN qui a lancé `tun2socks.exe`.

**Analyse.**
- `tun2socks.exe` est un composant qui **transforme le trafic de la machine en flux de proxy** : c'est lui qui, dans un client VPN, fait passer les applications par le tunnel. Sur le réseau, il communique avec le serveur du tunnel (`38.121.43.65:443`, voir `netscan`).
- Il n'est pas le logiciel VPN lui-même : celui-ci est son **parent**, `Outline.exe`. D'après la documentation publique, Outline est une application VPN fondée sur Shadowsocks (connaissance générale, non vérifiée dans le dump).
- Les trois processus se sont **terminés à la même seconde (23:01:24)**, soit environ 1 min 15 avant la capture : le VPN a été **arrêté peu avant le dump**.

---

### Q5 — Adresse IP de l'attaquant

**Méthode.** `vol -f MemoryDump.mem windows.netscan`, puis recherche des connexions du PID 5896 vers une adresse publique.

**Constat.**

| Local | Distant | État | PID | Processus | Créée (UTC) |
|---|---|---|---|---|---|
| `10.0.85.2:55462` | **`77.91.124.20:80`** | CLOSED | **5896** | `oneetx.exe` | 2023-05-21 23:01:22 |
| `192.168.190.141:55433` | `38.121.43.65:443` | CLOSED | 4628 | `tun2socks.exe` | 2023-05-21 23:00:02 |

![netscan](screenshots/redline_q05_netscan_ip.png)

**Réponse.** **`77.91.124.20`**.

**Analyse.**
- C'est une adresse **publique** (elle n'appartient à aucune plage privée), contactée par le **processus injecté**, en **HTTP clair (port 80)**.
- La connexion est `CLOSED` : elle a eu lieu et a été terminée avant la capture.
- `oneetx.exe` émet depuis l'adresse **virtuelle** `10.0.85.2`, c'est-à-dire **à travers le tunnel**, alors que `tun2socks.exe` utilise la vraie carte (`192.168.190.141`) pour joindre le serveur du tunnel `38.121.43.65:443`.

---

### Q6 — URL complète du fichier PHP

**Méthode.** Les URL ne sont pas dans `netscan`. Recherche dans le texte de la mémoire : `strings MemoryDump.mem | grep 77.91.124.20`.

**Constat.** Plusieurs occurrences, dont :

```
http://77.91.124.20/store/games/index.php
http://77.91.124.20/DSC01491/
```

Les autres lignes (`/stor`, `/store/gamel`, `/store/games/i`) sont des **fragments tronqués** de la même URL.

![strings](screenshots/redline_q06_strings_url_php.png)

**Réponse.** **`http://77.91.124.20/store/games/index.php`**.

**Analyse.**
- L'adresse IP suffit pour filtrer : l'URL complète est revenue plusieurs fois, ce qui renforce sa fiabilité.
- Le chemin `/store/games/index.php` n'est pas celui d'un site réel : il ressemble à une **page de commande** (panneau de contrôle) du serveur de l'attaquant, souvent contactée par HTTP.
- L'occurrence `http://77.91.124.20/DSC01491/` (nom ressemblant à un fichier photo) est un artefact supplémentaire, **non expliqué**, à examiner.

---

### Q7 — Chemin d'accès complet de l'exécutable malveillant

**Méthode.** Lecture de la colonne du chemin dans la sortie de `windows.pstree` (déjà obtenue).

**Constat.** `\Device\HarddiskVolume3\Users\Tammam\AppData\Local\Temp\c3912af058\oneetx.exe`

![Chemin de l'exécutable](screenshots/redline_q07_chemin_oneetx.png)

**Réponse.** **`C:\Users\Tammam\AppData\Local\Temp\c3912af058\oneetx.exe`**.

**Analyse.**
- `\Device\HarddiskVolume3` est la notation interne du volume système, qui correspond à `C:` : les processus Windows de la même sortie sont sur ce même volume.
- Le chemin contient le nom de l'utilisateur (`Tammam`) : le programme s'exécutait dans **son profil**, donc avec ses droits.
- C'est le fichier et le dossier à **supprimer** lors du nettoyage (voir les recommandations).

## 7. Chronologie reconstituée

Toutes les heures sont en UTC (source : `windows.pstree`, `windows.pslist`, `windows.netscan`, `windows.info`).

| Heure | Événement |
|---|---|
| 22:26:54 – 22:27:38 | Démarrage du système (`Registry`, `System`, `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`…) |
| **22:30:56** | **Lancement de `oneetx.exe`** (PID 5896, parent 8844) depuis `Temp\c3912af058` |
| **22:31:53** | **`rundll32.exe`** (PID 7732), enfant de `oneetx.exe` |
| 22:36:09 | Lancement du client VPN `Outline.exe` (PID 6724, parent 3580) |
| 22:36:23 | Second `Outline.exe` (PID 4224, enfant de 6724) |
| 22:40:10 | Lancement de `tun2socks.exe` (PID 4628, enfant de 6724) |
| 23:00:02 | Connexion `tun2socks.exe` → `38.121.43.65:443` (serveur du tunnel) |
| **23:01:22** | **`oneetx.exe` → `77.91.124.20:80`** (HTTP) à travers le tunnel |
| 23:01:24 | **Arrêt d'`Outline.exe` et de `tun2socks.exe`** |
| 23:02:39 | **Capture de la mémoire** |

## 8. Synthèse : comment l'attaquant a procédé

### 8.1 Le déroulement, étape par étape

1. **Exécution du malware.** À 22:30:56, `oneetx.exe` démarre depuis un dossier aléatoire de `Temp` dans le profil de `Tammam`. On ignore **comment** il est arrivé là : son parent (PID 8844) n'apparaît plus dans la liste (Q1, Q7).
2. **Code caché en mémoire.** Le processus contient un **exécutable complet dans une zone privée `PAGE_EXECUTE_READWRITE`**. Le vrai code malveillant n'est donc pas lisible dans un fichier sur le disque, ce qui gêne les antivirus (Q3).
3. **Exécution d'un composant.** 57 secondes plus tard, `oneetx.exe` lance `rundll32.exe` (version 32 bits), un moyen discret d'exécuter du code porté par une DLL (Q2).
4. **Mise en place du tunnel.** À 22:36, le client VPN `Outline.exe` démarre, puis `tun2socks.exe` à 22:40. Dès lors, le trafic des applications emprunte la **carte virtuelle `10.0.85.2`** et est encapsulé vers le serveur `38.121.43.65` sur le port 443 (Q4).
5. **Communication avec le serveur de l'attaquant.** À 23:01:22, `oneetx.exe` émet une requête **HTTP en clair** vers `77.91.124.20`, sur la page `/store/games/index.php` (Q5, Q6).
6. **Arrêt du tunnel.** Deux secondes plus tard (23:01:24), tous les processus du VPN se terminent. La capture est faite 75 secondes après.

### 8.2 Pourquoi le NIDS n'a rien vu

```
oneetx.exe ──HTTP :80 (en clair)──> [carte virtuelle 10.0.85.2]
                                         │
                       tun2socks.exe : encapsule et chiffre
                                         │
                                         ▼
          [carte réelle 192.168.190.141] ──HTTPS :443──> 38.121.43.65 ──> 77.91.124.20
                       │
              NIDS : ne voit que du trafic chiffré
              vers 38.121.43.65, pas la requête HTTP
```

| Ce que le NIDS aurait pu détecter | Ce qui l'en empêche |
|---|---|
| La requête HTTP `GET/POST /store/games/index.php` vers `77.91.124.20` (signature, IP connue) | Elle est **à l'intérieur du tunnel chiffré** : le NIDS ne la voit pas |
| Une connexion vers `77.91.124.20` | La destination visible du réseau est `38.121.43.65:443`, qui ressemble à du trafic web chiffré |
| Un exécutable malveillant circulant sur le réseau ou écrit sur le disque | Le code est **déchiffré directement en mémoire** |

Ce contournement est une **interprétation** cohérente avec les éléments du dump (deux adresses locales différentes, `tun2socks`, connexion du malware par la carte virtuelle). Le dump ne montre pas le contenu du trafic et n'identifie pas le propriétaire du serveur `38.121.43.65`.

### 8.3 Lien entre les réponses et le scénario

| Objectif du scénario | Ce qui est établi | Ce qui reste à établir |
|---|---|---|
| Retracer les étapes de l'attaquant | Processus malveillant (Q1), enfant (Q2), code injecté (Q3), destination et page contactée (Q5, Q6) | Le vecteur initial (qui a lancé `oneetx.exe` ?) |
| Comprendre le contournement du NIDS | Un tunnel VPN (`Outline.exe` → `tun2socks.exe`) a porté le trafic du malware (Q4, Q5) | Si l'attaquant a installé le VPN lui-même ou s'il existait déjà (le parent d'`Outline.exe`, PID 3580, n'a pas été examiné) |
| Identifier et supprimer les traces | Le fichier et le dossier à supprimer (Q7), les IOC réseau (Q5, Q6) | Les mécanismes de persistance (tâches planifiées, clés `Run`) |
| Famille du malware et caractéristiques | Caractéristiques observées : exécution depuis `Temp`, code en mémoire, enfant `rundll32`, requêtes vers un `index.php` | La **famille** : à confirmer en hachant `oneetx.exe` et en consultant VirusTotal |

## 9. Indicateurs de compromission

| Type | Valeur | Remarque |
|---|---|---|
| Fichier | `C:\Users\Tammam\AppData\Local\Temp\c3912af058\oneetx.exe` | Exécutable malveillant |
| Dossier | `C:\Users\Tammam\AppData\Local\Temp\c3912af058\` | Dossier aléatoire à supprimer |
| Processus | `oneetx.exe` PID 5896 (parent 8844) ; `rundll32.exe` PID 7732 | 32 bits, session utilisateur |
| Mémoire | `0x400000`–`0x437fff`, `PAGE_EXECUTE_READWRITE`, en-tête `MZ` | Exécutable injecté |
| Adresse IP | `77.91.124.20`, port 80 | Serveur contacté par le malware |
| URL | `http://77.91.124.20/store/games/index.php` | Page contactée |
| URL (à examiner) | `http://77.91.124.20/DSC01491/` | Artefact non expliqué |
| Adresse IP | `38.121.43.65`, port 443 | Serveur du tunnel (`tun2socks.exe`) |
| Processus VPN | `Outline.exe` PID 6724 et 4224 ; `tun2socks.exe` PID 4628 | Tunnel utilisé |
| Réseau interne | `10.0.85.2` (virtuelle), `192.168.190.141` (réelle) | Adresses du poste |
| Compte | `Tammam` | Profil dans lequel le malware s'exécutait |

## 10. Correspondance MITRE ATT&CK

| Constat | Tactique | Technique |
|---|---|---|
| Exécutable dans une zone privée `PAGE_EXECUTE_READWRITE` | Defense Evasion | **T1055** — Process Injection *(probable, sous-technique non établie)* |
| `rundll32.exe` lancé comme processus enfant | Defense Evasion | **T1218.011** — System Binary Proxy Execution: Rundll32 *(probable)* |
| Requêtes HTTP vers un `index.php` | Command and Control | **T1071.001** — Application Layer Protocol: Web Protocols |
| Trafic encapsulé dans un tunnel (`Outline.exe`, `tun2socks.exe`) | Command and Control | **T1572** — Protocol Tunneling *(interprétation)* |

## 11. Limites de l'analyse

- **Famille non établie.** Le hachage de `oneetx.exe` n'a pas été calculé ni soumis à VirusTotal. La famille et les capacités exactes du malware restent à confirmer. Le programme n'a pas été désassemblé.
- **Vecteur initial inconnu.** Le parent de `oneetx.exe` (PID 8844) n'est plus présent, et celui d'`Outline.exe` (PID 3580) n'a pas été examiné. On ne sait pas comment le malware est arrivé ni qui a installé le VPN.
- **Rôle du VPN.** L'interprétation d'un tunnel utilisé pour échapper au NIDS repose sur les adresses et processus observés, pas sur le contenu du trafic.
- **Horodatages réseau.** Certaines lignes de `netscan` d'anciennes connexions fermées ont une date de création antérieure au démarrage du processus qui les possède (par exemple 22:00 pour `tun2socks.exe`, lancé à 22:40) : ces dates de sockets fermés sont peu fiables. Les heures de lancement des processus (`pslist`) ont été préférées.
- **Seconde instance.** `netscan` montre aussi des sockets UDP au nom de `oneetx.exe` pour le PID 5480 (22:39:47). Ce processus n'a pas été analysé.
- **Recherche de texte.** `strings` sans l'option UTF-16 peut manquer des occurrences ; l'URL trouvée est cohérente entre plusieurs occurrences.
- **Persistance non vérifiée.** Les tâches planifiées, clés de registre et services n'ont pas été examinés.

## 12. Recommandations et traces à supprimer

**Confinement**
1. Isoler le poste du réseau et conserver la mémoire et le disque comme preuves.
2. Bloquer `77.91.124.20` et `38.121.43.65` (pare-feu, proxy).
3. Rechercher ces adresses et le nom `oneetx.exe` dans les journaux et sur les autres postes.
4. Réinitialiser les identifiants du compte `Tammam` et des services auxquels il accède.

**Traces à supprimer (après acquisition des preuves)**
1. Terminer `oneetx.exe` (PID 5896) et `rundll32.exe` (PID 7732).
2. Supprimer `C:\Users\Tammam\AppData\Local\Temp\c3912af058\` et son contenu.
3. Rechercher et supprimer la persistance : tâches planifiées, clés `Run`/`RunOnce`, services, dossier de démarrage.
4. Vérifier l'origine du client VPN `Outline.exe` : le désinstaller s'il n'est pas autorisé.
5. Réinstaller le poste si un doute persiste sur son intégrité.

**Prévention et détection**
1. Alerter sur l'exécution de programmes depuis `AppData\Local\Temp`.
2. Surveiller les clients VPN et proxy non autorisés (`tun2socks.exe`, cartes réseau virtuelles).
3. Détecter les zones mémoire `PAGE_EXECUTE_READWRITE` avec un EDR.
4. Inspecter le trafic sortant au niveau du poste (EDR) et pas seulement du réseau, puisque le chiffrement du tunnel aveugle le NIDS.

## 13. Conclusion

Le dump montre un programme malveillant, `oneetx.exe`, exécuté depuis `Temp`, qui cache un exécutable dans une zone mémoire `PAGE_EXECUTE_READWRITE`, lance `rundll32.exe` et contacte `77.91.124.20` par HTTP. Cette communication passe par un tunnel mis en place par `Outline.exe` et `tun2socks.exe`, ce qui explique que le NIDS n'ait vu que du trafic chiffré vers `38.121.43.65:443`.

Ce lab m'a permis de pratiquer la reconstitution d'une intrusion à partir de la seule mémoire : identifier un processus par son emplacement et sa filiation, détecter du code injecté, relier les connexions réseau aux processus, retrouver une URL dans la mémoire, et distinguer dans le rapport les faits établis, les interprétations et les points à confirmer.

## 14. Annexe : reproduire l'analyse

```bash
# Préparation
sha256sum 106-RedLine.zip
unzip 106-RedLine.zip                  # mot de passe fourni par la plateforme
cd temp_extract_dir
sha256sum MemoryDump.mem
vol -f MemoryDump.mem windows.info

# Q1, Q7 — arbre des processus et chemins
vol -f MemoryDump.mem windows.pstree

# Q2 — enfants du processus suspect
vol -f MemoryDump.mem windows.pstree | grep 5896

# Q3 — région mémoire suspecte
vol -f MemoryDump.mem windows.malware.malfind --pid 5896

# Q4 — VPN
vol -f MemoryDump.mem windows.pslist | grep -i -E "tun2socks|outline"
vol -f MemoryDump.mem windows.pslist | grep 6724

# Q5 — connexions réseau
vol -f MemoryDump.mem windows.netscan | grep -E "5896|4628"

# Q6 — URL dans la mémoire
strings MemoryDump.mem | grep 77.91.124.20
strings -a -e l MemoryDump.mem | grep 77.91.124.20     # variante UTF-16

# Pour aller plus loin (famille du malware)
mkdir -p dump
vol -o dump -f MemoryDump.mem windows.malware.malfind --pid 5896 --dump
sha256sum dump/*                                       # puis recherche sur VirusTotal
```

**Structure du dossier du rapport**

```
labs/memory-forensics/cyberdefenders-redline/
├── README.md
└── screenshots/
    ├── redline_q00_hash_extraction.png
    ├── redline_q00_windows_info.png
    ├── redline_q01_pstree_oneetx.png
    ├── redline_q02_enfant_rundll32.png
    ├── redline_q03_malfind_rwx.png
    ├── redline_q04_pslist_tun2socks.png
    ├── redline_q04_parent_outline.png
    ├── redline_q05_netscan_ip.png
    ├── redline_q06_strings_url_php.png
    └── redline_q07_chemin_oneetx.png
```

---

*Rapport rédigé à des fins pédagogiques à partir d'un lab CyberDefenders. Les noms et événements sont ceux d'un scénario fictif.*
