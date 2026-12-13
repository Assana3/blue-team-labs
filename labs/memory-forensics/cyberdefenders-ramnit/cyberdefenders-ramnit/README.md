# Forensic mémoire Windows — Lab « Ramnit » (CyberDefenders)

> Analyse d'un dump mémoire d'un poste de travail après une alerte du système de détection d'intrusion : identification du processus malveillant, de ses connexions réseau, de son binaire et de l'infrastructure associée.

| | |
|---|---|
| **Plateforme** | CyberDefenders (Blue Team Labs) |
| **Catégorie** | Memory Forensics / Endpoint Forensics (Windows) |
| **Preuve analysée** | `memory.dmp` (crash dump Windows 64 bits) |
| **Outils principaux** | Volatility 3 (2.28.0), Kali Linux, `sha1sum`, `objdump`, IPinfo, VirusTotal |
| **Résultat** | 7 questions sur 7 résolues |
| **Auteure** | ALI Assanatou — Licence Sécurité Informatique, IFRI (Université d'Abomey-Calavi) |

---

## Sommaire

1. [Résumé exécutif](#1-résumé-exécutif)
2. [Contexte et objectifs](#2-contexte-et-objectifs)
3. [Preuve et intégrité](#3-preuve-et-intégrité)
4. [Méthodologie et outils](#4-méthodologie-et-outils)
5. [Synthèse des résultats](#5-synthèse-des-résultats)
6. [Analyse détaillée](#6-analyse-détaillée)
7. [Chronologie reconstituée](#7-chronologie-reconstituée)
8. [Indicateurs de compromission](#8-indicateurs-de-compromission)
9. [Correspondance MITRE ATT&CK](#9-correspondance-mitre-attck)
10. [Limites de l'analyse](#10-limites-de-lanalyse)
11. [Recommandations](#11-recommandations)
12. [Conclusion](#12-conclusion)
13. [Annexe : reproduire l'analyse](#13-annexe--reproduire-lanalyse)

---

## 1. Résumé exécutif

Le dump provient d'un poste **Windows 10** (adresse `192.168.19.133`) capturé le **1ᵉʳ février 2024 à 19:54:11 UTC**. L'analyse met en évidence un processus **`ChromeSetup.exe`** (PID 4628) qui se fait passer pour l'installateur du navigateur Chrome. Il s'exécute depuis le dossier **Téléchargements** de l'utilisateur `alex` (`C:\Users\alex\Downloads\ChromeSetup.exe`), a démarré environ 28 secondes après le démarrage du système et, **une seconde plus tard**, tente de se connecter à l'adresse **`58.64.204.181`** sur le port **5202** (serveur localisé à **Hong Kong**).

Le binaire extrait de la mémoire a pour **SHA1 `280c9d36039f9432433893dee6126d72b9112ad2`** et une date de compilation au **1ᵉʳ décembre 2019, 08:36:04 UTC**. Sur VirusTotal, ce hachage est lié au domaine **`dnsnb8.net`** (hôte `ddos.dnsnb8.net`, port 799), qui distribue des archives `.rar`.

## 2. Contexte et objectifs

**Scénario.** Le système de détection d'intrusion (IDS) a signalé une activité suspecte sur un poste de travail, laissant supposer une infection par un logiciel malveillant. Un dump mémoire a été réalisé. Il faut analyser ce dump, retracer les actions du malware et rédiger un rapport des principales conclusions.

**Questions du lab :** nom du processus, chemin de l'exécutable, IP contactée, ville associée à cette IP, SHA1 du binaire, date de compilation, domaine lié.

## 3. Preuve et intégrité

| Élément | Valeur |
|---|---|
| Archive `159-Ramnit.zip` — SHA256 | `ed8aaeed1c77153180ac5f3b588233043a7f3da6dbd0913566a8effb2a1dadc1` |
| Fichier `memory.dmp` — SHA256 | `928134a5e56f9bd1837a9d1c4cd83d4ede1482c2c07825a8805bc4ee99fc4506` |
| Type (`file`) | MS Windows 64bit crash dump, version 15.19041, 4 processeurs, DumpType 0x1, 1 048 576 pages |
| Taille approximative | 4 Go (1 048 576 pages de 4 Ko) |

L'archive est protégée par un mot de passe fourni par la plateforme.

![Hachage de l'archive](screenshots/ramnit_q00_hash_archive.png)

![Extraction, hachage et type du dump](screenshots/ramnit_q00_extraction_hash_dump.png)

**Informations système** (`windows.info`) :

| Élément | Valeur |
|---|---|
| Outil | Volatility 3 Framework 2.28.0 |
| Système | Windows 10, build 19041 (`19041.1.amd64fre.vb_release.1912`), 64 bits |
| Processeurs | 4 |
| Racine système | `C:\Windows` |
| **Heure de capture** | **2024-02-01 19:54:11 UTC** |

![windows.info](screenshots/ramnit_q00_windows_info.png)

## 4. Méthodologie et outils

| Étape | Action | Plugin / outil |
|---|---|---|
| 1 | Vérification d'intégrité et identification du dump | `sha256sum`, `file`, `windows.info` |
| 2 | Inventaire des processus, repérage du suspect | `windows.pslist` |
| 3 | Chemin exact de l'exécutable | `windows.cmdline` |
| 4 | Connexions réseau du processus | `windows.netstat` |
| 5 | Géolocalisation de l'IP distante | IPinfo |
| 6 | Extraction du binaire et calcul du hachage | `windows.dumpfiles`, `sha1sum` |
| 7 | Date de compilation | `objdump -x` |
| 8 | Domaine associé | VirusTotal (recherche par SHA1) |

## 5. Synthèse des résultats

| # | Question | Réponse | Source principale |
|---|---|---|---|
| 1 | Processus malveillant | **`ChromeSetup.exe`** (PID 4628) | `windows.pslist` |
| 2 | Chemin de l'exécutable | **`C:\Users\alex\Downloads\ChromeSetup.exe`** | `windows.cmdline` |
| 3 | IP contactée | **`58.64.204.181`** (port 5202) | `windows.netstat` |
| 4 | Ville associée à l'IP | **Hong Kong** | IPinfo |
| 5 | SHA1 du binaire | **`280c9d36039f9432433893dee6126d72b9112ad2`** | `windows.dumpfiles` + `sha1sum` |
| 6 | Date et heure de compilation | **1ᵉʳ décembre 2019, 08:36:04 (UTC)** | `objdump -x` |
| 7 | Domaine lié | **`dnsnb8.net`** (hôte `ddos.dnsnb8.net`) | VirusTotal |

## 6. Analyse détaillée

### Q1 — Processus malveillant

**Méthode.** Lecture de la liste des processus avec `windows.pslist` et recherche d'un processus qui n'a pas sa place sur le système.

```bash
vol -f memory.dmp windows.pslist
```

**Constat.** La liste contient les processus système habituels (`System`, `smss.exe`, `csrss.exe`, `winlogon.exe`, `services.exe`, `lsass.exe`, `svchost.exe`…), puis une ligne se détache :

| PID | PPID | Nom | Création (UTC) | Session | Wow64 |
|---|---|---|---|---|---|
| **4628** | 4568 | **`ChromeSetup.ex`** | 2024-02-01 19:48:50 | 1 | **True** |

![pslist](screenshots/ramnit_q01_pslist_chromesetup.png)

**Réponse.** **`ChromeSetup.exe`** (le nom est tronqué à `ChromeSetup.ex` dans `pslist`, car Windows limite ce champ à 15 caractères ; le nom complet apparaît à la question suivante).

**Analyse.**
- Il n'y a **aucune raison** qu'un installateur de navigateur tourne en permanence, 28 secondes après le démarrage de la machine.
- `Wow64 = True` indique un programme **32 bits** sur un système 64 bits.
- Aucune date de fin n'est renseignée (`ExitTime = N/A`) : le processus était **toujours actif** à la capture, environ 5 minutes après son lancement.

---

### Q2 — Chemin exact de l'exécutable

**Méthode.** Lecture de la ligne de commande du processus 4628.

```bash
vol -f memory.dmp windows.cmdline | grep 4628
```

**Constat.**

```
4628  ChromeSetup.ex  "C:\Users\alex\Downloads\ChromeSetup.exe"
```

![cmdline](screenshots/ramnit_q02_cmdline_chemin.png)

**Réponse.** **`C:\Users\alex\Downloads\ChromeSetup.exe`**.

**Analyse.** Le fichier se trouve dans le dossier **Téléchargements** du profil de l'utilisateur **`alex`**. Un programme issu d'un téléchargement qui s'exécute automatiquement peu après le démarrage est typique d'un fichier lancé par l'utilisateur ou installé pour persister. Le nom imite l'installateur légitime de Chrome (technique de **déguisement**).

---

### Q3 — Adresse IP contactée

**Méthode.** Examen des connexions réseau avec `windows.netstat` et filtrage sur le PID 4628.

```bash
vol -f memory.dmp windows.netstat
```

**Constat.**

| Local | Distant | État | PID | Processus | Créée (UTC) |
|---|---|---|---|---|---|
| `192.168.19.133:49682` | **`58.64.204.181:5202`** | **SYN_SENT** | **4628** | `ChromeSetup.exe` | 2024-02-01 19:48:51 |

![netstat](screenshots/ramnit_q03_netstat_ip_58_64_204_181.png)

**Réponse.** **`58.64.204.181`**.

**Analyse.**
- La connexion a été initiée **une seconde après** le lancement du processus.
- L'état **`SYN_SENT`** signifie que la machine a envoyé sa demande de connexion mais **n'a pas reçu de réponse** : la connexion n'a pas abouti au moment de la capture, d'où la formulation du lab : « a **tenté** de se connecter ».
- Le **port 5202** n'est pas un port courant du web ni d'un service standard : c'est un indice de communication hors norme.
- Les autres connexions de la liste (`svchost.exe`, `WWAHost.exe`) passent par les ports 80 et 443, comme du trafic courant de Windows ; elles n'ont pas été retenues.

---

### Q4 — Ville associée à l'adresse IP

**Méthode.** Recherche de `58.64.204.181` sur IPinfo.

**Constat.**

| Champ | Valeur |
|---|---|
| Localisation | **Hong Kong (HK)** |
| ASN | AS17444 — HKBN Enterprise Solutions Limited |
| Société | NWT iDC Data Service |
| Plage | 58.64.204.0/24 |

![IPinfo](screenshots/ramnit_q04_ipinfo_hong_kong.png)

**Réponse.** **Hong Kong**.

**Analyse.** L'adresse appartient à un fournisseur d'hébergement (centre de données). La géolocalisation d'une IP reste **approximative** : elle indique l'emplacement déclaré du réseau, pas celui de l'attaquant.

---

### Q5 — Hachage SHA1 du fichier malveillant

**Méthode.** Extraction du binaire du processus depuis la mémoire avec `windows.dumpfiles`, puis calcul du hachage.

```bash
vol -f memory.dmp -o ./ windows.dumpfiles --pid 4628
sha1sum dump/file.0xca82b85325a0.0xca82b7e06c80.ImageSectionObject.ChromeSetup.exe.img
```

**Constat.** Plusieurs fichiers liés au processus ont été listés (DLL chargées comme `winmm.dll` ou `AcLayers.dll`). Pour `ChromeSetup.exe`, l'extraction de l'objet `DataSectionObject` a échoué (*Error dumping file*), mais celle de l'**`ImageSectionObject`** a réussi.

![dumpfiles et sha1sum](screenshots/ramnit_q05_dumpfiles_sha1.png)

**Réponse.** **`280c9d36039f9432433893dee6126d72b9112ad2`**.

**Analyse.** L'`ImageSectionObject` est l'**image de l'exécutable telle qu'elle est chargée en mémoire**. Elle peut différer légèrement du fichier présent sur le disque (alignement des sections, relocalisations), donc son hachage peut ne pas correspondre exactement à celui du fichier d'origine. Il reste utilisable comme identifiant, par exemple pour une recherche sur VirusTotal.

---

### Q6 — Date et heure de compilation

**Méthode.** Lecture de l'en-tête du fichier PE (en-tête des exécutables Windows) extrait, qui contient l'horodatage de compilation.

```bash
TZ=UTC objdump -x dump/file.0xca82b85325a0.0xca82b7e06c80.ImageSectionObject.ChromeSetup.exe.img | grep -i "time/date"
```

**Constat.** `Time/Date : Sun Dec 1 08:36:04 2019`

![objdump](screenshots/ramnit_q06_objdump_compilation.png)

**Réponse.** **1ᵉʳ décembre 2019, 08:36:04 (UTC)**.

**Analyse.** Le programme a été compilé plus de quatre ans avant la capture (février 2024), ce qui indique un échantillon **déjà ancien** qui circule. Cette date est écrite par le compilateur et peut être **falsifiée** : elle doit être considérée comme un indice, pas comme une preuve.

---

### Q7 — Domaine associé

**Méthode.** Recherche du hachage SHA1 sur VirusTotal, puis lecture de l'onglet *Relations*, section *Contacted URLs*.

**Constat.** Cinq URL contactées par des échantillons associés à ce hachage, toutes sur le même hôte :

```
http://ddos.dnsnb8.net:799/cj/k1.rar
http://ddos.dnsnb8.net:799/cj/k2.rar
http://ddos.dnsnb8.net:799/cj/k3.rar
http://ddos.dnsnb8.net:799/cj/k4.rar
http://ddos.dnsnb8.net:799/cj/k5.rar
```

Ces URL sont détectées comme malveillantes par 13 à 15 moteurs sur 92 environ.

![VirusTotal — URL contactées](screenshots/ramnit_q07_virustotal_domaine.png)

**Réponse.** **`dnsnb8.net`** (hôte complet : `ddos.dnsnb8.net`, port 799).

**Analyse.** Le programme récupère des archives `.rar` (`k1` à `k5`) sur un serveur dont le nom contient « ddos ». Le port **799** est lui aussi non standard. Ce domaine est à **bloquer** et à rechercher dans les journaux DNS et proxy de l'entreprise. Ces URL proviennent de l'analyse de l'échantillon par VirusTotal (consultation de novembre 2026) : elles ne sont pas visibles directement dans le dump.

## 7. Chronologie reconstituée

Toutes les heures sont en UTC (source : `windows.pslist`, `windows.netstat`, `windows.info`).

| Date et heure | Événement |
|---|---|
| 2024-02-01 19:48:15 – 19:48:23 | Démarrage du système (`Registry`, `System`, `smss.exe`, `csrss.exe`, `winlogon.exe`…) |
| 2024-02-01 19:48:49 | Démarrage de services (`svchost.exe`, `audiodg.exe`) |
| **2024-02-01 19:48:50** | **Création de `ChromeSetup.exe` (PID 4628, PPID 4568)** depuis `C:\Users\alex\Downloads\` |
| **2024-02-01 19:48:51** | **Tentative de connexion vers `58.64.204.181:5202`** (état `SYN_SENT`) |
| 2024-02-01 19:49:06 | Lancement de `SkypeApp.exe` (application Windows, non retenue) |
| 2024-02-01 19:54:11 | **Capture de la mémoire** ; `ChromeSetup.exe` est toujours actif |

## 8. Indicateurs de compromission

| Type | Valeur | Remarque |
|---|---|---|
| Fichier | `C:\Users\alex\Downloads\ChromeSetup.exe` | Faux installateur de Chrome |
| SHA1 (image mémoire) | `280c9d36039f9432433893dee6126d72b9112ad2` | `ImageSectionObject` du processus 4628 |
| Date de compilation | 2019-12-01 08:36:04 UTC | Horodatage PE |
| Processus | `ChromeSetup.exe` PID 4628, PPID 4568 | Session 1, 32 bits |
| Adresse IP | `58.64.204.181` | Hong Kong, AS17444 (HKBN Enterprise Solutions Limited) |
| Port | `5202` (IP) ; `799` (domaine) | Ports non standards |
| Domaine | `dnsnb8.net` | Hôte `ddos.dnsnb8.net` |
| URL | `http://ddos.dnsnb8.net:799/cj/k1.rar` à `k5.rar` | Archives distribuées (VirusTotal) |
| Poste | `192.168.19.133` | Adresse du poste analysé |
| Compte | `alex` | Profil dans lequel le fichier a été exécuté |

## 9. Correspondance MITRE ATT&CK

| Constat | Tactique | Technique |
|---|---|---|
| Exécution d'un fichier téléchargé par l'utilisateur | Execution | **T1204.002** — User Execution: Malicious File |
| Nom imitant l'installateur de Chrome | Defense Evasion | **T1036.005** — Match Legitimate Name or Location *(probable)* |
| Connexion vers le port 5202 | Command and Control | **T1571** — Non-Standard Port |
| Récupération d'archives sur `ddos.dnsnb8.net:799` | Command and Control | **T1105** — Ingress Tool Transfer *(d'après VirusTotal, non observé dans le dump)* |

## 10. Limites de l'analyse

- **Hachage de l'image mémoire.** Le SHA1 vient de l'`ImageSectionObject` : il peut différer de celui du fichier d'origine sur le disque. L'extraction du `DataSectionObject` a échoué.
- **Famille de malware non vérifiée.** Le nom du lab (Ramnit) oriente vers une famille connue, mais les étiquettes de famille VirusTotal du SHA1 n'ont pas été relevées dans cette analyse : cette attribution reste à confirmer.
- **Parent 4568.** Le processus parent n'a pas été analysé (arbre des processus non examiné) ; le vecteur d'infection initial n'est donc pas établi.
- **Connexion non aboutie.** La connexion était en `SYN_SENT` : aucun échange de données n'est démontré par le dump.
- **Date de compilation et géolocalisation.** L'horodatage PE peut être falsifié et la géolocalisation d'une IP est approximative.
- **Données VirusTotal évolutives.** Les URL et scores cités sont ceux consultés en novembre 2026 ; ils viennent d'échantillons liés au hachage, pas du dump lui-même.

## 11. Recommandations

**Confinement immédiat**
1. Isoler le poste `192.168.19.133` du réseau et conserver la mémoire et le disque comme preuves.
2. Bloquer `58.64.204.181` et le domaine `dnsnb8.net` (pare-feu, DNS, proxy).
3. Rechercher le hachage et le nom `ChromeSetup.exe` sur les autres postes (EDR, antivirus, inventaire).
4. Réinitialiser les identifiants de l'utilisateur `alex` par précaution.

**Prévention et détection**
1. Interdire l'exécution de programmes depuis le dossier **Téléchargements** (contrôle applicatif, AppLocker).
2. Alerter sur les connexions sortantes vers des **ports inhabituels** (ici 5202 et 799).
3. Surveiller les journaux DNS pour les domaines liés à cette menace.
4. Télécharger les logiciels uniquement depuis les **sites officiels** (pour Chrome, le site de Google) et sensibiliser les utilisateurs.

## 12. Conclusion

Le dump montre un faux installateur de Chrome, `ChromeSetup.exe`, exécuté depuis le dossier Téléchargements de l'utilisateur `alex` et lancé peu après le démarrage du poste. Une seconde après son lancement, il tente de joindre un serveur à Hong Kong (`58.64.204.181:5202`). Son hachage est associé sur VirusTotal au domaine `dnsnb8.net`, qui distribue des archives `.rar` depuis un port non standard.

Ce lab m'a permis de pratiquer l'identification d'un processus suspect (liste, ligne de commande, réseau), l'extraction d'un binaire depuis la mémoire, le calcul de hachages, la lecture de l'en-tête d'un exécutable et l'enrichissement par le renseignement sur la menace (IPinfo, VirusTotal), ainsi que la rédaction d'un rapport qui distingue les faits établis des points à confirmer.

## 13. Annexe : reproduire l'analyse

```bash
# Préparation
sha256sum 159-Ramnit.zip
unzip 159-Ramnit.zip                  # mot de passe fourni par la plateforme
cd temp_extract_dir
sha256sum memory.dmp && file memory.dmp

# Système
vol -f memory.dmp windows.info

# Q1 — processus
vol -f memory.dmp windows.pslist

# Q2 — chemin de l'exécutable
vol -f memory.dmp windows.cmdline | grep 4628

# Q3 — connexions réseau
vol -f memory.dmp windows.netstat

# Q5 — extraction du binaire et hachage
mkdir -p dump
vol -f memory.dmp -o dump/ windows.dumpfiles --pid 4628
sha1sum dump/file.*ChromeSetup.exe.img

# Q6 — date de compilation (en UTC)
TZ=UTC objdump -x dump/file.*ChromeSetup.exe.img | grep -i "time/date"
```

Q4 : recherche de l'IP sur IPinfo. Q7 : recherche du SHA1 sur VirusTotal, onglet *Relations*.

**Structure du dossier du rapport**

```
labs/memory-forensics/cyberdefenders-ramnit/
├── README.md
└── screenshots/
    ├── ramnit_q00_hash_archive.png
    ├── ramnit_q00_extraction_hash_dump.png
    ├── ramnit_q00_windows_info.png
    ├── ramnit_q01_pslist_chromesetup.png
    ├── ramnit_q02_cmdline_chemin.png
    ├── ramnit_q03_netstat_ip_58_64_204_181.png
    ├── ramnit_q04_ipinfo_hong_kong.png
    ├── ramnit_q05_dumpfiles_sha1.png
    ├── ramnit_q06_objdump_compilation.png
    └── ramnit_q07_virustotal_domaine.png
```

---

*Rapport rédigé à des fins pédagogiques à partir d'un lab CyberDefenders. Les noms et événements sont ceux d'un scénario fictif.*
