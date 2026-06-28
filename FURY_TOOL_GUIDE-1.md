# ⚡ FURY DIAGNOSTIC TOOL — MODE D'EMPLOI COMPLET

> **by KINGS | Cyberpunk Network Suite**  
> *SNI Tester · HTTP Method Checker · Security Audit*

---

## 📋 TABLE DES MATIÈRES

1. [Présentation](#présentation)
2. [Installation](#installation)
3. [Lancement](#lancement)
4. [Menu principal](#menu-principal)
5. [Module 1 — SNI TESTER](#module-1--sni-tester)
6. [Module 2 — HTTP METHOD CHECKER](#module-2--http-method-checker)
7. [Module 3 — HTTP FAST](#module-3--http-fast)
8. [Module 4 — FULL DIAGNOSTIC](#module-4--full-diagnostic)
9. [Module 5 — SECURITY AUDIT](#module-5--security-audit)
10. [Lire les résultats](#lire-les-résultats)
11. [Codes de statut HTTP](#codes-de-statut-http)
12. [Niveaux de sévérité](#niveaux-de-sévérité)
13. [Responsible Disclosure](#responsible-disclosure)
14. [FAQ Termux](#faq-termux)

---

## 🔷 Présentation

**FURY DIAGNOSTIC TOOL** est un outil de diagnostic réseau passif tournant entièrement en terminal.  
Il permet de :

- Analyser la configuration TLS/SNI d'un serveur
- Scanner les ports réseau d'un domaine
- Tester toutes les méthodes HTTP sur tous les ports
- Détecter les failles de sécurité pour signalement responsable

> **Passif uniquement.** Aucune exploitation, aucun brute force, aucune injection.

---

## ⚙️ Installation

### Sur Termux (Android)

```bash
# 1. Mise à jour des paquets
pkg update && pkg upgrade -y

# 2. Python
pkg install python -y

# 3. Dépendance Python
pip install rich

# 4. Placer le fichier dans ton répertoire
mv sni_tester.py ~/fury_tool.py
```

### Sur Linux / Kali

```bash
pip install rich
# ou
pip3 install rich --break-system-packages
```

---

## 🚀 Lancement

```bash
python sni_tester.py
```

C'est **tout**. Le menu interactif s'affiche automatiquement.  
Aucun argument à taper en ligne de commande.

---

## 🎮 Menu Principal

```
╔══════════════════════════════════════════════════════╗
║           SNI TESTER - FURY DIAGNOSTIC TOOL          ║
╚══════════════════════════════════════════════════════╝

  1  SNI TESTER           DNS + Ports + TLS + Cert + Fronting
  2  HTTP METHOD CHECKER  Tous les ports × toutes les méthodes HTTP
  3  HTTP FAST            Ports ouverts × méthodes STANDARD
  4  FULL DIAGNOSTIC      SNI + HTTP METHOD CHECKER complets
  5  SECURITY AUDIT       Détection failles — signalement responsable

  0  Quitter
```

**Navigation :**
- Tape le **numéro** du mode souhaité
- Appuie sur **Entrée**
- Saisis le **domaine cible** quand demandé
- Les options avancées sont **optionnelles** (Entrée pour ignorer)
- En fin de scan, choix de **relancer** sans redémarrer le script

---

## 📡 Module 1 — SNI TESTER

### Ce que ça fait

Diagnostic complet de la configuration TLS/SNI d'un domaine en 4 étapes :

| Étape | Action |
|---|---|
| 1. DNS | Résolution du domaine → adresse IP + latence |
| 2. Port scan | 9 ports HTTP/HTTPS testés en parallèle |
| 3. SNI Handshake | Poignée de main TLS sur chaque port ouvert |
| 4. SNI Fronting | Détection de bypass CDN via SNI différent |

### Quand l'utiliser

- Vérifier qu'un domaine répond bien en HTTPS
- Analyser son certificat SSL (validité, CN, SAN, issuer)
- Détecter si un CDN (Cloudflare, Akamai...) accepte du SNI fronting
- Diagnostiquer des erreurs de connexion TLS

### Utilisation

```
Domaine cible   : 888starz.bet
SNI extra       : www.888starz.bet,api.888starz.bet  [optionnel]
Hosts fronting  : cloudflare.com,ajax.googleapis.com [optionnel]
```

### Ce que tu vois

```
◆ DNS RESOLUTION
✔ 888starz.bet → 104.21.14.52  (12.3 ms)

◆ PORT SCAN
PORT   SERVICE   STATUS     LATENCY
80     HTTP      ● OPEN     8.2 ms
443    HTTPS     ● OPEN     9.1 ms
8080   HTTP-ALT  ○ CLOSED   -

◆ SNI TLS HANDSHAKE RESULTS
PORT  SNI NAME       STATUS   TLS      CIPHER           LATENCY  CERT CN         MATCH
443   888starz.bet   ✔ OK     TLSv1.3  TLS_AES_256_GCM  142ms   *.888starz.bet   ✔

◆ CERTIFICATE DETAIL
CN:     *.888starz.bet
SAN:    888starz.bet, www.888starz.bet
ISSUER: Let's Encrypt
EXPIRY: Sep 15 12:00:00 2025 GMT
TLS:    TLSv1.3
CIPHER: TLS_AES_256_GCM_SHA384
```

### Interpréter le SNI Fronting

| Résultat | Signification |
|---|---|
| FRONTING: ⚡ POSSIBLE | Le CDN accepte un SNI différent du host connecté |
| FRONTING: NO | Pas de fronting détecté |

---

## 🌐 Module 2 — HTTP METHOD CHECKER

### Ce que ça fait

Teste **toutes les méthodes HTTP du monde** sur **tous les ports réseau** du domaine.

**33 méthodes testées :**

| Catégorie | Méthodes |
|---|---|
| STANDARD | GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH, TRACE, CONNECT |
| WEBDAV | PROPFIND, PROPPATCH, MKCOL, LOCK, UNLOCK, ORDERPATCH, REPORT, SEARCH |
| EXTENDED | MKCALENDAR, ACL, COPY, MOVE, VERSION-CONTROL, BIND, UNBIND, REBIND |
| CUSTOM | PURGE, LINK, UNLINK, WRAPPED, SUBSCRIBE, UNSUBSCRIBE, NOTIFY, POLL |

**28 ports scannés :**

| Catégorie | Ports |
|---|---|
| HTTP | 80, 8080, 8000, 8008, 8081, 8888, 9000 |
| HTTPS | 443, 8443, 8444, 9443 |
| PROXY | 3128, 8118, 8123 |
| DNS | 53, 5353 |
| EMAIL | 25, 110, 143, 465, 587, 993, 995 |
| FTP | 21, 2121 |
| SSH | 22, 2222 |
| VPN | 1194, 1723, 1701, 500, 4500 |

### Quand l'utiliser

- Identifier quels ports sont exposés sur un serveur
- Savoir quelles méthodes HTTP un serveur accepte
- Trouver des méthodes activées par erreur (TRACE, DELETE, etc.)
- Cartographier la surface d'attaque d'un domaine

### Ce que tu vois

**Table complète** (toutes les combinaisons avec réponse) :

```
◆ RÉSULTATS COMPLETS — MÉTHODES × PORTS
PORT  TLS  CATÉGORIE  MÉTHODE   STATUS  LATENCY   SERVER          ALLOW
443   TLS  STANDARD   GET       200     98 ms     cloudflare      -
443   TLS  STANDARD   HEAD      200     87 ms     cloudflare      -
443   TLS  STANDARD   OPTIONS   200     91 ms     cloudflare      GET, POST, HEAD
443   TLS  STANDARD   TRACE     405     88 ms     cloudflare      -
80    NO   STANDARD   GET       301     12 ms     -               -
```

**Table active** (uniquement les combinaisons où le serveur répond vraiment) :

```
◆ COMBINAISONS ACTIVES — RÉPONSES SERVEUR DÉTECTÉES
PORT  TLS  MÉTHODE   STATUS  LATENCY  SERVER       CONTENT-TYPE       ALLOW HEADER
443   TLS  GET       200     98 ms    cloudflare   text/html          -
443   TLS  POST      200     103 ms   cloudflare   application/json   -
443   TLS  OPTIONS   200     91 ms    cloudflare   -                  GET, POST, HEAD
```

**Résumé final :**

```
Ports scannés   : 28
Ports ouverts   : 3  (80, 443, 8080)
Méthodes testées: 33
Combinaisons    : 99
Actives         : 14

Méthodes qui répondent:
  GET            → codes [200, 301]
  POST           → codes [200]
  OPTIONS        → codes [200]
  TRACE          → codes [405]

Ports les plus actifs:
  :443   (HTTPS) → 10 méthodes actives
  :80    (HTTP)  → 3 méthodes actives
  :8080  (HTTP)  → 1 méthode active
```

---

## ⚡ Module 3 — HTTP FAST

Identique au Module 2 mais teste seulement les **9 méthodes STANDARD** :  
`GET POST PUT DELETE HEAD OPTIONS PATCH TRACE CONNECT`

**Utiliser quand :**
- Connexion lente ou limitée
- Scan rapide pour un aperçu général
- Premier diagnostic avant un scan complet

**Durée :** 3× à 5× plus rapide que le mode complet.

---

## 🔬 Module 4 — FULL DIAGNOSTIC

Lance les modules **SNI TESTER** + **HTTP METHOD CHECKER** à la suite sur le même domaine.

**Utiliser quand :**
- Tu veux un rapport réseau complet en une seule session
- Première analyse d'un domaine inconnu
- Préparation d'un rapport de bug bounty

**Durée estimée :** 2 à 5 minutes selon le domaine et la connexion.

---

## 🔐 Module 5 — SECURITY AUDIT

### Ce que ça fait

Détecte les failles de sécurité passives d'un domaine en 4 analyses :

| Analyse | Ce qui est vérifié |
|---|---|
| TLS / Certificat | Version TLS, cipher, validité cert |
| Security Headers | Headers HTTP de sécurité manquants |
| Méthodes dangereuses | TRACE, PUT, DELETE activés |
| HTTP → HTTPS | Redirection forcée présente ou non |

### Checks détaillés

**TLS & Certificat :**

| Check | Ce que ça signifie |
|---|---|
| TLS 1.0 / 1.1 / SSL détecté | Protocole obsolète — vulnérable aux attaques POODLE/BEAST |
| Certificat expiré | Connexions refusées ou avertissements navigateur |
| Certificat expire < 30 jours | Risque d'expiration imminente |
| Cipher RC4/DES/NULL/EXPORT | Chiffrement faible — déchiffrable |

**Security Headers :**

| Header | Rôle | Absent = risque |
|---|---|---|
| Strict-Transport-Security | Force HTTPS | Downgrade HTTP possible |
| Content-Security-Policy | Bloque XSS | Injection de scripts |
| X-Frame-Options | Bloque iframes | Clickjacking |
| X-Content-Type-Options | Bloque MIME sniff | Exécution de fichiers malveillants |
| Referrer-Policy | Contrôle les referers | Fuite d'URL interne |
| Permissions-Policy | Limite APIs navigateur | Abus caméra/micro/GPS |
| Server / X-Powered-By | Info serveur | Fingerprinting de la stack |

**Méthodes HTTP dangereuses :**

| Méthode | Risque si code 200 |
|---|---|
| TRACE | Cross-Site Tracing (XST) — vol de cookies |
| PUT | Upload de fichiers non autorisés |
| DELETE | Suppression de ressources |
| CONNECT | Proxy tunneling |
| PROPFIND | Listing de fichiers WebDAV |
| MKCOL | Création de répertoires |

**Redirection HTTP → HTTPS :**

| Résultat | Signification |
|---|---|
| 301/302/307/308 détecté | Redirection présente ✔ |
| 200 sur port 80 | Contenu servi en HTTP non chiffré |
| Port 80 fermé | Pas de HTTP — OK |

### Ce que tu vois

```
◆ RAPPORT SECURITY AUDIT

CRITIQUE:  1 vulnérabilité(s)
HAUTE:     2 problème(s)
MOYENNE:   1 avertissement(s)
FAIBLE:    2 observation(s)

À signaler en priorité:
  ▶ TRACE activé — Méthode TRACE acceptée (code 200) [OWASP A01:2021]
  ▶ HSTS manquant — Force HTTPS manquant [OWASP Security Headers]
  ▶ CSP manquant — Prévient XSS [OWASP Security Headers]

Plateformes de signalement:
  • HackerOne    : hackerone.com
  • Bugcrowd     : bugcrowd.com
  • OpenBugBounty: openbugbounty.org
  • Email direct : security@ ou abuse@ du domaine
```

---

## 📊 Lire les Résultats

### Codes couleur terminal

| Couleur | Signification |
|---|---|
| 🟢 Vert | Succès, port ouvert, réponse OK |
| 🔴 Rouge | Échec, port fermé, erreur critique |
| 🟡 Jaune | Avertissement, protection partielle |
| 🔵 Cyan | Information neutre |
| ⚫ Gris | Non applicable / ignoré |

### Champ MATCH dans SNI

| Valeur | Signification |
|---|---|
| ✔ | Le nom SNI correspond exactement au certificat |
| ~ | Correspondance partielle (wildcard *.domaine.com) |
| - | Pas de correspondance |

---

## 📟 Codes de Statut HTTP

| Code | Signification | Interprétation sécurité |
|---|---|---|
| 200 | OK | Méthode acceptée et exécutée |
| 201 | Created | Ressource créée (PUT dangereux) |
| 204 | No Content | Méthode acceptée sans réponse |
| 301/302 | Redirect | Redirection permanente/temporaire |
| 400 | Bad Request | Méthode non comprise par le serveur |
| 401 | Unauthorized | Auth requise — méthode connue |
| 403 | Forbidden | Méthode connue mais bloquée |
| 404 | Not Found | Chemin inconnu mais méthode ok |
| 405 | Method Not Allowed | Méthode refusée ✔ (bonne sécurité) |
| 500 | Server Error | Erreur interne — méthode a eu un effet |
| 501 | Not Implemented | Méthode non implémentée |

---

## 🚨 Niveaux de Sévérité

| Niveau | Couleur | Action recommandée |
|---|---|---|
| CRITIQUE | 🔴 Rouge | Signaler immédiatement |
| HAUTE | 🟠 Orange | Signaler sous 72h |
| MOYENNE | 🟡 Jaune | Inclure dans le rapport |
| FAIBLE | 🔵 Cyan | Mentionner en observation |
| INFO | ⚫ Gris | Contexte informatif seulement |
| OK | 🟢 Vert | Aucune action requise |

---

## 📢 Responsible Disclosure

Une fois les failles détectées, voici comment les signaler proprement.

### Étapes de signalement

1. **Vérifie** que le domaine a un programme bug bounty actif
2. **Documente** les findings : capture d'écran + résultats FURY TOOL
3. **Ne teste jamais** en dehors du scope autorisé
4. **Contacte** via les canaux officiels uniquement
5. **N'exploite jamais** les failles trouvées

### Plateformes de bug bounty

| Plateforme | URL | Type |
|---|---|---|
| HackerOne | hackerone.com | Privé + Public |
| Bugcrowd | bugcrowd.com | Privé + Public |
| OpenBugBounty | openbugbounty.org | Public gratuit |
| Intigriti | intigriti.com | Europe |
| YesWeHack | yeswehack.com | Francophone |

### Contact direct

Si pas de programme bug bounty :

```
security@[domaine.com]
abuse@[domaine.com]
admin@[domaine.com]
```

Recherche aussi le fichier `/.well-known/security.txt` sur le domaine.

---

## ❓ FAQ Termux

**L'outil ne se lance pas**
```bash
pkg install python -y
pip install rich
python sni_tester.py
```

**Erreur `ModuleNotFoundError: rich`**
```bash
pip install rich --upgrade
```

**Scan très lent**
→ Utilise le mode `3 — HTTP FAST` ou teste sur WiFi au lieu de data mobile.

**Tous les ports fermés**
→ Le domaine bloque les connexions depuis ton IP / réseau.  
→ Essaie depuis un autre réseau ou via VPN.

**Erreur SSL sur port 443**
→ Normal si le domaine n'a pas de certificat valide — c'est précisément ce que l'outil détecte.

**TLS inaccessible dans Security Audit**
→ Le port 443 est fermé ou filtré. L'audit passe sur HTTP:80 automatiquement.

---

## 📁 Structure du fichier

```
sni_tester.py
├── Imports & Config
├── check_port_open()          → TCP connect test
├── test_sni_handshake()       → TLS + cert analysis
├── test_sni_fronting()        → SNI bypass detection
├── resolve_host()             → DNS resolution
├── http_method_probe()        → HTTP raw socket probe
├── run_full_diagnostic()      → Module 1: SNI TESTER
├── run_http_method_checker()  → Modules 2 & 3: HTTP
├── run_security_audit()       → Module 5: SECURITY AUDIT
├── interactive_menu()         → Menu interactif principal
└── __main__                   → Entry point
```

---

## ⚡ FURY TOOL — KINGS | Cyberpunk Network Suite

> *"Know the network. Report the truth. Never exploit."*

---

*Version 2.0 — 1406 lignes — Termux / Linux / Python 3.8+*
