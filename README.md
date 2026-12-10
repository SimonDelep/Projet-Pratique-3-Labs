# Projet pratique 3 — Guide vidéo (support oral)

Dossier **autonome** pour enregistrer deux vidéos (une par CVE), dans l’ordre imposé par l’énoncé : chargement → présentation → exploit → explication → correctif → application → échec de l’exploit.

| Dossier | CVE | Logiciel |
|---------|-----|----------|
| [CVE-2026-109618-php2shell/](CVE-2026-109618-php2shell/) | CVE-2026-109618 (+ mention CVE-2026-109619) | PHP (Apache mod_php) |
| [CVE-2023-46604-activemq/](CVE-2023-46604-activemq/) | CVE-2023-46604 | Apache ActiveMQ 5.17.3 (Vulhub) |

**Prérequis communs :** Docker, Docker Compose, Python 3, `curl`. Travail sur **VM** ; ports en `127.0.0.1` quand c’est possible.

> **ActiveMQ :** le `docker-compose.yml` désactive le support conteneur Java (`-XX:-UseContainerSupport`) et retire le JDWP Vulhub pour éviter un crash JVM sur certains noyaux (cgroup v2). La console web répond souvent en **401** — c’est normal.

**Correctif noté :** configuration / durcissement sur la **même version vulnérable** — pas une simple mise à jour comme seule solution.

---

## Vidéo 1 — php2shell (CVE-2026-109618)

Répertoire de travail :

```bash
cd CVE-2026-109618-php2shell
```

### Étape 1 — Chargement de l’environnement

**À montrer :** terminal, commandes, `docker ps`, nom d’image.

```bash
./scripts/up.sh
docker ps --filter name=php2shell-target
```

**Explication à dire :** On déploie l’image officielle **`php:8.4.26-apache`** (Docker Hub, vérification annexe). Le lab monte un `php.ini` volontairement propice à l’exploit (`memory_limit` 8M, `session.upload_progress.enabled` activé) et Apache en **prefork à un seul worker**, comme requis par le PoC.

**Vérification annexe :** [https://hub.docker.com/_/php](https://hub.docker.com/_/php) — image maintenue par Docker Library.

---

### Étape 2 — Présentation de la vulnérabilité

#### Identité des CVE

| Champ | Détail |
|-------|--------|
| **CVE-2026-109618** | RCE via requêtes HTTP |
| **CVE-2026-109619** | Même famille **php2shell** |
| **Gravité** | Critique, **sans authentification** depuis le réseau |
| **Notre version** | `php:8.4.26-apache` (volontairement vulnérable) |
| **Critère de réussite** | `./scripts/exploit.sh` affiche `PROOF:` et le fichier `out/p1` contient la sortie de `id` (**www-data**) |
| **Critère d’échec** | Après correctif : pas de `PROOF`, pas de `out/p1` (ex. `HEAP_LEAK_FAILED` / exploit sans effet) |

#### Vecteur d’attaque (ce que l’attaquant envoie)

- Méthode **`POST`** vers `http://127.0.0.1:8088/index.php`
- Corps **`multipart/form-data`** avec notamment le champ **`PHP_SESSION_UPLOAD_PROGRESS`**
- Pas de compte ni de session légitime requise pour la démo
- Outil : `poc_109618.py` (enchaîne plusieurs requêtes HTTP)

#### Fonctionnement du PoC (`poc_109618.py`)

Le script ne fait pas qu’une seule requête « magique » : il enchaîne **plusieurs échanges HTTP** avec le même worker Apache/PHP, en s’appuyant sur le vecteur multipart décrit ci-dessus. Chaque étape prépare la suivante jusqu’à l’exécution de la commande **`id`**, dont la sortie est redirigée vers **`/out/p1`** dans le conteneur (fichier visible sur l’hôte en `out/p1` grâce au volume Docker).

| Phase | Rôle | En bref |
|-------|------|---------|
| **Préparation** | `./scripts/up.sh` | Démarre le lab et génère `docker/offsets.env` (emplacements de `system` / `zval_ptr_dtor` dans `libphp.so` pour cette image). |
| **Stage 0** | Rotation du worker | Une requête « d’abandon » force Apache à repartir sur un worker propre (tas plus prévisible). |
| **Stage 1** | Fuite tas (heap) | Multipart + dépassement de `memory_limit` (8M) : le PoC récupère une **adresse de base** du allocateur Zend (alignement 2 Mo). |
| **Stage 2** | Fuite `libphp.so` | Nouvelle requête multipart qui exploite la progression de session : le PoC déduit la **base de la bibliothèque PHP** chargée en mémoire. |
| **Stage 3** | Corruption + RCE | Dernières requêtes : structures forgées dans le tas ; à l’arrêt de la requête PHP appelle en détournement **`system()`** avec la commande courte `id>/out/p1` (limite de taille du chargeur). |
| **Vérification** | Preuve | Le script lit `out/p1` : si le contenu ressemble à la sortie de `id`, il affiche `PROOF:` (utilisateur **www-data**). |

**À retenir pour l’oral :** sans authentification, tout part du **POST multipart** et de **`session.upload_progress`** ; les stages 1–2 servent à **contourner l’ASLR** (adresses qui changent à chaque démarrage) ; le stage 3 **matérialise** l’exécution. Le stage 3 peut échouer sur un essai donné (tas sensible) : `./scripts/exploit.sh` **relance** plusieurs passes complètes si besoin.

#### Flux d’attaque (vue d’ensemble)

```mermaid
flowchart TB
  subgraph attacker [Attaquant]
    POC[poc_109618.py]
  end
  subgraph network [HTTP]
    REQ["POST multipart\nmultipart/form-data"]
  end
  subgraph apache [Apache mod_php php 8.4.26]
    WORKER[1 worker prefork]
  end
  subgraph php_core [Coeur PHP ext/session]
    PROGRESS["session.upload_progress\nRFC 1867"]
    HASH["HashTable progression\npointeurs zval fragiles"]
    OOM["OOM depasse memory_limit 8M"]
    UAF["Etat memoire incoherent / UAF"]
    EXEC["zend_call_function vers system"]
  end
  subgraph proof [Preuve]
    OUT["fichier /out/p1\nsortie de id"]
  end
  POC --> REQ --> WORKER
  WORKER --> PROGRESS --> HASH
  REQ --> OOM --> UAF --> EXEC --> OUT
```

**Explication case par case (flux ci-dessus) :**

| Étape du flux | Ce qui se passe |
|---------------|-----------------|
| **poc_109618.py** | Le script attaquant prépare et envoie la séquence de requêtes HTTP. |
| **POST multipart** | Requête `multipart/form-data` vers `index.php` (vecteur réseau). |
| **Apache mod_php** | Un worker PHP traite la requête dans le même processus (prefork). |
| **session.upload_progress** | PHP active le suivi de progression d’upload en session (RFC 1867). |
| **HashTable progression** | Des **pointeurs** vers des structures internes sont enregistrés dans un tableau de progression. |
| **OOM (memory_limit 8M)** | Un champ multipart trop gros dépasse la limite mémoire ; PHP entre en erreur / recycle la mémoire. |
| **UAF / état incohérent** | Les pointeurs ou l’état global ne correspondent plus à une mémoire valide (**CVE-2026-109618** ; variante **109619** sur d’autres états globaux). |
| **zend_call_function → system** | Requêtes suivantes (stages 1–2 : fuites d’adresses ; stage 3 : tas forgé) détournent un appel interne vers **`system()`**. |
| **/out/p1** | La commande `id` s’exécute ; la sortie est écrite dans le fichier de preuve monté depuis le conteneur. |

#### Chaîne séquentielle (stages du PoC)

```mermaid
sequenceDiagram
  participant A as Attaquant_PoC
  participant H as Apache_PHP
  participant S as upload_progress
  participant M as Tas_memoire

  A->>H: Stage 0 rotation worker HTTP
  A->>H: Stage 1 multipart + OOM
  H->>S: Met a jour progression session
  S->>M: Publie ou libere pointeurs HashTable
  A->>H: Stage 2 fuite adresse libphp.so
  H-->>A: Indices via comportement reponse
  A->>H: Stage 3 structures forgees
  H->>M: Reutilisation tas corrompu
  H->>H: Appel detourne system
  H-->>A: Commande executee preuve out/p1
```

#### Ce qui est touché — et ce qui ne l’est pas

```mermaid
flowchart LR
  subgraph touched [Touché par la CVE]
    A[PHP core ext/session]
    B[php_session_rfc1867_callback]
    C[HashTable upload progress]
    D[libphp.so tas Zend MM]
  end
  subgraph config [Leviers dans notre lab]
    G["upload_progress.enabled On"]
    H["memory_limit 8M"]
    I[Apache 1 seul worker]
  end
  subgraph safe [Pas requis pour exploiter]
    E[index.php trivial]
    F[Auth BDD code metier]
  end
  config --> A --> B --> C --> D
```

| Composant | Rôle |
|-----------|------|
| **`index.php`** | Simple point d’entrée HTTP ; pas de faille applicative |
| **`ext/session`** | **Cœur du bug** — logique RFC 1867 upload progress |
| **Apache mod_php** | Vecteur confirmé (worker long vécu) |
| **`php.ini`** | Active le chemin vulnérable + limite mémoire basse |
| **Application / BDD** | **Non impliquées** |

#### Amorce du correctif

La primitive exploitée est **`session.upload_progress.enabled = On`** (souvent **par défaut**). Elle emprunte le code vulnérable dans **`ext/session`**.

**Correctif prévu (même version 8.4.26) :**

```ini
session.upload_progress.enabled = Off
```

- Les **uploads de fichiers** classiques restent possibles.
- On supprime seulement le **suivi de progression stocké en session** → le PoC **ne peut plus armer** la chaîne.
- Fichier lab : `mitigations/php.ini.hardened`

---

### Étape 3 — Démonstration de l’exploit

```bash
./scripts/exploit.sh
```

**Succès attendu :**

- Ligne `PROOF: uid=33(www-data)...`
- Fichier de preuve :

```bash
cat out/p1
```

**Note technique :** `up.sh` génère `docker/offsets.env` (symboles dans `libphp.so`). Sans cela, l’étape 2 du PoC peut échouer. Le **stage 3** peut échouer une fois sur deux : `exploit.sh` relance automatiquement la chaîne (jusqu’à 6 fois) en redémarrant le conteneur entre les passes.

---

### Étape 4 — Pourquoi l’exploit fonctionne

**Fil narratif suggéré :**

1. PHP active par défaut le suivi de progression des uploads (`session.upload_progress.enabled`).
2. Le gestionnaire de session stocke des **pointeurs** vers des buckets dans un `HashTable` de progression.
3. Une requête multipart volumineuse provoque une pression mémoire (OOM) et des cycles de mise à jour du HashTable : les pointeurs deviennent **invalides** (use-after-free / état incohérent).
4. L’attaquant réutilise ce tas pour placer des structures contrôlées ; à l’arrêt de la requête, PHP appelle des destructeurs / fonctions internes de manière détournée → **exécution de commande** (`system` / `zif_system`).

**À montrer (optionnel) :** `docker/php.ini` avec `session.upload_progress.enabled = On` et `memory_limit = 8M`.

---

### Étape 5 — Correctif proposé et justifié

**Correctif retenu :** désactiver le mécanisme vulnérable dans la configuration PHP **sans changer de version** :

```ini
session.upload_progress.enabled = Off
```

Fichier de référence : `mitigations/php.ini.hardened`

**Justification :**

- Le vecteur démontré **dépend** de la progression d’upload en session ; le désactiver supprime la primitive sans casser les uploads fichiers classiques (seule la barre de progression côté session disparaît).
- Applicable tout de suite sur des versions encore vulnérables en production.
- Alternative (non montée par défaut ici) : `mitigations/.htaccess` bloque les requêtes `multipart/form-data` avant PHP — plus brutal pour les formulaires.

**Ne pas présenter comme *votre* correctif noté :** passer à `php:8.4.27-apache` (correctif éditeur seulement).

---

### Étape 6 — Application du correctif

```bash
./scripts/apply-mitigation.sh
```

**À montrer :**

```bash
docker exec php2shell-target php -i | grep session.upload_progress.enabled
```

La valeur doit être **Off**. L’image Docker reste **8.4.26**.

---

### Étape 7 — L’exploit ne fonctionne plus

```bash
rm -f out/p1
./scripts/exploit.sh
```

**Succès pour la vidéo :** le script se termine en erreur (ex. `HEAP_LEAK_FAILED`), **pas** de `PROOF`, pas de `out/p1`.

**Pour réentraînement seulement :**

```bash
./scripts/restore-vulnerable.sh
```

**Arrêt du lab :**

```bash
./scripts/down.sh
```

---

## Vidéo 2 — ActiveMQ (CVE-2023-46604)

Répertoire de travail :

```bash
cd CVE-2023-46604-activemq
```

### Étape 1 — Chargement de l’environnement Vulhub

```bash
./scripts/up.sh
docker ps --filter name=activemq-cve-2023-46604
curl -sI http://127.0.0.1:8161/ | head -5
```

**Explication :** Environnement **[Vulhub](https://github.com/vulhub/vulhub)** : image `vulhub/activemq:5.17.3`, binaire ActiveMQ téléchargé depuis `archive.apache.org` (voir Dockerfile dans `vulhub/base/activemq/5.17.3/`). Ports utiles :

| Port | Rôle |
|------|------|
| 8161 | Console web |
| 61616 | **OpenWire** (vecteur de la CVE) |

Configuration montée : `mitigations/activemq.runtime.xml` (mode vulnérable au démarrage).

---

### Étape 2 — Présentation de la vulnérabilité

- **CVE-2023-46604** : désérialisation non sécurisée sur le protocole **OpenWire** (TCP 61616).
- Versions ActiveMQ **&lt; 5.18.2** affectées ; ici **5.17.3** volontairement.
- Un attaquant avec accès réseau au broker peut envoyer des types de classes sérialisées malveillantes → **RCE**.
- Référence : [avis Apache](https://activemq.apache.org/news/cve-2023-46604).

---

### Étape 3 — Démonstration de l’exploit

```bash
./scripts/exploit.sh
```

Le script :

1. Démarre un serveur HTTP local (`python3 -m http.server 6666`) pour servir `poc.xml`.
2. Envoie une charge OpenWire avec `poc.py` vers `127.0.0.1:61616`.
3. Vérifie la preuve dans le conteneur.

**Preuve manuelle :**

```bash
./scripts/verify.sh
# ou
docker exec activemq-cve-2023-46604 ls -la /tmp/activeMQ-RCE-success
```

Le fichier `/tmp/activeMQ-RCE-success` prouve l’exécution de `touch` défini dans `poc.xml`.

**IP hôte pour le XML :** ActiveMQ (Java) dans Docker doit récupérer `poc.xml` depuis la machine hôte. Le script utilise :

```bash
./scripts/host-ip.sh
```

Si l’exploit échoue, vérifier que l’URL affichée est joignable **depuis le conteneur** (souvent l’IP source de la route par défaut, pas `127.0.0.1`).

---

### Étape 4 — Pourquoi l’exploit fonctionne

**Fil narratif :**

1. `poc.py` ouvre une socket TCP vers le port **61616** et envoie une trame **OpenWire** conforme au protocole.
2. Il force le broker à instancier la classe Java `org.springframework.context.support.ClassPathXmlApplicationContext`.
3. Le constructeur charge une **URL externe** pointant vers `poc.xml` (serveur HTTP de l’attaquant).
4. Spring parse le XML et crée un bean `java.lang.ProcessBuilder` avec `init-method="start"` → la JVM exécute **`touch /tmp/activeMQ-RCE-success`**.
5. Problème de fond : **chaîne de désérialisation / chargement distant** non maîtrisée sur un service exposé.

**À montrer brièvement :** extraits de `poc.py` (nom de classe + URL XML) et `poc.xml` (ProcessBuilder).

---

### Étape 5 — Correctif proposé et justifié

**Correctif retenu :** sur la version **5.17.3**, **désactiver le connecteur OpenWire** dans `activemq.xml` (fichier `mitigations/activemq.mitigated.xml`).

**Justification :**

- La CVE est **spécifique au protocole OpenWire** sur 61616 ; sans ce connecteur, la charge de `poc.py` n’a plus de service cible.
- Permet de rester sur une version « legacy » tout en supprimant le vecteur, en complément d’un patch ultérieur.
- Alternative complémentaire : pare-feu bloquant 61616 — utile en défense en profondeur.

**Ne pas présenter comme *votre* correctif noté :** « installer ActiveMQ 5.18.2+ » seul.

---

### Étape 6 — Application du correctif

```bash
./scripts/apply-mitigation.sh
```

**À montrer :** le connecteur `openwire` est commenté dans `mitigations/activemq.mitigated.xml` ; le broker redémarre avec `activemq.runtime.xml` mis à jour. La version d’image reste **5.17.3**.

---

### Étape 7 — L’exploit ne fonctionne plus

```bash
./scripts/exploit.sh || true
./scripts/verify.sh || true
```

**Succès pour la vidéo :** pas de fichier `/tmp/activeMQ-RCE-success` (connexion OpenWire refusée ou payload sans effet).

**Réentraînement :**

```bash
./scripts/restore-vulnerable.sh
```

**Arrêt :**

```bash
./scripts/down.sh
```

---

## Récapitulatif des commandes

### php2shell

| Action | Commande |
|--------|----------|
| Démarrer | `cd CVE-2026-109618-php2shell && ./scripts/up.sh` |
| Exploiter | `./scripts/exploit.sh` |
| Preuve | `cat out/p1` |
| Corriger | `./scripts/apply-mitigation.sh` |
| Vérifier échec | `./scripts/exploit.sh` (doit échouer) |
| Restaurer vuln. | `./scripts/restore-vulnerable.sh` |
| Arrêter | `./scripts/down.sh` |

### ActiveMQ

| Action | Commande |
|--------|----------|
| Démarrer | `cd CVE-2023-46604-activemq && ./scripts/up.sh` |
| Exploiter + preuve | `./scripts/exploit.sh` |
| Vérifier preuve | `./scripts/verify.sh` |
| Corriger | `./scripts/apply-mitigation.sh` |
| Vérifier échec | `./scripts/exploit.sh` puis `./scripts/verify.sh` |
| Restaurer vuln. | `./scripts/restore-vulnerable.sh` |
| Arrêter | `./scripts/down.sh` |

---

## Dépannage rapide

| Problème | Piste |
|----------|--------|
| php2shell : stages 1–2 OK mais `EXPLOIT_FAILED` au stage 3 | **Normal** (exploit probabiliste). Relancer `./scripts/exploit.sh` (plusieurs passes + restart auto) ou `MAX_RUNS=10 ./scripts/exploit.sh` |
| php2shell : `LIBPHP_LEAK_FAILED` | Relancer `./scripts/up.sh` (régénère `out/offsets.env`), relancer `./scripts/exploit.sh` |
| php2shell : `Permission denied` sur `offsets.env` | Une ancienne version faisait `chown www-data` sur `out/`. Exécuter : `sudo chown -R $(id -un):$(id -gn) CVE-2026-109618-php2shell/out && chmod 777 CVE-2026-109618-php2shell/out`, puis `./scripts/up.sh` |
| php2shell : permission sur `out/p1` | `./scripts/fix-out-perms.sh` ou `chmod 777 out` |
| ActiveMQ : pas de fichier dans `/tmp` | Vérifier `./scripts/host-ip.sh` et que le port 6666 n’est pas bloqué ; relancer `./scripts/up.sh` |
| ActiveMQ : conteneur en restart loop | Vérifier `ACTIVEMQ_OPTS=-XX:-UseContainerSupport` dans `docker-compose.yml` ; voir logs `docker logs activemq-cve-2023-46604` |
| ActiveMQ : `up.sh` timeout | La console peut répondre **401** : le script l’accepte comme « service démarré » |
| Les deux labs en même temps | Ports distincts (8088 vs 61616/8161) — pas de conflit |

---

## Structure des dossiers

```
Projet-Pratique-3-Labs/
├── README.md                          ← ce document (support vidéo)
├── CVE-2026-109618-php2shell/
│   ├── poc_109618.py
│   ├── docker/                        # compose + php.ini + Apache
│   ├── mitigations/
│   ├── scripts/
│   └── out/                           # offsets.env, p1 (preuve)
└── CVE-2023-46604-activemq/
    ├── docker-compose.yml
    ├── poc.py, poc.xml
    ├── mitigations/                   # activemq *.xml
    └── scripts/
```

Bonne enregistrement.