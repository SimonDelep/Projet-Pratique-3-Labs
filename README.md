# Projet pratique 3

| Dossier | CVE | Logiciel |
|---------|-----|----------|
| [CVE-2026-109618-php2shell/](CVE-2026-109618-php2shell/) | CVE-2026-109618 (+ mention CVE-2026-109619) | PHP (Apache mod_php) |
| [CVE-2023-46604-activemq/](CVE-2023-46604-activemq/) | CVE-2023-46604 | Apache ActiveMQ 5.17.3 (Vulhub) |

---

## Php2shell (CVE-2026-109618)

Répertoire de travail :

```bash
cd CVE-2026-109618-php2shell
```

### Étape 1 — Chargement de l’environnement

```bash
./scripts/up.sh
docker ps --filter name=php2shell-target
```

On déploie l’image officielle **`php:8.4.26-apache`** (Docker Hub, vérification annexe). Le lab monte un `php.ini` volontairement propice à l’exploit (`memory_limit` 8M, `session.upload_progress.enabled` activé) et Apache en **prefork à un seul worker**, comme requis par le PoC.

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
| **Stage 3** | Corruption du tas | Dernières requêtes multipart : placement de **structures forgées** (fausses références / `HashTable`) aux adresses calculées grâce aux fuites ; préparation du détournement à la fin du cycle de requête. |
| **Stage 4** | Exécution du payload | Lors du nettoyage de session, PHP suit un pointeur corrompu et appelle en détournement **`system()`** avec le **payload** shell court `id>/out/p1` (max. 14 caractères dans le chargeur mémoire). La commande s’exécute sous **www-data**. |
| **Vérification** | Preuve | Le script lit `out/p1` : si le contenu ressemble à la sortie de `id`, il affiche `PROOF:` (utilisateur **www-data**). |

**À retenir pour l’oral :** sans authentification, tout part du **POST multipart** et de **`session.upload_progress`** ; les stages **1–2** contournent l’**ASLR** ; le stage **3** prépare la corruption ; le stage **4** **exécute** le payload. Les stages 3–4 peuvent échouer sur un essai donné (tas sensible) : `./scripts/exploit.sh` **relance** plusieurs passes complètes si besoin.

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
| **Stage 3 (corruption)** | Requêtes suivantes : tas forgé aux adresses connues (après fuites stages 1–2). |
| **Stage 4 (system / payload)** | Fin de requête : appel détourné vers **`system()`** avec `id>/out/p1`. |
| **/out/p1** | Sortie de `id` sur disque — preuve lue par le PoC (`PROOF:`). |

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
  Note over H: Stage 4 fin de requete shutdown session
  H->>H: Appel detourne system payload id
  H-->>A: Preuve ecrite dans out/p1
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



1. PHP active par défaut le suivi de progression des uploads (`session.upload_progress.enabled`).
2. Le gestionnaire de session stocke des **pointeurs** vers des buckets dans un `HashTable` de progression.
3. Une requête multipart volumineuse provoque une pression mémoire (OOM) et des cycles de mise à jour du HashTable : les pointeurs deviennent **invalides** (use-after-free / état incohérent).
4. L’attaquant réutilise ce tas pour placer des structures contrôlées ; à l’arrêt de la requête, PHP appelle des destructeurs / fonctions internes de manière détournée → **exécution de commande** (`system` / `zif_system`).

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


---

### Étape 6 — Application du correctif

```bash
./scripts/apply-mitigation.sh
```

** Commande pour voir le changement au niveua de la configuration :**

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

**Résultat attendu :** le script se termine en erreur (ex. `HEAP_LEAK_FAILED`), **pas** de `PROOF`, pas de `out/p1`.

**Pour réentraînement seulement :**

```bash
./scripts/restore-vulnerable.sh
```

**Arrêt du lab :**

```bash
./scripts/down.sh
```

---

## ActiveMQ (CVE-2023-46604)

Répertoire de travail :

```bash
cd CVE-2023-46604-activemq
```

### Étape 1 — Chargement de l’environnement Vulhub

**À montrer :** terminal, commandes, `docker ps`, nom d’image.

```bash
./scripts/up.sh
docker ps --filter name=activemq-cve-2023-46604
curl -sI http://127.0.0.1:8161/ | head -5
```

**Explication à dire :** environnement **[Vulhub](https://github.com/vulhub/vulhub)** — image **`vulhub/activemq:5.17.3`**, binaire ActiveMQ depuis `archive.apache.org` (Dockerfile `vulhub/base/activemq/5.17.3/`). Le broker charge `mitigations/activemq.runtime.xml` en mode **vulnérable** (connecteur OpenWire actif).

| Port | Rôle |
|------|------|
| **8161** | Console web (souvent **401** sans login — normal) |
| **61616** | **OpenWire** — vecteur de la CVE |

**Vérification annexe :** tarball officiel Apache sur [archive.apache.org](https://archive.apache.org/dist/activemq/).

---

### Étape 2 — Présentation de la vulnérabilité

#### Identité de la CVE

| Champ | Détail |
|-------|--------|
| **CVE-2023-46604** | RCE via requêtes **réseau** sur le protocole **OpenWire** (désérialisation Java) |
| **Gravité** | Élevée — accès réseau au port **61616**, **sans authentification** broker pour cette chaîne |
| **Notre version** | ActiveMQ **5.17.3** (Vulhub), &lt; 5.18.2 affecté |
| **Référence** | [Avis Apache](https://activemq.apache.org/news/cve-2023-46604) |
| **Critère de réussite** | `./scripts/exploit.sh` puis `./scripts/verify.sh` : fichier **`/tmp/activeMQ-RCE-success`** dans le conteneur |
| **Critère d’échec** | Après correctif : pas de fichier dans `/tmp` ; OpenWire indisponible ou payload sans effet |

#### Vecteur d’attaque (ce que l’attaquant envoie)

- Connexion **TCP** vers **`127.0.0.1:61616`** (OpenWire, pas la console web 8161)
- Trame binaire construite par **`poc.py`** : nom de classe Java + **URL** vers un fichier XML hostile
- Fichier **`poc.xml`** hébergé sur un **serveur HTTP** de l’attaquant (port **6666** sur la machine hôte)
- Pas d’identifiant ActiveMQ requis pour cette démonstration Vulhub
- Outils : `poc.py`, `poc.xml`, `./scripts/exploit.sh`

#### Fonctionnement du PoC (`poc.py` + `poc.xml`)

L’attaque combine **deux canaux** : HTTP (hébergement du XML) et **OpenWire** (déclenchement côté broker). Le broker Java doit pouvoir **télécharger** `poc.xml` depuis l’hôte : l’URL utilise l’IP retournée par `./scripts/host-ip.sh` (souvent **pas** `127.0.0.1` vu depuis le conteneur).

| Phase | Rôle | En bref |
|-------|------|---------|
| **Préparation** | `./scripts/up.sh` | Démarre le broker 5.17.3 avec OpenWire sur 61616 ; copie `activemq.vulnerable.xml` → `activemq.runtime.xml`. |
| **Stage 1** | Serveur HTTP (`poc.xml`) | `python3 -m http.server 6666` expose le bean Spring malveillant à une URL joignable par le conteneur. |
| **Stage 2** | Trame OpenWire | `poc.py` ouvre une socket vers **61616** et envoie une trame qui instancie `ClassPathXmlApplicationContext` avec l’URL du XML. |
| **Stage 3** | Chargement / désérialisation | Le broker charge le XML distant ; Spring parse les beans définis dans `poc.xml`. |
| **Stage 4** | Exécution du payload | Bean `ProcessBuilder` avec `init-method="start"` → processus **`touch /tmp/activeMQ-RCE-success`**. |
| **Vérification** | Preuve | `./scripts/verify.sh` ou `docker exec … ls /tmp/activeMQ-RCE-success`. |

**À retenir pour l’oral :** la faille n’est pas dans `poc.xml` seul — c’est la **confiance** du broker OpenWire envers des **types Java sérialisés** et un **chargement XML distant**. Sans OpenWire exposé, la chaîne n’a pas de cible.

#### Flux d’attaque (vue d’ensemble)

```mermaid
flowchart TB
  subgraph attacker [Attaquant]
    POC[poc.py + poc.xml]
    HTTPsrv["http.server 6666"]
  end
  subgraph network [Reseau]
    OW["TCP 61616 OpenWire"]
    GET["GET poc.xml"]
  end
  subgraph broker [ActiveMQ 5.17.3 JVM]
    DESER["Deserialisation OpenWire"]
    SPRING["ClassPathXmlApplicationContext"]
    PB["ProcessBuilder.start"]
  end
  subgraph proof [Preuve]
    TMP["/tmp/activeMQ-RCE-success"]
  end
  POC --> OW --> DESER --> SPRING
  SPRING --> GET
  HTTPsrv --> GET
  SPRING --> PB --> TMP
```

**Explication case par case (flux ci-dessus) :**

| Étape du flux | Ce qui se passe |
|---------------|-----------------|
| **poc.py** | Construit et envoie la trame OpenWire (classe + URL XML). |
| **TCP 61616** | Protocole OpenWire exposé ; pas de filtrage de classe dans la version vulnérable. |
| **http.server 6666** | Sert `poc.xml` sur l’IP hôte visible depuis Docker. |
| **ClassPathXmlApplicationContext** | Classe Spring instanciée par le broker ; le constructeur **fetch** l’URL externe. |
| **poc.xml** | Définit un bean `java.lang.ProcessBuilder` (commande `touch`). |
| **Stage 4 — payload** | `start()` lance le processus ; fichier créé dans `/tmp`. |
| **activeMQ-RCE-success** | Preuve d’exécution de code sur le broker. |

#### Chaîne séquentielle (stages du PoC)

```mermaid
sequenceDiagram
  participant A as Attaquant_scripts
  participant H as HTTP_hote_6666
  participant B as ActiveMQ_61616

  A->>H: Stage 1 demarre serveur poc.xml
  A->>B: Stage 2 poc.py trame OpenWire
  B->>H: Stage 3 GET poc.xml
  B->>B: Parse Spring ProcessBuilder
  B->>B: Stage 4 touch /tmp/activeMQ-RCE-success
  A->>B: verify.sh constate fichier /tmp
```

#### Ce qui est touché — et ce qui ne l’est pas

```mermaid
flowchart LR
  subgraph touched [Touché]
    A[OpenWire port 61616]
    B[Deserialisation broker JVM]
    C[Classpath Spring ActiveMQ]
    D[Chargement XML distant]
  end
  subgraph config [Lab]
    G[activemq.runtime.xml OpenWire ON]
  end
  subgraph safe [Pas requis]
    E[Console web 8161 login]
    F[Code applicatif custom]
  end
  config --> A --> B --> C --> D
```

| Composant | Rôle |
|-----------|------|
| **OpenWire (61616)** | **Vecteur** — entrée réseau de l’exploit |
| **Broker JVM** | Désérialise et instancie des classes non restreintes |
| **Spring (embarqué)** | Charge le XML distant et crée `ProcessBuilder` |
| **Console 8161** | Admin web — **non utilisée** dans cette démo |
| **Correctif 5.18.2+** | Patch éditeur — **pas** notre solution notée |

#### Amorce du correctif

La surface exploitable est le **connecteur OpenWire** dans `activemq.xml` :

```xml
<transportConnector name="openwire" uri="tcp://0.0.0.0:61616?..."/>
```

**Correctif prévu (toujours 5.17.3) :** commenter / retirer ce connecteur (`mitigations/activemq.mitigated.xml` → `activemq.runtime.xml`, `./scripts/apply-mitigation.sh`). Le broker conserve les autres protocoles du lab ; **OpenWire** n’écoute plus → `poc.py` n’a plus de service cible.

---

### Étape 3 — Démonstration de l’exploit

```bash
./scripts/exploit.sh
```

**Succès attendu :**

- Lignes `Serving poc.xml at http://…:6666/poc.xml` et envoi vers `61616`
- `[+] Exploit succeeded: /tmp/activeMQ-RCE-success exists.`

**Preuve manuelle :**

```bash
./scripts/verify.sh
docker exec activemq-cve-2023-46604 ls -la /tmp/activeMQ-RCE-success
```

**Note technique :** si pas de fichier dans `/tmp`, exécuter `./scripts/host-ip.sh` et vérifier que le conteneur atteint cette IP sur le port 6666 (pare-feu, Wi-Fi isolé). Relancer `./scripts/up.sh` puis `./scripts/exploit.sh`.

---

### Étape 4 — Pourquoi l’exploit fonctionne

Reprendre le tableau **case par case** et la **chaîne séquentielle** (étape 2), en insistant sur :

1. **OpenWire** accepte des messages qui instancient des classes Java arbitraires du classpath.
2. **`ClassPathXmlApplicationContext`** est une classe « gadget » : son paramètre est une **URL** vers du XML.
3. L’attaquant contrôle **`poc.xml`** → définition d’un **`ProcessBuilder`** exécuté au démarrage du bean.
4. **Impact** : RCE au niveau du processus **Java** du broker (ici utilisateur **root** dans le conteneur Vulhub pour `touch`).

**À montrer (optionnel) :** extraits de `poc.py` (ligne `classname`) et `poc.xml` (bean `ProcessBuilder`).

---

### Étape 5 — Correctif proposé et justifié

**Correctif retenu :** désactiver le **connecteur OpenWire** dans `activemq.xml` sur la version **5.17.3** encore déployée.

Fichier de référence : `mitigations/activemq.mitigated.xml`

**Justification :**

- CVE liée au protocole **OpenWire** sur **61616** ; sans listener, la trame de `poc.py` ne peut pas être traitée.
- Durcissement **configuration** immédiat sans upgrade broker (AMQP/STOMP restent possibles si activés).
- Complément possible : firewall sur 61616 (défense en profondeur).

**Ne pas présenter comme *votre* correctif noté :** « passer à ActiveMQ 5.18.2+ » seul.

---

### Étape 6 — Application du correctif

```bash
./scripts/apply-mitigation.sh
```

**À montrer :** extrait de `activemq.mitigated.xml` (connecteur `openwire` commenté) ; `docker ps` — image toujours **`vulhub/activemq:5.17.3`**.

---

### Étape 7 — L’exploit ne fonctionne plus

```bash
./scripts/exploit.sh || true
./scripts/verify.sh || true
```

**Succès pour la vidéo :** `verify.sh` échoue — **aucun** `/tmp/activeMQ-RCE-success`.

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
