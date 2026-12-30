# APIProbe

Outil de validation de collections HTTP sous licence MIT.

## Plan de travail

Stack : Python, FastAPI, PostgreSQL, React, pytest.
Objectif : outil de test et monitoring API, collections HTTP, variables d'environnement/auth, checks planifiés, latence, assertions et régressions, historique, rapports HTML/JSON, CLI et CI.
MVP : CLI de collection/validation contre un serveur de test local, délais et erreurs clairs, redaction secrets. Ne pas scanner/sonder des services tiers non autorisés. Contrôles SSRF et destinations autorisées avant activation des checks distants.

Critère de validation du MVP — Tester une réponse locale valide et un timeout sans exposer le jeton.

## Vérification

uv run --isolated --no-project --python 3.12 python -m unittest test_setup.py

Ce contrôle vérifie uniquement les prérequis et la documentation. Lors du premier développement, verrouiller les dépendances et ajouter le test fonctionnel décrit ci-dessus.

## CLI locale

Le MVP utilise Python 3.12 et la bibliothèque standard uniquement (voir `requirements.lock`). Il accepte uniquement les adresses HTTP loopback littérales, par exemple `127.0.0.1` et `[::1]`. Les noms d'hôte, destinations distantes et redirections automatiques ne sont pas pris en charge.

Créez une collection JSON :

```json
{"requests": [{"url": "http://127.0.0.1:8000/health", "expect_status": 200, "timeout": 2, "bearer_token_env": "API_TOKEN"}]}
```

Les clés JSON dupliquées sont refusées dans toute la collection afin d'éviter qu'une valeur en remplace silencieusement une autre. Les champs de requête inconnus sont refusés afin de détecter les fautes de frappe dans les assertions.

Définissez `API_TOKEN` dans l'environnement si l'authentification est nécessaire, puis exécutez `python -m apiprobe collection.json`. Chaque requête est un GET ; le code de sortie vaut 0 si toutes les assertions passent, 1 en cas d'échec et 2 si la collection est invalide. N'inscrivez pas de secrets dans les URL ou le fichier de collection.

Si `bearer_token_env` est présent, il doit nommer une variable d'environnement non vide dont la valeur est définie et non vide ; sinon la requête échoue avant toute connexion.

Une requête peut aussi contenir `"expect_headers": {"Content-Type": "application/json"}`. Les noms d'en-têtes doivent être des noms de champs HTTP valides et sont comparés sans tenir compte de la casse et chaque valeur attendue doit correspondre exactement à une valeur reçue. Les valeurs ne sont pas affichées dans les résultats ; ne placez pas de secrets dans la collection.

`"expect_json": {"ok": true}` compare le corps JSON complet, sans tenir compte de l'ordre des clés d'objet. Les types décodés doivent correspondre, y compris entier et flottant. Le corps est limité à 1 Mio pour cette assertion ; un JSON invalide, contenant des clés dupliquées, trop grand ou différent échoue sans afficher son contenu.

Tests : `python -B -m unittest discover -v`.

Utilisez `python -m apiprobe --json collection.json` pour obtenir sur la sortie standard un rapport JSON contenant le résultat global et, pour chaque requête, son numéro, son résultat et un diagnostic expurgé. Le rapport ne contient ni URL, ni jetons, ni en-têtes, ni corps de réponse. Les codes de sortie restent identiques ; redirigez la sortie vers un fichier si nécessaire.

`python -m apiprobe --html collection.json > rapport.html` produit un rapport HTML autonome avec les mêmes informations expurgées. Les options `--html` et `--json` sont exclusives.

Les rapports incluent la durée écoulée en millisecondes pour chaque requête (`elapsed_ms` en JSON), mesurée avec une horloge monotone. Elle comprend la validation locale et, si demandée, la lecture du corps : ce n'est pas uniquement la latence réseau.

Les outils hors ligne refusent les rapports dont le résultat contredit son diagnostic HTTP ou son diagnostic d’échec.

Pour convertir un rapport JSON enregistré sans relancer les requêtes : `python -m apiprobe --html-from-json rapport.json > rapport.html`. Le format et les champs expurgés sont validés ; le code de sortie reflète le résultat du rapport.

Pour rechercher hors ligne les passages de succès à échec : `python -m apiprobe --compare-reports avant.json apres.json`. Sans identifiants, la comparaison utilise les numéros de requêtes : les deux rapports doivent provenir de la même collection dans le même ordre. Les nombres de résultats différents sont refusés. Le code de sortie est 1 en cas de régression, 0 sinon et 2 pour des rapports invalides ou incompatibles.

Les collections peuvent attribuer à chaque requête un `id` logique unique, par exemple `health_check` : lettres ASCII, chiffres, `_` ou `-`, commençant par une lettre et limité à 64 caractères. Si un identifiant est utilisé, toutes les requêtes doivent en avoir un. Il est enregistré en clair dans le rapport JSON : choisissez uniquement des identifiants publics, sans secret ni donnée personnelle. Deux rapports identifiés sont comparés par identifiant même si les requêtes ont changé d'ordre ; leurs ensembles d'identifiants doivent être identiques. Deux anciens rapports restent comparés par position ; mélanger un rapport identifié et un ancien rapport est refusé. Les régressions affichent les positions du rapport courant.

Ajoutez `--latency-increase-ms 50` à `--compare-reports` pour signaler les requêtes dont la durée a augmenté de plus de 50 ms ; une hausse exactement égale au seuil ne déclenche pas d'alerte. Le seuil doit être fini et positif ou nul. Une régression de statut ou de durée donne le code 1. Les durées absentes ou invalides rendent le rapport invalide (code 2). La durée mesurée inclut la validation locale et la lecture du corps, pas seulement la latence réseau.

Chaque requête peut définir `max_elapsed_ms` comme nombre fini positif ou nul. Si la durée mesurée, arrondie à 0,001 ms, dépasse ce budget, la requête échoue avec un diagnostic expurgé. Le budget est vérifié après la requête et ne l'interrompt pas ; `timeout` reste la limite d'attente réseau. La durée inclut la validation locale et, le cas échéant, la lecture du corps.

Les rapports HTML affichent la médiane et le maximum des durées des requêtes, en millisecondes. La conversion hors ligne refuse les rapports dont une durée est absente ou invalide ; zéro est une durée valide. Le rapport JSON conserve son format existant.

Une assertion partielle peut utiliser `"expect_json_pointers": {"/items/0/name": "ok"}` : chaque clé est un JSON Pointer et chaque valeur est comparée avec les mêmes règles de types que `expect_json`. `~1` représente `/` et `~0` représente `~` dans une clé ; le pointeur vide désigne le corps entier. Un chemin absent ou une valeur différente échoue sans afficher chemin ni valeur. La limite de corps et le refus des clés JSON dupliquées restent applicables.

Validez une collection sans trafic ni lecture des valeurs de jetons avec `python -m apiprobe --validate collection.json`. Ce mode vérifie la structure et les paramètres locaux des requêtes et retourne 0 si tous sont valides, 1 si une requête est invalide et 2 si la collection ne peut pas être lue. Il ne vérifie ni la présence des jetons, ni la disponibilité du serveur, ni les réponses ou budgets de durée ; il ne remplace pas une exécution réelle. Les diagnostics ne contiennent pas les paramètres.

Pour exporter un rapport JSON enregistré vers JUnit XML sans rejouer la collection : `python -m apiprobe --junit-from-json rapport.json > rapport.xml`. Les cas portent des noms génériques ; seuls les diagnostics expurgés sont exportés. Les durées sont exprimées en secondes et le code de sortie reflète le résultat du rapport.

Avant une exécution, `python -m apiprobe --check-env collection.json` valide les paramètres hors ligne et vérifie que chaque variable de jeton demandée est définie et non vide. Aucun nom ni valeur de variable n'est affiché. Cette vérification ne contacte pas le serveur et ne prouve pas que le jeton est accepté. `--validate` reste indépendant de l'environnement. Les codes de sortie sont 0 pour succès, 1 pour une requête invalide ou une variable absente/vide et 2 pour une collection illisible.

`python -m apiprobe --history rapport1.json rapport2.json` synthétise hors ligne jusqu'à 100 rapports identifiés (1 Mio maximum par fichier). Pour chaque identifiant public, le taux de succès utilise les seules occurrences présentes ; les absences sont comptées séparément des échecs. Les rapports sans identifiants ou invalides sont refusés. Les identifiants sont affichés : ils ne doivent contenir aucun secret ni donnée personnelle. Le code de sortie vaut 0 si la synthèse est produite et 2 si les données sont invalides.

La synthèse d'historique affiche aussi le nombre de durées disponibles, leur médiane et leur maximum en millisecondes par identifiant. Les durées des échecs sont incluses ; une requête absente ne contribue pas, tandis que zéro est une mesure valide. Les rapports dont une durée est absente ou invalide sont refusés.

Elle affiche également `p95_ms` : les durées observées sont triées et la valeur au rang supérieur à 95 % (rang `ceil(0,95 × nombre de durées)`, à partir de 1) est retenue. Les absences ne comptent pas comme mesures ; sur un petit échantillon, le p95 peut être égal au maximum.

Les rapports doivent être fournis du plus ancien au plus récent. `latest` indique `pass`, `fail` ou `missing` pour le dernier rapport ; `consecutive_failures` compte les échecs consécutifs confirmés jusqu'à ce dernier rapport. Un succès ou une absence interrompt cette suite : une absence indique un état inconnu, pas une récupération.

Pour signaler un taux insuffisant en CI, ajoutez `--min-success-percent 95` à `--history`. Le seuil est un pourcentage fini de 0 à 100 ; le code de sortie devient 1 si le taux non arrondi d'au moins un identifiant est strictement inférieur au seuil, et reste 0 en cas d'égalité. Les absences ne sont ni des succès ni des échecs et ne comptent pas dans le taux ; ce contrôle ne garantit donc pas la présence de chaque identifiant dans tous les rapports. Sans option, le code reste 0 pour une synthèse valide ; une entrée ou option invalide retourne 2.

`--min-coverage-percent 95` vérifie séparément la proportion de rapports contenant chaque identifiant : succès et échecs comptent comme présents, les absences réduisent la couverture. Le seuil est un pourcentage fini de 0 à 100 ; une couverture strictement inférieure produit le code 1, et l'égalité passe. Il peut être combiné au seuil de succès : l'échec de l'un ou l'autre produit 1. Sans liste explicite, un identifiant absent de tous les rapports est inconnu.

Pour détecter ces absences totales, ajoutez `--expect-id health --expect-id payments` à `--history` pour chaque identifiant public attendu. Les mêmes règles d'identifiants que pour les collections s'appliquent ; les doublons sont refusés. Un identifiant attendu absent de tous les rapports affiche `no observations` et le nombre de rapports manquants, puis provoque le code 1, même si le seuil de couverture est zéro. Ce n'est pas un échec de requête observé et aucun taux de succès ou durée n'est inventé. Les autres identifiants présents restent analysés ; sans `--expect-id`, le comportement reste inchangé.

Ajoutez `--history-html` à `--history` pour produire sur la sortie standard un document HTML autonome, par exemple `python -m apiprobe --history rapport.json --history-html > historique.html`. Les identifiants publics et les mêmes statistiques expurgées sont affichés ; les seuils et codes de sortie restent identiques à la synthèse texte. Aucun fichier externe ni connexion réseau n'est requis.

## Exemple de validation périodique hors ligne

Sur un système POSIX, `python examples/scheduled_validate.py examples/synthetic-collection.json /chemin/prive/apiprobe-history` exécute **une seule** validation `--validate` sans connexion ni lecture de jeton. Un planificateur externe peut lancer cette commande périodiquement depuis la racine du projet ; aucun planificateur n'est configuré par l'exemple. La collection fournie est synthétique et ne contacte pas le serveur indiqué. Cette validation ne surveille pas la disponibilité d'une API.

Le répertoire d'historique doit être privé et réservé à cet exemple. Un verrou `flock` empêche deux exécutions simultanées utilisant le même répertoire (code 75 si occupé). Dix fichiers au maximum conservent seulement l'heure et le code de sortie ; ce journal n'est pas le format de rapport `--history`. Les sorties de la CLI sont supprimées afin de ne pas journaliser ses données. Le script renvoie 0, 1 ou 2 selon la validation, et 2 en cas d'erreur d'écriture ou de lancement. En cas d'arrêt brutal, un fichier temporaire peut subsister et doit être supprimé manuellement. Le verrou nécessite un système de fichiers prenant en charge `flock`.
