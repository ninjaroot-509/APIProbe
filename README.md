# APIProbe

Projet en préparation sous licence MIT. Le MVP reste à implémenter.

## Plan de travail

Stack : Python, FastAPI, PostgreSQL, React, pytest.
Objectif : outil de test et monitoring API, collections HTTP, variables d'environnement/auth, checks planifiés, latence, assertions et régressions, historique, rapports HTML/JSON, CLI et CI.
MVP : CLI de collection/validation contre un serveur de test local, délais et erreurs clairs, redaction secrets. Ne pas scanner/sonder des services tiers non autorisés. Contrôles SSRF et destinations autorisées avant activation des checks distants.

Critère de validation du MVP — Tester une réponse locale valide et un timeout sans exposer le jeton.

## Vérification

uv run --isolated --no-project --python 3.12 python -m unittest test_setup.py

Ce contrôle vérifie uniquement les prérequis et la documentation. Lors du premier développement, verrouiller les dépendances et ajouter le test fonctionnel décrit ci-dessus.
