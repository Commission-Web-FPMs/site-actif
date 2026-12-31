# Actif · Commission Web FPMs

Tableau de disponibilité des postes, historique des sessions et alertes.
Les images de validation présentent uniquement des exemples. Le site conserve
MySQL et les identifiants historiques. L’accès passe par Authentik, les
habilitations sont propres à Actif.

- Backend Python 3.11 dans backend, installer requirements.txt et lancer
  `python -m unittest discover -v` sur les données synthétiques.
- Frontend Astro dans frontend, `npm ci` et `npm run build` avec Node 22.
- En recette, `ACTIF_VALIDATION=true`, base MySQL dédiée, aucune ingestion
  externe. Le proxy route /api vers Gunicorn et le reste vers Nginx.
- [Authentification](docs/auth_api.md) et [migration de la base](docs/database.md).
- [Déploiement](https://github.com/Commission-Web-FPMs/site-actif-deployment)
  via Argo CD après validation des deux images GHCR par GitHub Actions.

Les données réelles, les sauvegardes et les secrets restent hors du dépôt.
