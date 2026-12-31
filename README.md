# Actif · Commission Web FPMs

Tableau de disponibilité des postes, historique des sessions et alertes.
En recette, la disponibilité publique provient du service historique quand
le relais est activé. Les noms sont masqués. Le site conserve MySQL et les
identifiants historiques. L’accès passe par Authentik, les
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

### Consultation des disponibilités pendant la migration

Les environnements temporaires peuvent activer `ACTIF_PUBLIC_LIVE=true`.
Le backend lit alors uniquement le point d'accès public HTTPS des postes.
Il ne transmet aucun cookie ni aucune identité. Il conserve dix secondes les
numéros, états et horodatages validés. Un incident sur la source donne 503.
La collecte historique reste seule responsable des écritures.
Sur MAIN, `ACTIF_REVIEW_DATABASE=actif_review_YYYYMMDD` sélectionne une
copie en lecture seule. Garder `ACTIF_VALIDATION=true`, retirer le conteneur
d'initialisation des données fictives et vérifier le schéma à la place.
Avant de basculer le domaine historique, désactiver impérativement le relais
de disponibilité pour éviter de rappeler le même site.
