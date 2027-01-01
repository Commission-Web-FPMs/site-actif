# Accès à Actif

## Backend et variables requises

Dans `backend`, installer `requirements.txt` sous Python 3.11 puis démarrer `gunicorn --bind :8000 wsgi:app`. Le proxy dirige `/api/` vers ce processus et sert le répertoire `frontend/dist` pour les autres chemins. Les hôtes de chaque environnement doivent être distincts. Ne pas enregistrer les chaînes de requête des callbacks.

| Paramètre | Valeur |
| --- | --- |
| `DATABASE_URL` | URL SQLAlchemy MySQL via PyMySQL, base isolée et rôle dédiés |
| `SECRET_KEY` | Secret aléatoire d’au moins 32 caractères, propre à l’environnement |
| `PUBLIC_BASE_URL` | Origine HTTPS sans chemin ni barre finale |
| `OIDC_ISSUER` | Issuer Authentik exact du client, avec barre finale |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | Client confidentiel distinct pour chaque environnement |
| `ACTIF_VALIDATION` | `true` par défaut, seule la valeur explicite `false` autorise le fonctionnement normal |

Le client utilise les [mécanismes OIDC d’Authlib](https://docs.authlib.org/en/latest/oauth2/client/web/flask.html). Enregistrer exactement `PUBLIC_BASE_URL` suivi de `/api/auth/oidc/callback` dans le fournisseur. Configurer le flux Authorization Code avec PKCE S256, les scopes `openid email profile` et une clé de signature. Le backend interroge la découverte puis les clés publiques du fournisseur. Il faut autoriser sa sortie HTTPS vers Authentik.

## Fonctionnement

- `GET /api/health` indique si le processus répond et si le mode validation est actif. `GET /api/ready` vérifie le schéma et, en validation, le marqueur d’initialisation. Il renvoie 503 en cas d’échec.
- `GET /api/auth/oidc/login` ouvre la connexion. Le retour exige un jeton d’identité vérifié et une association explicite du couple issuer et subject. Un compte inconnu ou non confirmé est refusé. L’email et les groupes reçus ne modifient jamais le rôle métier. Les mots de passe locaux ne sont plus acceptés. L’inscription relève d’Authentik et le rattachement métier requiert un contrôle distinct.
- La session du site utilise un cookie sécurisé signé, HttpOnly et SameSite Lax, valable 30 minutes. Le rôle et le statut local sont relus à chaque requête. `POST /api/auth/logout` ferme la session locale, la session SSO peut rester ouverte. `GET /api/me` renvoie le profil connecté ou 401.
- `GET /api/pcs` donne les états publics. Seuls les comptes administrateurs voient les noms et accèdent aux statistiques `GET /api/admin/pcs/stats`, à l’historique `GET /api/admin/pcs/sessions` et aux alertes `GET /api/alerts/user-activity`. Les paramètres de recherche sont `range=week|month`, ou `start`, `end` en ISO 8601 et les filtres facultatifs `pc_id`, `user`.
- En validation, l’ingestion, les purges, les emails, Firebase et les modifications d’alertes sont désactivés. Le navigateur interroge uniquement l’API du site. La connexion SSO reste disponible pour des comptes de recette explicitement associés.
- Après accord de bascule uniquement, le mode normal permet à un administrateur de modifier ses alertes avec `PUT /api/alerts/user-activity` et un tableau JSON `usernames`. L’origine des requêtes d’écriture depuis le navigateur doit correspondre à `PUBLIC_BASE_URL`. L’ingestion `POST /api/pcs/heartbeat` nécessite `PC_INGEST_TOKEN` et l’en-tête `X-PC-Token` ou un Bearer. Ne pas activer les sources ou les notifications tant que l’ancienne instance les traite.
- Les options de la VM `FIREBASE_SYNC_ENABLED`, `FIREBASE_PCS_URL`, `FIREBASE_SYNC_INTERVAL_SECONDS`, `MAIL_ENABLED`, `MAIL_HOST`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_FROM`, `MAIL_USE_SSL` et `MAIL_USE_TLS` ne sont nécessaires qu’en exploitation. Les synchronisations et les mails sont inactifs par défaut.
- L’URL Firebase doit être une ressource JSON en HTTPS chez Firebase Realtime Database. Les redirections sont refusées. La réponse est limitée à 1 Mio. Les enregistrements sans date valide ou en avance de plus de cinq minutes sont ignorés. Les agents directs peuvent omettre la date, auquel cas le serveur utilise l’heure de réception.
- Choisir un seul mode de transport pour les notifications, STARTTLS avec `MAIL_USE_TLS` ou TLS direct avec `MAIL_USE_SSL`. Le serveur vérifie le certificat et le nom de l’hôte avant de présenter les identifiants. Tester sur une boîte isolée avant activation.

## Contrôles locaux

Avant chaque envoi, le serveur vérifie que le destinataire est toujours
administrateur, confirmé et rattaché à l'émetteur OIDC de l'environnement.
Une perte de droits suspend les envois sans effacer les abonnements.

Lancer `python -m unittest` dans `backend` avec les dépendances installées. La suite utilise SQLite en mémoire et simule le fournisseur, en vérifiant les jetons signés et PKCE. Pour la partie statique, lancer `npm ci` puis `npm run build` dans `frontend`. Aucun secret de production ne doit être injecté dans ces tests.
