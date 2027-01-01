# Base de données Actif

## Isolation

L’application conserve le schéma MySQL source et les identifiants locaux. Les comptes sont dans `users`. Les états, sessions et événements des postes se trouvent dans `pc_states`, `pc_sessions` et `pc_activity_events`. Les observations de noms sur les postes (`observed_users`) et les alertes (`user_activity_alerts`) sont des données métier, pas des comptes Authentik.

Pour un environnement synthétique seulement, préparer une base vide indépendante de la VM. Avec `ACTIF_VALIDATION=true`, exécuter `python -m init_validation` depuis `backend`. L’initialisation crée le schéma, deux comptes sans connexion locale, trois postes fictifs, des sessions et un marqueur. La relance ne modifie pas les données. Toute autre base préexistante est refusée. Ne jamais utiliser cette commande pour une restauration.

## Migration préparatoire

1. Restaurer une sauvegarde cohérente dans une base de travail sans contact avec les émetteurs ni les services externes. Garder l’API privée, sans mail, ingestion, synchronisation ou purge. Le marqueur de la base synthétique ne doit jamais être copié dans cette restauration.
2. Contrôler les six tables, leurs contraintes, le type historique `INT UNSIGNED` de `users.id`, les dates, les volumes et les compteurs d’auto-incrément. Ne pas recréer le schéma source par-dessus des données restaurées.
3. Exécuter `python -m identities --prepare-schema`. Cette étape additive crée uniquement `oidc_identities`. Chaque compte local peut recevoir un seul couple issuer/subject. Les deux valeurs sont comparées octet par octet. La table historique et les rôles restent inchangés.
4. Fournir sur l’entrée standard de `python -m identities` un tableau JSON privé de correspondances vérifiées. Chaque entrée contient exactement `user_id` (entier), `issuer` et `sub`. Utiliser l’identifiant immuable attesté pour ce client. Un nom ou une adresse email ne suffisent jamais. Les états historiques de confirmation locale ne prouvent pas la vérification d’un email.
5. Le mode par défaut affiche uniquement les compteurs agrégés et n’écrit rien. Le code de sortie 2 indique des éléments à revoir. Les doublons, les conflits, les comptes absents ou non confirmés et les comptes privilégiés sans validation bloquent le lot entier. Le code 1 signale une entrée ou un schéma invalide.
6. Après revue et autorisation, ajouter `--apply`. Pour les administrateurs, traiter uniquement un lot approuvé individuellement avec `--approved-admins`. Rejouer le même lot en simulation puis vérifier les comptes, rôles, historiques et accès associés. Ne pas publier les correspondances ou sauvegardes.
7. Avant tout retour arrière, arrêter les écritures concernées, inventorier les associations ajoutées et les événements postérieurs, puis réconcilier la copie de travail avec la sauvegarde isolée. L’ancienne application ignore la table additive. Laisser les associations en place jusqu’à validation de leur retrait. Une suppression ou un remplacement d’identité exige une autorisation distincte.

## Demande d’accès d’un nouveau membre

L’inscription et la récupération du compte ont lieu dans Authentik.
La page d’aide d’Actif dirige la personne vers la Commission Web. Vérifier
son identité, son adresse et le droit d’accès demandé. Rechercher un
ancien dossier, y compris inactif ou associé à une autre adresse. En cas
de doute, conserver la demande pour examen. Pour un compte existant,
utiliser uniquement la procédure de rattachement ci-dessus.

Après validation métier d’un nouveau membre, un opérateur peut fournir à
`python -m identities --new-member` un seul objet JSON sur l’entrée
standard depuis le dossier chiffré de la demande. Les trois champs sont
`issuer`, `sub` et `email`, vérifiés pour ce client directement auprès
d’Authentik. Ne jamais utiliser un identifiant communiqué par le demandeur
comme preuve. Le mode par défaut simule la création et renvoie des compteurs.

En exploitation uniquement, après accord explicite, l’option `--apply`
crée ensemble le profil de rôle `user` et son rattachement. L’application
ne crée aucun compte dans Authentik. Une adresse déjà utilisée impose une
revue, sans rattachement automatique. Une nouvelle exécution à l’identique
est sans effet. Vérifier le profil et le refus des routes administratives.
En cas d’erreur, suspendre l’accès concerné selon la procédure autorisée,
garder l’historique et faire réexaminer le dossier avant toute correction.

## Rétention

Ni la consultation ni l'ingestion ne suppriment d'historique, même si
l'ancienne variable `PC_PURGE_ENABLED` est présente. Depuis le répertoire
`backend`, `FIREBASE_SYNC_ENABLED=false flask --app wsgi retention-report` compte les sessions closes
et événements dépassant `PC_EVENT_RETENTION_DAYS` (548 par défaut) et les
états plus anciens que le minimum entre ce délai et 70 jours. Le rapport
contient uniquement trois nombres. Toute politique de suppression exige
une décision distincte de la Commission.

La CI démarre une instance MySQL jetable, crée une base vide `actif_test`
et lance `python -B test_mysql_cycle.py`. Elle simule deux lecteurs
concurrents, deux envois identiques et une erreur de collecte. Le
[verrou MySQL](https://dev.mysql.com/doc/refman/8.0/en/locking-functions.html)
reste sur une connexion réservée à cet effet pendant les transactions des
postes. Les événements et sessions des tests ne sortent pas du runner.
