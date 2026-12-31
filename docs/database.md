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

## Rétention

Aucune lecture de statistiques ne déclenche de purge. Si les suppressions sont autorisées puis explicitement activées, les sessions closes et événements dépassant `PC_EVENT_RETENTION_DAYS` (548 par défaut) deviennent éligibles à la prochaine ingestion. Les états courants sont alors conservés au plus 70 jours.
