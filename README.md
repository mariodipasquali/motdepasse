# Mots de passe & coordonnées — déploiement VPS (application n°2)

Gestionnaire d'identifiants (Intitulé, Login, MdP1, MdP2, Adresse Web,
eMail, Téléphone 1/2, Divers) avec fichier joint optionnel par
enregistrement. Un seul fichier Python, aucune dépendance.

## Contenu du paquet

| Fichier | Rôle |
|---|---|
| `mdp.py` | l'application (port 8001) |
| `mdp.service` | service systemd `mdp` |
| `nginx-mdp.conf` | HTTPS + Basic Auth sur le port 8443 |
| `install2.sh` | installation automatisée |

## Installation

```bash
# sur le VPS
git clone https://github.com/mariodipasquali/motdepasse.git /root/paquet-mdp
cd /root/paquet-mdp && git checkout vibe/app-mdp-08228a
sudo bash install2.sh
```

Le script réutilise le certificat et (sur simple « Entrée ») les
identifiants de l'application Compte bancaire, ou en crée de nouveaux.

**Ouvrir le port 8443** (firewall / manager Infomaniak).

## Utilisation

`https://IP-DU-VPS:8443/` — même avertissement de certificat auto-signé
que pour l'application n°1 (à accepter une fois par appareil).

- **＋ Nouveau** : création d'un enregistrement, fichier joint optionnel ;
- **Recherche** : champ actif au-dessus du tableau, sur Intitulé,
  Adresse Web, eMail, Téléphone 1/2 et Divers (jamais sur Login/MdP) ;
- **Aperçu** : fenêtre flottante avec tous les champs — mots de passe
  masqués, révélables (👁) et copiables (📋, avec repli si le navigateur
  refuse le presse-papiers), adresse web cliquable, eMail en `mailto:`,
  téléphones en `tel:` — plus boutons **✎ Modifier** et **🗑 Supprimer**
  directement dans la fenêtre ;
- **Modifier** : fenêtre préremplie ; remplacement du fichier joint par un
  nouveau téléversement, ou suppression du joint (case à cocher) ;
- **Supprimer** : efface l'enregistrement **et** son fichier joint (avec
  confirmation) ;
- la ligne d'accueil n'affiche que l'**Intitulé** + le bouton 📎 (s'il y a
  un joint) + les trois boutons d'action ;
- les champs vides de l'aperçu sont affichés « (vide) » sans bouton de
  copie ;
- **mode sombre** : suit automatiquement la préférence du système
  (Paramètres d'affichage) ; le bouton 🌙/☀️ de l'en-tête bascule
  manuellement, choix mémorisé par navigateur (localStorage).

## Isolation avec l'application Compte bancaire

| | App 1 (Compte bancaire) | App 2 (Mots de passe) |
|---|---|---|
| Dossier | `/opt/compte_bancaire/` | `/opt/mdp/` |
| Port interne | 8000 | 8001 |
| Service systemd | `compte_bancaire` | `mdp` |
| Accès web | port 443 | port 8443 |

Arrêt/redémarrage indépendants : `sudo systemctl stop|start|restart mdp`.

## Données et sécurité

- Tout est dans `/opt/mdp` : `mdp.db` (base SQLite) et `fichiers/`
  (fichiers joints, renommés `<id>_<nom assaini>`, 20 Mo max) ;
- les mots de passe sont stockés **en clair** dans la base : la protection
  repose sur HTTPS + Basic Auth et sur les droits du dossier (`750`,
  propriétaire `www-data`) ;
- le serveur n'écoute que sur `127.0.0.1` : l'app n'est jamais exposée
  directement ;
- noms de fichiers assainis côté serveur (aucune écriture hors de
  `fichiers/`), téléchargement forcé en pièce jointe (jamais affiché ni
  exécuté par le navigateur).

## Mise à jour du script

```bash
cd /root/paquet-mdp && git pull
sudo cp mdp.py /opt/mdp/mdp.py
sudo systemctl restart mdp
```

(ne jamais toucher à `mdp.db` ni à `fichiers/`)
