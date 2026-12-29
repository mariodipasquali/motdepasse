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

## Clés d'accès (passkeys)

L'application peut exiger un déverrouillage par **clé d'accès** (passkey
WebAuthn) : empreinte digitale, Face ID, code d'appareil ou Windows Hello.
La Basic Auth nginx reste en place devant.

- Disponible **uniquement via `https://mdpmario.duckdns.org`** (les passkeys
  exigent un nom de domaine) ;
- **L'accès par IP (`https://IP-DU-VPS:8443/`) n'est jamais soumis aux
  passkeys** : il reste protégé par la Basic Auth seule, sur tous les
  navigateurs, même après la création d'une clé ;
- À la première visite sur le domaine : bouton « Créer ma clé d'accès » ;
- Une fois créée, chaque visite demande le déverrouillage biométrique ;
- La session reste déverrouillée **30 jours** sur l'appareil (cookie
  `Secure` + `HttpOnly` + `SameSite=Strict`) ;
- Gestion : bouton 🔑 dans l'en-tête (liste, ajout, suppression des clés) ;
- Tant qu'aucune clé n'est créée, l'application reste accessible comme
  avant (derrière la Basic Auth seule).

### Code TOTP (protection de l'accès par IP)

En complément des passkeys, l'accès par **IP** peut être protégé par un
**code TOTP** (6 chiffres, changeant toutes les 30 s, RFC 6238 — le principe
Google Authenticator). Le domaine n'est pas concerné (il a la passkey).

- Activation : bouton 🔑 → section « Code TOTP » → **Activer** → recopier la
  clé affichée dans votre application d'authentification (Google
  Authenticator, Aegis, 2FAS…) → saisir le code à 6 chiffres → Valider ;
- Une fois activé, toute visite via l'IP demande le code (écran dédié) ;
- Session de 30 jours après validation (cookie `Secure` + `HttpOnly` +
  `SameSite=Strict`) ;
- Désactivation : bouton 🔑 → ✕ dans la section Code TOTP ;
- Secours (téléphone perdu) : `sudo sqlite3 /opt/mdp/mdp.db "DELETE FROM
  totp;"` puis `sudo systemctl restart mdp` — l'IP redevient accessible en
  Basic Auth seule.

### En cas de perte de l'appareil

Supprimer toutes les clés enregistrées en SSH sur le VPS :

```bash
sudo sqlite3 /opt/mdp/mdp.db "DELETE FROM passkeys;"
```

L'application redevient alors à l'état initial (Basic Auth seule) et une
nouvelle clé pourra être créée. Note : les sessions déjà déverrouillées
expirent au redémarrage du service.

### Implémentation

WebAuthn en Python pur (aucune dépendance) : décodeur CBOR, courbe P-256
pour la vérification ES256, challenges à usage unique (5 min), compteur de
signatures anti-rejeu, origine et rpId vérifiés (`mdpmario.duckdns.org`).

## Mise à jour du script

```bash
cd /root/paquet-mdp && git pull
sudo cp mdp.py /opt/mdp/mdp.py
sudo systemctl restart mdp
```

(ne jamais toucher à `mdp.db` ni à `fichiers/`)
