#!/bin/bash
# =============================================================================
# Installation de l'application "Mots de passe" sur un VPS Debian/Ubuntu.
# Se suppose que l'application "Compte bancaire" est deja installee
# (nginx, certificat auto-signe et python3 en place) ; sinon, le script
# installe ce qui manque.
#
#   - dossier unique /opt/mdp (script, base, fichiers/)
#   - service systemd "mdp" (port 8001, demarrage auto, relance si crash)
#   - nginx : HTTPS sur le port 8443 + Basic Auth
#
# Usage :  sudo bash install2.sh
# =============================================================================
set -euo pipefail

APPLI_DIR=/opt/mdp
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"

[ "$(id -u)" -eq 0 ] || { echo "A lancer en root : sudo bash install2.sh"; exit 1; }
[ -f "$SRC_DIR/mdp.py" ] || { echo "mdp.py introuvable a cote de install2.sh"; exit 1; }

echo "== 1/5  Paquets =="
apt-get update -qq
apt-get install -y -qq python3 nginx apache2-utils curl > /dev/null

echo "== 2/5  Dossier $APPLI_DIR =="
mkdir -p "$APPLI_DIR"
cp "$SRC_DIR/mdp.py" "$APPLI_DIR/"
chown -R www-data:www-data "$APPLI_DIR"
chmod 750 "$APPLI_DIR"

echo "== 3/5  Service systemd (port 8001) =="
cp "$SRC_DIR/mdp.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now mdp.service
sleep 1
curl -fsS http://127.0.0.1:8001/ > /dev/null || { echo "!! l'application ne repond pas sur 127.0.0.1:8001"; exit 1; }
echo "   application demarree sur 127.0.0.1:8001 (invisible d'Internet)"

echo "== 4/5  Authentification =="
if [ -f /etc/nginx/.htpasswd_compte ]; then
    read -rp "Reutiliser les identifiants de l'application Compte bancaire ? (O/n) " REP
    if [ "${REP:-O}" != "n" ] && [ "${REP:-O}" != "N" ]; then
        cp /etc/nginx/.htpasswd_compte /etc/nginx/.htpasswd_mdp
        echo "   identifiants partages avec l'application Compte bancaire"
    else
        read -rp "Nom d'utilisateur : " UTILISATEUR
        htpasswd -B -c /etc/nginx/.htpasswd_mdp "$UTILISATEUR"
    fi
else
    read -rp "Nom d'utilisateur : " UTILISATEUR
    htpasswd -B -c /etc/nginx/.htpasswd_mdp "$UTILISATEUR"
fi
chown root:www-data /etc/nginx/.htpasswd_mdp
chmod 640 /etc/nginx/.htpasswd_mdp

echo "== 5/5  nginx (port 8443) =="
# certificat : reutilise celui de l'app 1 s'il existe, sinon en genere un
mkdir -p /etc/nginx/ssl
if [ ! -f /etc/nginx/ssl/compte_bancaire.crt ]; then
    openssl req -x509 -nodes -newkey rsa:2048 -days 1825 \
        -keyout /etc/nginx/ssl/compte_bancaire.key -out /etc/nginx/ssl/compte_bancaire.crt \
        -subj "/CN=compte_bancaire" > /dev/null 2>&1
    echo "   certificat auto-signe genere (avertissement navigateur a la 1re visite)"
else
    echo "   certificat existant reutilise"
fi
cp "$SRC_DIR/nginx-mdp.conf" /etc/nginx/sites-available/mdp
ln -sf /etc/nginx/sites-available/mdp /etc/nginx/sites-enabled/mdp
nginx -t
systemctl enable --now nginx
systemctl reload nginx

echo
echo "============================================================"
echo " Installation terminee."
echo "   Application : https://<IP-du-VPS>:8443/"
echo "   Service      : systemctl status mdp"
echo "   Donnees      : $APPLI_DIR (mdp.db + fichiers/)"
echo " Pensez a ouvrir le port 8443 (firewall / manager Infomaniak)."
echo "============================================================"
