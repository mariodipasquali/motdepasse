#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Gestionnaire de mots de passe et de coordonnées — web app serveur (aucune dépendance).

Usage    :  python3 mdp.py [port] [chemin_dossier]
             défauts : port 8001, dossier ~/mdp (surchargeable par la variable
             d'environnement MDP_DIR ; sur le VPS : /opt/mdp)
Arrêt    :  systemctl stop mdp (sur le serveur) — Ctrl+C en usage local
Contenu  : tout est regroupé dans le dossier principal :
             - mdp.db            la base SQLite
             - fichiers/         les fichiers joints téléchargés depuis le PC

Champs d'un enregistrement :
  Intitulé (obligatoire), Login, MdP1, MdP2, Adresse Web (lien cliquable),
  eMail, Téléphone1, Téléphone2, Divers, + un fichier joint optionnel.

Interface (page d'accueil) :
  - une ligne par enregistrement : Intitulé + bouton fichier joint (s'il y en
    a un) + boutons Aperçu / Modifier / Supprimer ;
  - Aperçu : fenêtre flottante avec tous les champs (mots de passe masqués,
    révélables et copiables d'un clic) ;
  - Modifier : fenêtre flottante préremplie, remplacement du fichier joint
    possible, suppression du joint possible ;
  - Supprimer : efface l'enregistrement ET son fichier joint.

Sécurité :
  - prévu pour tourner derrière nginx en HTTPS + Basic Auth (voir README) ;
  - les mots de passe sont stockés tels quels dans la base : la protection
    repose sur l'accès (HTTPS + auth) et sur les droits du dossier ;
  - noms de fichiers joints assainis (pas de traversal de chemin), taille
    max 20 Mo, téléchargement en pièce jointe (jamais exécuté par le
    navigateur).
"""

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import struct
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qsl, quote

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(errors="replace")
    sys.stderr.reconfigure(errors="replace")

try:
    PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8001
except ValueError:
    sys.exit(f"✖ Port invalide : {sys.argv[1]!r} (exemples corrects : 8001, 8002)")

DOSSIER = (sys.argv[2] if len(sys.argv) > 2 else None) \
    or os.environ.get("MDP_DIR") or os.path.expanduser("~/mdp")
DB_PATH = os.path.join(DOSSIER, "mdp.db")
DOSSIER_FICHIERS = os.path.join(DOSSIER, "fichiers")
MAX_TAILLE = 20 * 1024 * 1024   # 20 Mo max par fichier joint

# --- cle d'acces (passkey) : noms de services ---
RP_ID = "mdpmario.duckdns.org"                    # doit correspondre au domaine reel
RP_NAME = "Mots de passe & coordonnées"
ORIGIN = "https://" + RP_ID                        # origine attendue dans les reponses du navigateur

SCHEMA = """
CREATE TABLE IF NOT EXISTS enregistrements (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  intitule    TEXT NOT NULL,
  login       TEXT,
  mdp1        TEXT,
  mdp2        TEXT,
  adresse_web TEXT,
  email       TEXT,
  tel1        TEXT,
  tel2        TEXT,
  divers      TEXT,
  fichier     TEXT,   -- nom du fichier tel que stocke sur le disque
  fichier_nom TEXT    -- nom d'origine, pour le telechargement
);
CREATE TABLE IF NOT EXISTS passkeys (
  id        TEXT PRIMARY KEY,   -- credential id en base64url
  nom       TEXT,
  cle_x     BLOB NOT NULL,      -- coordonnees de la cle publique EC P-256
  cle_y     BLOB NOT NULL,
  compteur  INTEGER NOT NULL DEFAULT 0,
  cree      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS totp (
  id     INTEGER PRIMARY KEY CHECK (id = 1),
  secret TEXT NOT NULL,         -- cle partagee en base32 (RFC 6238)
  cree   TEXT NOT NULL
);
"""

def init_db():
    os.makedirs(DOSSIER_FICHIERS, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    try:
        db.execute("PRAGMA journal_mode=DELETE")
        db.executescript(SCHEMA)
        db.commit()
    finally:
        db.close()

def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db

def safe_nom(nom):
    """Nom de fichier assaini : aucun séparateur, aucun traversal possible."""
    base = os.path.basename(str(nom).replace("\\", "/"))
    s = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    s = s.lstrip(".") or "fichier"
    return s[:80]

def chemin_fichier(nom_stocke):
    return os.path.join(DOSSIER_FICHIERS, os.path.basename(nom_stocke))

def supprimer_fichier(nom_stocke):
    try:
        os.remove(chemin_fichier(nom_stocke))
    except OSError:
        pass

def champ(body, cle, obligatoire=False):
    v = body.get(cle)
    v = ("" if v is None else str(v)).strip()
    if obligatoire and not v:
        raise ValueError(f"le champ « {cle} » est obligatoire")
    return v or None

# ------------------------------------------------- cles d'acces (passkey/WebAuthn)

def b64u_encode(b):
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")

def b64u_decode(s):
    s = str(s)
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode("ascii"))

def cbor_decode(b, i=0):
    """Decodeur CBOR minimal (unsigned/negatif, octets, texte, listes, cartes,
    tags ignores, valeurs simples). Suffisant pour WebAuthn."""
    if i >= len(b):
        raise ValueError("CBOR tronque")
    ib = b[i]; mt = ib >> 5; ai = ib & 31; i += 1
    raw = b""
    if ai < 24:
        n = ai
    elif ai == 24: n = b[i]; raw = b[i:i+1]; i += 1
    elif ai == 25: n = int.from_bytes(b[i:i+2], "big"); raw = b[i:i+2]; i += 2
    elif ai == 26: n = int.from_bytes(b[i:i+4], "big"); raw = b[i:i+4]; i += 4
    elif ai == 27: n = int.from_bytes(b[i:i+8], "big"); raw = b[i:i+8]; i += 8
    elif ai == 31: raise ValueError("CBOR indefini non supporte")
    else: raise ValueError("CBOR invalide")
    if mt == 7:
        if ai == 20: return False, i
        if ai == 21: return True, i
        if ai in (22, 23): return None, i
        if ai in (25, 26, 27):
            return struct.unpack({25: ">e", 26: ">f", 27: ">d"}[ai], raw)[0], i
        raise ValueError("valeur CBOR simple non supportee")
    if mt == 0: return n, i
    if mt == 1: return -1 - n, i
    if mt == 2: return b[i:i+n], i + n
    if mt == 3: return b[i:i+n].decode("utf-8"), i + n
    if mt == 4:
        out = []
        for _ in range(n):
            v, i = cbor_decode(b, i); out.append(v)
        return out, i
    if mt == 5:
        out = {}
        for _ in range(n):
            k, i = cbor_decode(b, i)
            v, i = cbor_decode(b, i)
            out[k] = v
        return out, i
    if mt == 6:
        v, i = cbor_decode(b, i); return v, i
    raise ValueError("CBOR non supporte")

# courbe P-256 (affine, Python pur) pour la verification des signatures ES256
_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
_G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
      0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)

def _ec_add(P1, P2):
    if P1 is None: return P2
    if P2 is None: return P1
    x1, y1 = P1; x2, y2 = P2
    if x1 == x2:
        if (y1 + y2) % _P == 0: return None
        lam = (3*x1*x1 - 3) * pow(2*y1 % _P, _P - 2, _P) % _P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % _P, _P - 2, _P) % _P
    x3 = (lam*lam - x1 - x2) % _P
    y3 = (lam*(x1 - x3) - y1) % _P
    return (x3, y3)

def _ec_mul(k, P):
    R = None
    while k:
        if k & 1: R = _ec_add(R, P)
        P = _ec_add(P, P)
        k >>= 1
    return R

def _der_ecdsa(sig):
    """Decode une signature ECDSA encodee en DER : SEQUENCE{INTEGER r, INTEGER s}."""
    if len(sig) < 8 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise ValueError("signature DER invalide")
    i = 2
    def entier():
        nonlocal i
        if sig[i] != 0x02: raise ValueError("signature DER invalide")
        ln = sig[i+1]
        v = int.from_bytes(sig[i+2:i+2+ln], "big")
        i += 2 + ln
        return v
    r = entier(); s = entier()
    if i != len(sig): raise ValueError("signature DER invalide")
    return r, s

def ecdsa_p256_verifier(x, y):
    """Retourne une fonction verifier(digest, signature_der) -> bool."""
    Q = (x % _P, y % _P)
    def verifier(digest, sig):
        try:
            r, s = _der_ecdsa(sig)
        except (ValueError, IndexError):
            return False
        if not (1 <= r < _N and 1 <= s < _N): return False
        e = int.from_bytes(digest, "big") % _N
        w = pow(s, _N - 2, _N)
        R = _ec_add(_ec_mul(e * w % _N, _G), _ec_mul(r * w % _N, Q))
        return R is not None and R[0] % _N == r
    return verifier

def cose_vers_point(cle):
    """Extrait (x, y) d'une cle publique COSE ES256 (kty=EC2, crv=P-256, alg=-7)."""
    if not isinstance(cle, dict) or cle.get(1) != 2 or cle.get(3) != -7 or cle.get(-1) != 1:
        raise ValueError("cle publique non supportee (EC2/P-256/ES256 attendue)")
    x, y = cle.get(-2), cle.get(-3)
    if not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
        raise ValueError("coordonnees de cle publiques invalides")
    return int.from_bytes(x, "big"), int.from_bytes(y, "big")

def parse_authdata(ad):
    """authenticatorData -> (rpIdHash, flags, compteur, credential|None)."""
    if not isinstance(ad, (bytes, bytearray)) or len(ad) < 37:
        raise ValueError("authenticatorData trop court")
    ad = bytes(ad)
    rp_hash, flags = ad[:32], ad[32]
    compteur = int.from_bytes(ad[33:37], "big")
    i = 37
    cred = None
    if flags & 0x40:                       # attested credential data
        if len(ad) < i + 18: raise ValueError("authenticatorData tronque")
        i += 16                            # aaguid (non exploite)
        ln = int.from_bytes(ad[i:i+2], "big"); i += 2
        cred_id = ad[i:i+ln]; i += ln
        cle, i = cbor_decode(ad, i)
        cred = (cred_id, cle)
    return rp_hash, flags, compteur, cred

CHALLENGES = {}
CHALLENGE_DUREE = 300          # 5 minutes
SESSIONS = {}
SESSION_DUREE = 30 * 24 * 3600 # 30 jours

def nouveau_challenge():
    maintenant = time.time()
    for c in [c for c, e in CHALLENGES.items() if e < maintenant]:
        CHALLENGES.pop(c, None)
    ch = b64u_encode(os.urandom(32))
    CHALLENGES[ch] = maintenant + CHALLENGE_DUREE
    return ch

def consommer_challenge(ch):
    exp = CHALLENGES.pop(str(ch), None)
    if exp is None or exp < time.time():
        raise ValueError("challenge expire ou inconnu — rechargez la page")

def creer_session():
    token = b64u_encode(os.urandom(32))
    SESSIONS[token] = time.time() + SESSION_DUREE
    return token

def nb_passkeys():
    db = get_db()
    try:
        return db.execute("SELECT COUNT(*) FROM passkeys").fetchone()[0]
    finally:
        db.close()

def session_ok(handler):
    for part in (handler.headers.get("Cookie") or "").split(";"):
        part = part.strip()
        if part.startswith("mdp_sk="):
            exp = SESSIONS.get(part[7:])
            if exp and exp > time.time():
                return True
    return False

def sur_domaine(handler):
    """Vrai si la requete arrive via le domaine a passkeys (et non via l'IP)."""
    hote = (handler.headers.get("Host") or "").split(":")[0].strip().lower()
    return hote == RP_ID

# ---- code TOTP (seconde protection de l'acces par IP, RFC 6238) ----

TOTP_COOKIE = "mdp_tp"
TOTP_DUREE = 30 * 24 * 3600
TOTP_SESSIONS = {}

def totp_secret():
    db = get_db()
    try:
        r = db.execute("SELECT secret FROM totp WHERE id=1").fetchone()
        return r[0] if r else None
    finally:
        db.close()

def totp_configure():
    return totp_secret() is not None

def b32_propre(s):
    return (s or "").strip().replace(" ", "").replace("-", "").upper()

def b32_decode(s):
    s = b32_propre(s)
    return base64.b32decode(s + "=" * ((8 - len(s) % 8) % 8))

def code_totp(secret_b32, t=None):
    """Code a 6 chiffres pour l'instant t (defaut : maintenant)."""
    if t is None:
        t = time.time()
    mac = hmac.new(b32_decode(secret_b32), struct.pack(">Q", int(t // 30)),
                   hashlib.sha1).digest()
    d = mac[19] & 0x0F
    n = struct.unpack(">I", mac[d:d + 4])[0] & 0x7FFFFFFF
    return "%06d" % (n % 1000000)

def verifier_code_totp(secret_b32, code, fenetre=1):
    """Accepte le code courant et ceux des periodes voisines (horloge)."""
    code = (code or "").strip()
    maintenant = time.time()
    return any(hmac.compare_digest(code_totp(secret_b32, maintenant + d * 30), code)
               for d in (-fenetre, 0, fenetre))

def session_ip_ok(handler):
    """Session 30 jours obtenue en donnant un code TOTP valide (acces IP)."""
    prefixe = TOTP_COOKIE + "="
    for part in (handler.headers.get("Cookie") or "").split(";"):
        part = part.strip()
        if part.startswith(prefixe):
            exp = TOTP_SESSIONS.get(part[len(prefixe):])
            if exp and exp > time.time():
                return True
    return False

def totp_acces(handler):
    """Acces via l'IP : libre tant qu'aucun code TOTP n'est configure,
    sinon session 30 jours obtenue en donnant un code valide."""
    return not totp_configure() or session_ip_ok(handler)

def acces_donnees(handler):
    """Donnees accessibles : via le domaine, si aucune cle n'est encore
    configuree (demarrage initial) ou si une session debloquee par passkey
    est presente ; via l'IP, si aucun code TOTP n'est configure ou si une
    session TOTP valide est presente (la Basic Auth nginx reste en place
    devant dans tous les cas)."""
    if not sur_domaine(handler):
        return totp_acces(handler)
    return nb_passkeys() == 0 or session_ok(handler)

def totp_nouveau(handler):
    """Genere un secret a faire scanner/saisir dans l'appli d'authentification.
    Rien n'est enregistre tant que l'activation n'est pas confirmee par code."""
    if totp_configure() and not (session_ip_ok(handler) or session_ok(handler)):
        return {"error": "verrouille"}, 401
    secret = base64.b32encode(os.urandom(20)).decode("ascii")
    return {"secret": secret}, 200

def totp_activer(handler, body):
    """Enregistre le secret TOTP apres preuve par un code valide."""
    secret = b32_propre(str(body.get("secret") or ""))
    code = str(body.get("code") or "")
    if not secret or not code:
        return {"error": "secret et code requis"}, 400, None
    try:
        b32_decode(secret)
    except Exception:
        return {"error": "secret invalide (base32 attendu)"}, 400, None
    if totp_configure() and not (session_ip_ok(handler) or session_ok(handler)):
        return {"error": "verrouille"}, 401, None
    if not verifier_code_totp(secret, code):
        return {"error": "code incorrect — reessayez"}, 400, None
    db = get_db()
    try:
        db.execute("INSERT OR REPLACE INTO totp(id, secret, cree) VALUES (1, ?, ?)",
                   (secret, time.strftime("%d/%m/%Y %H:%M")))
        db.commit()
    finally:
        db.close()
    return {"ok": True}, 200, creer_session_ip()

def totp_verifier(handler, body):
    secret = totp_secret()
    if secret is None:
        return {"error": "aucun code TOTP configure"}, 400, None
    if not verifier_code_totp(secret, str(body.get("code") or "")):
        return {"error": "code incorrect"}, 401, None
    return {"ok": True}, 200, creer_session_ip()

def totp_suppr(handler, body):
    """Desactive le code TOTP (session TOTP ou passkey valide requise."""
    if not (session_ip_ok(handler) or session_ok(handler)):
        return {"error": "verrouille"}, 401, None
    db = get_db()
    try:
        db.execute("DELETE FROM totp")
        db.commit()
    finally:
        db.close()
    return {"ok": True}, 200, None

def totp_statut(handler):
    return {"configure": totp_configure(),
            "debloque": session_ip_ok(handler),
            "sur_domaine": sur_domaine(handler)}

def creer_session_ip():
    token = b64u_encode(os.urandom(32))
    TOTP_SESSIONS[token] = time.time() + TOTP_DUREE
    return token

def verifier_client_data(cd_raw, type_attendu, challenge):
    try:
        client = json.loads(cd_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("clientDataJSON illisible")
    if client.get("type") != type_attendu:
        raise ValueError("type de reponse inattendu")
    if client.get("origin") != ORIGIN:
        raise ValueError("origine inattendue : " + str(client.get("origin")))
    if client.get("challenge") != challenge:
        raise ValueError("challenge non concordant")
    return client

def verifier_flags_authdata(rp_hash, flags):
    if rp_hash != hashlib.sha256(RP_ID.encode()).digest():
        raise ValueError("identifiant de site (rpId) inattendu")
    if not flags & 0x01:
        raise ValueError("presence de l'utilisateur non prouvee")
    if not flags & 0x04:
        raise ValueError("verification utilisateur (biometrie/PIN) manquante")

def passkey_options(handler, q):
    mode = q.get("mode") or "auth"
    n = nb_passkeys()
    if mode == "register":
        if n > 0 and not session_ok(handler):
            return {"error": "verrouille"}, 401, None
        ch = nouveau_challenge()
        db = get_db()
        try:
            exister = [{"type": "public-key", "id": r[0]}
                       for r in db.execute("SELECT id FROM passkeys")]
        finally:
            db.close()
        opts = {"mode": "register",
                "rp": {"id": RP_ID, "name": RP_NAME},
                "user": {"id": b64u_encode(b"mario-mdp"), "name": "mario",
                         "displayName": "Mots de passe"},
                "challenge": ch,
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                "timeout": 180000, "attestation": "none",
                "excludeCredentials": exister,
                "authenticatorSelection": {"residentKey": "preferred",
                                           "userVerification": "required"}}
        return opts, 200, None
    if n == 0:
        raise ValueError("aucune cle d'acces n'est encore configuree")
    ch = nouveau_challenge()
    return {"mode": "auth", "challenge": ch, "rpId": RP_ID,
            "timeout": 180000, "userVerification": "required",
            "allowCredentials": []}, 200, None

def passkey_register(handler, body):
    ch = str(body.get("challenge") or "")
    consommer_challenge(ch)
    resp = body.get("response") or {}
    cd_raw = b64u_decode(resp.get("clientDataJSON") or "")
    att_raw = b64u_decode(resp.get("attestationObject") or "")
    verifier_client_data(cd_raw, "webauthn.create", ch)
    obj, _ = cbor_decode(att_raw)
    rp_hash, flags, compteur, cred = parse_authdata(obj.get("authData"))
    verifier_flags_authdata(rp_hash, flags)
    if cred is None:
        raise ValueError("aucune cle dans la reponse de l'authentificateur")
    cred_id, cose = cred
    if b64u_encode(cred_id) != str(body.get("id") or ""):
        raise ValueError("identifiant de cle non concordant")
    x, y = cose_vers_point(cose)
    cred_txt = b64u_encode(cred_id)
    db = get_db()
    try:
        if db.execute("SELECT 1 FROM passkeys WHERE id=?", (cred_txt,)).fetchone():
            raise ValueError("cette cle est deja enregistree")
        db.execute("INSERT INTO passkeys(id, nom, cle_x, cle_y, compteur, cree) VALUES (?,?,?,?,?,?)",
                   (cred_txt, "Cle du " + time.strftime("%d/%m/%Y %H:%M"),
                    x.to_bytes(32, "big"), y.to_bytes(32, "big"), compteur,
                    time.strftime("%Y-%m-%d %H:%M")))
        db.commit()
    finally:
        db.close()
    return {"ok": True}, 200, creer_session()

def passkey_verify(handler, body):
    ch = str(body.get("challenge") or "")
    consommer_challenge(ch)
    cred_txt = str(body.get("id") or "")
    db = get_db()
    try:
        row = db.execute("SELECT * FROM passkeys WHERE id=?", (cred_txt,)).fetchone()
    finally:
        db.close()
    if row is None:
        raise ValueError("cle inconnue")
    resp = body.get("response") or {}
    cd_raw = b64u_decode(resp.get("clientDataJSON") or "")
    verifier_client_data(cd_raw, "webauthn.get", ch)
    ad = b64u_decode(resp.get("authenticatorData") or "")
    sig = b64u_decode(resp.get("signature") or "")
    rp_hash, flags, compteur, _ = parse_authdata(ad)
    verifier_flags_authdata(rp_hash, flags)
    ancien = row["compteur"]
    if not (compteur == 0 and ancien == 0) and compteur <= ancien:
        raise ValueError("compteur de signature suspect (rejeu ?)")
    # message signe selon WebAuthn : authenticatorData || SHA-256(clientDataJSON)
    digest = hashlib.sha256(ad + hashlib.sha256(cd_raw).digest()).digest()
    verifier = ecdsa_p256_verifier(int.from_bytes(row["cle_x"], "big"),
                                   int.from_bytes(row["cle_y"], "big"))
    if not verifier(digest, sig):
        raise ValueError("signature invalide")
    db = get_db()
    try:
        db.execute("UPDATE passkeys SET compteur=? WHERE id=?", (compteur, cred_txt))
        db.commit()
    finally:
        db.close()
    return {"ok": True}, 200, creer_session()

def passkey_liste(handler):
    if not session_ok(handler):
        return {"error": "verrouille"}, 401
    db = get_db()
    try:
        cles = [{"id": r["id"], "nom": r["nom"], "cree": r["cree"]}
                for r in db.execute("SELECT id, nom, cree FROM passkeys ORDER BY cree")]
    finally:
        db.close()
    return {"cles": cles}, 200

def passkey_suppr(handler, body):
    if not session_ok(handler):
        return {"error": "verrouille"}, 401, None
    cred_txt = str(body.get("id") or "")
    db = get_db()
    try:
        db.execute("DELETE FROM passkeys WHERE id=?", (cred_txt,))
        db.commit()
    finally:
        db.close()
    return {"ok": True}, 200, None

# ---------------------------------------------------------------- API
def api_liste(q):
    """Liste complète, ou filtrée par recherche plein texte sur Intitulé,
    Adresse Web, eMail, Téléphone 1/2 et Divers (jamais sur Login/MdP)."""
    recherche = (q.get("q") or "").strip()
    where, params = "", []
    if recherche:
        # jokers SQL échappés : recherche littérale
        like = "%" + recherche.replace("\\", "\\\\").replace("%", "\\%") \
            .replace("_", "\\_") + "%"
        conds = []
        for col in ("intitule", "adresse_web", "email", "tel1", "tel2", "divers"):
            conds.append(f"{col} LIKE ? ESCAPE '\\'")
            params.append(like)
        where = " WHERE (" + " OR ".join(conds) + ")"
    db = get_db()
    try:
        lignes = [dict(r) for r in db.execute(
            "SELECT id, intitule, fichier_nom FROM enregistrements" + where +
            " ORDER BY intitule COLLATE NOCASE", params)]
        return {"enregistrements": lignes, "total": len(lignes)}
    finally:
        db.close()

def api_record(q):
    try:
        rid = int(q.get("id", ""))
    except ValueError:
        raise ValueError("identifiant invalide")
    db = get_db()
    try:
        r = db.execute("SELECT * FROM enregistrements WHERE id=?", (rid,)).fetchone()
        if r is None:
            raise ValueError("enregistrement introuvable")
        return dict(r)
    finally:
        db.close()

def api_creation(body):
    db = get_db()
    try:
        with db:
            cur = db.execute(
                "INSERT INTO enregistrements(intitule, login, mdp1, mdp2, "
                "adresse_web, email, tel1, tel2, divers) VALUES (?,?,?,?,?,?,?,?,?)",
                (champ(body, "intitule", obligatoire=True),
                 champ(body, "login"), champ(body, "mdp1"), champ(body, "mdp2"),
                 champ(body, "adresse_web"), champ(body, "email"),
                 champ(body, "tel1"), champ(body, "tel2"), champ(body, "divers")))
        return {"ok": True, "id": cur.lastrowid}
    finally:
        db.close()

def api_modification(body):
    try:
        rid = int(body.get("id", ""))
    except (ValueError, TypeError):
        raise ValueError("identifiant invalide")
    db = get_db()
    try:
        with db:
            r = db.execute("SELECT fichier FROM enregistrements WHERE id=?",
                           (rid,)).fetchone()
            if r is None:
                raise ValueError("enregistrement introuvable")
            db.execute(
                "UPDATE enregistrements SET intitule=?, login=?, mdp1=?, mdp2=?, "
                "adresse_web=?, email=?, tel1=?, tel2=?, divers=? WHERE id=?",
                (champ(body, "intitule", obligatoire=True),
                 champ(body, "login"), champ(body, "mdp1"), champ(body, "mdp2"),
                 champ(body, "adresse_web"), champ(body, "email"),
                 champ(body, "tel1"), champ(body, "tel2"), champ(body, "divers"),
                 rid))
            if body.get("fichier_supprimer") and r["fichier"]:
                supprimer_fichier(r["fichier"])
                db.execute("UPDATE enregistrements SET fichier=NULL, "
                           "fichier_nom=NULL WHERE id=?", (rid,))
        return {"ok": True}
    finally:
        db.close()

def api_suppression(body):
    try:
        rid = int(body.get("id", ""))
    except (ValueError, TypeError):
        raise ValueError("identifiant invalide")
    db = get_db()
    try:
        with db:
            r = db.execute("SELECT fichier FROM enregistrements WHERE id=?",
                           (rid,)).fetchone()
            if r is None:
                raise ValueError("enregistrement introuvable")
            if r["fichier"]:
                supprimer_fichier(r["fichier"])
            db.execute("DELETE FROM enregistrements WHERE id=?", (rid,))
        return {"ok": True}
    finally:
        db.close()

def api_upload_fichier(handler, q, data):
    """Enregistre un fichier joint téléversé (corps brut, nom en paramètre)."""
    try:
        rid = int(q.get("id", ""))
    except ValueError:
        raise ValueError("identifiant invalide")
    nom_orig = q.get("nom") or "fichier"
    if len(data) > MAX_TAILLE:
        raise ValueError("fichier trop volumineux (max 20 Mo)")
    if not data:
        raise ValueError("fichier vide")
    db = get_db()
    try:
        with db:
            r = db.execute("SELECT fichier FROM enregistrements WHERE id=?",
                           (rid,)).fetchone()
            if r is None:
                raise ValueError("enregistrement introuvable")
            if r["fichier"]:
                supprimer_fichier(r["fichier"])
            nom_stocke = f"{rid}_{safe_nom(nom_orig)}"
            with open(chemin_fichier(nom_stocke), "wb") as f:
                f.write(data)
            db.execute("UPDATE enregistrements SET fichier=?, fichier_nom=? "
                       "WHERE id=?", (nom_stocke, nom_orig, rid))
        return {"ok": True}
    finally:
        db.close()

# ---------------------------------------------------------------- interface
PAGE = """<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mots de passe</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>%F0%9F%94%90</text></svg>">
<style>
:root{--bleu:#4f46e5;--fond:#f2f4f8;--carte:#fff;--texte:#1c2130;--texte2:#616a80;--bord:#e4e7ef;--ko:#dc2626;--ombre:0 1px 2px rgba(16,24,40,.06),0 1px 3px rgba(16,24,40,.08);--rayon:14px;--fond-2:#fafbfe;--survol:#f7f8fd;--bord-2:#eef0f6;--lien:#4f46e5;--ok-fond:#dcfce7;--ok-texte:#16a34a;--danger-fond:#fee2e2;--toast-fond:#1c2130;--toast-texte:#fff}
/* mode sombre : suit la préférence système, sauf choix explicite (bouton 🌙) */
@media(prefers-color-scheme:dark){
:root:not([data-theme=clair]){--bleu:#818cf8;--fond:#12141d;--carte:#1c2130;--texte:#e8eaf2;--texte2:#9aa3b8;--bord:#2c3245;--ko:#f87171;--ombre:0 1px 2px rgba(0,0,0,.4),0 1px 3px rgba(0,0,0,.4);--fond-2:#232839;--survol:#232839;--bord-2:#232839;--lien:#a5b4fc;--ok-fond:#14532d;--ok-texte:#86efac;--danger-fond:#7f1d1d;--toast-fond:#e8eaf2;--toast-texte:#12141d}
}
:root[data-theme=sombre]{--bleu:#818cf8;--fond:#12141d;--carte:#1c2130;--texte:#e8eaf2;--texte2:#9aa3b8;--bord:#2c3245;--ko:#f87171;--ombre:0 1px 2px rgba(0,0,0,.4),0 1px 3px rgba(0,0,0,.4);--fond-2:#232839;--survol:#232839;--bord-2:#232839;--lien:#a5b4fc;--ok-fond:#14532d;--ok-texte:#86efac;--danger-fond:#7f1d1d;--toast-fond:#e8eaf2;--toast-texte:#12141d}
*{box-sizing:border-box}
body{margin:0;font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--fond);color:var(--texte)}
header{position:sticky;top:0;z-index:10;background:linear-gradient(135deg,#4338ca,#6d28d9);color:#fff;padding:12px 18px;display:flex;align-items:center;gap:12px;box-shadow:var(--ombre)}
header h1{font-size:1.05rem;margin:0;flex:1}
header .nb{font-size:.8rem;opacity:.85}
button{font:inherit;border:none;border-radius:10px;padding:7px 14px;cursor:pointer;background:var(--bleu);color:#fff;font-weight:600;transition:filter .12s}
button:hover{filter:brightness(1.08)}
button.sec{background:var(--carte);color:var(--texte);border:1px solid var(--bord);box-shadow:var(--ombre)}
button.danger{background:var(--danger-fond);color:var(--ko)}
main{max-width:960px;margin:0 auto;padding:16px}
.carte{background:var(--carte);border:1px solid var(--bord);border-radius:var(--rayon);box-shadow:var(--ombre);overflow:hidden}
table{width:100%;border-collapse:collapse}
th{font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;color:var(--texte2);text-align:left;padding:10px 14px;border-bottom:1px solid var(--bord);background:var(--fond-2)}
td{padding:9px 14px;border-bottom:1px solid var(--bord-2)}
tbody tr:hover td{background:var(--survol)}
td .intitule{font-weight:600;overflow-wrap:anywhere}
td .actions{white-space:nowrap;text-align:right}
td .actions button{padding:4px 10px;font-size:.82rem;margin-left:4px}
td .actions button[title]{padding:4px 9px}
.vide{text-align:center;color:var(--texte2);padding:32px 10px;font-style:italic}
#voile{position:fixed;inset:0;background:rgba(15,18,34,.45);backdrop-filter:blur(3px);z-index:99;display:none}
.modal{position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);z-index:100;width:min(560px,95vw);max-height:92vh;overflow-y:auto;display:flex;flex-direction:column;background:var(--carte);border:1px solid var(--bord);border-radius:var(--rayon);box-shadow:0 24px 64px rgba(15,18,34,.35);padding:12px 16px;animation:pop .18s ease-out}
@keyframes pop{from{opacity:0;transform:translate(-50%,-48%) scale(.97)}to{opacity:1;transform:translate(-50%,-50%) scale(1)}}
.modal h2{margin:0 0 6px;font-size:1.05rem;padding-right:40px;flex:none}
.fermer{position:absolute;top:12px;right:12px;padding:4px 11px;font-size:.95rem}
label{display:block;margin-bottom:4px}
label span{display:block;font-size:.72rem;color:var(--texte2);margin-bottom:2px;font-weight:600}
input,textarea{width:100%;font:inherit;padding:5px 9px;border:1.5px solid var(--bord);border-radius:9px;background:var(--carte);color:var(--texte)}
input:focus,textarea:focus{outline:none;border-color:var(--bleu)}
textarea{resize:vertical;min-height:44px}
#form_edit{display:flex;flex-direction:column;flex:1;min-height:0}
#e_div{flex:1;min-height:40px;max-height:240px}
.modal .pied{display:flex;justify-content:flex-end;gap:8px;margin-top:8px;flex:none}
.fiche{display:flex;flex-direction:column;gap:4px}
.fiche .ligne{display:flex;align-items:center;gap:8px;padding:4px 8px;border:1px solid var(--bord);border-radius:9px;background:var(--fond-2)}
.fiche .lib{font-size:.72rem;text-transform:uppercase;letter-spacing:.04em;color:var(--texte2);width:110px;flex-shrink:0;font-weight:600}
.fiche .val{flex:1;min-width:0;overflow-wrap:anywhere;font-weight:600}
.fiche .val a{color:var(--lien);text-decoration:none;font-weight:600}
.fiche .val a:hover{text-decoration:underline}
.fiche button{padding:3px 9px;font-size:.78rem}
.fiche button.copie{background:var(--ok-fond);color:var(--ok-texte)}
.mdp{letter-spacing:.18em}
.recherche{margin-bottom:12px}
.recherche input{width:100%;font:inherit;padding:10px 14px;border:1.5px solid var(--bord);border-radius:12px;background:var(--carte);color:var(--texte);box-shadow:var(--ombre)}
.recherche input:focus{outline:none;border-color:var(--bleu)}
#toast{position:fixed;bottom:24px;left:50%;transform:translateX(-50%);z-index:200;background:var(--toast-fond);color:var(--toast-texte);padding:11px 20px;border-radius:12px;font-size:.9rem;box-shadow:0 8px 24px rgba(15,18,34,.35);opacity:0;pointer-events:none;transition:opacity .2s,transform .2s;max-width:90vw}
#toast.visible{opacity:1;transform:translateX(-50%) translateY(-4px)}
@media(max-width:600px){td .actions button{padding:6px 9px}.fiche .lib{width:88px}}
#ecran_cle{position:fixed;inset:0;z-index:400;background:var(--fond);display:none;align-items:center;justify-content:center}
#ecran_cle .boite{max-width:430px;width:92vw;background:var(--carte);border:1px solid var(--bord);border-radius:var(--rayon);box-shadow:var(--ombre);padding:26px 22px;text-align:center}
#ecran_cle h2{margin:0 0 10px}
#ecran_cle p{margin:0;color:var(--texte2);font-size:.92rem;line-height:1.5}
#btn_cle{width:100%;margin-top:16px;padding:11px;font-size:.95rem}
#btn_cle_plus_tard{width:100%;margin-top:8px;display:none}
#cle_msg{margin-top:10px;color:var(--ko);font-size:.88rem;min-height:1.3em;overflow-wrap:anywhere}
#ecran_totp{position:fixed;inset:0;z-index:400;background:var(--fond);display:none;align-items:center;justify-content:center}
#ecran_totp .boite{max-width:430px;width:92vw;background:var(--carte);border:1px solid var(--bord);border-radius:var(--rayon);box-shadow:var(--ombre);padding:26px 22px;text-align:center}
#ecran_totp h2{margin:0 0 10px}
#ecran_totp p{margin:0;color:var(--texte2);font-size:.92rem;line-height:1.5}
#totp_code{width:100%;margin-top:16px;padding:11px;font-size:1.15rem;text-align:center;letter-spacing:8px;border:1px solid var(--bord);border-radius:8px;background:var(--fond);color:var(--texte)}
#totp_valider{width:100%;margin-top:10px;padding:11px;font-size:.95rem}
#totp_msg{margin-top:10px;color:var(--ko);font-size:.88rem;min-height:1.3em;overflow-wrap:anywhere}
.gcrow{display:flex;align-items:center;gap:8px;padding:7px 10px;border:1px solid var(--bord);border-radius:10px;background:var(--fond-2);font-size:.86rem}
.gcrow .nom{flex:1;overflow-wrap:anywhere;font-weight:600}
</style></head><body>
<header>
<h1>🔐 Mots de passe &amp; coordonnées</h1>
<span class="nb" id="nb"></span>
<button class="sec" id="btn_theme" title="Basculer mode clair/sombre">🌙</button>
<button class="sec" id="btn_gest" style="display:none" title="Clés d'accès (passkeys)">🔑</button>
<button id="btn_nouveau">＋ Nouveau</button>
</header>
<main>
<div class="recherche"><input id="f_recherche" placeholder="🔍 Rechercher (intitulé, adresse web, eMail, téléphones, divers)…"></div>
<div class="carte">
<table>
<thead><tr><th>Intitulé</th><th>Fichier joint</th><th></th></tr></thead>
<tbody id="tbody"></tbody>
</table>
</div>
</main>
<div id="voile"></div>
<div id="toast" role="status" aria-live="polite"></div>

<section class="modal" id="modal_apercu" style="display:none">
<button class="danger fermer" id="ap_fermer">✕</button>
<h2>👁 Aperçu</h2>
<div class="fiche" id="fiche"></div>
<div class="pied">
  <button type="button" class="danger" id="ap_suppr">✕ Supprimer</button>
  <span style="flex:1"></span>
  <button type="button" class="sec" id="ap_modifier">✎ Modifier</button>
</div>
</section>

<section class="modal" id="modal_edit" style="display:none">
<button class="danger fermer" id="ed_fermer">✕</button>
<h2 id="ed_titre">✎ Modification</h2>
<form id="form_edit">
<label><span>Intitulé (obligatoire)</span><input id="e_int" required></label>
<label><span>Login</span><input id="e_login"></label>
<label><span>Mot de passe 1</span><input id="e_mdp1" autocomplete="off"></label>
<label><span>Mot de passe 2</span><input id="e_mdp2" autocomplete="off"></label>
<label><span>Adresse web (lien cliquable)</span><input id="e_web" placeholder="https://…"></label>
<label><span>eMail</span><input id="e_mail" type="email"></label>
<label><span>Téléphone 1</span><input id="e_tel1"></label>
<label><span>Téléphone 2</span><input id="e_tel2"></label>
<label><span>Divers</span><textarea id="e_div"></textarea></label>
<label><span id="e_fic_label">Fichier joint (20 Mo max)</span><input id="e_fichier" type="file"></label>
<label id="e_suppr_fic_bloc" style="display:none"><span>Fichier actuellement joint</span>
  <div style="display:flex;gap:8px;align-items:center">
    <span id="e_fic_actuel" style="flex:1;font-size:.85rem;overflow-wrap:anywhere"></span>
    <a id="e_fic_dl" class="sec" style="padding:5px 10px;border:1px solid var(--bord);border-radius:8px;font-size:.8rem;text-decoration:none;color:var(--bleu)" download>Télécharger</a>
    <label style="margin:0;display:flex;gap:5px;align-items:center;font-size:.82rem"><input type="checkbox" id="e_suppr_fic" style="width:auto"> supprimer</label>
  </div>
</label>
<div class="pied">
  <button type="button" class="sec" id="ed_annuler">Annuler</button>
  <button type="submit">💾 Enregistrer</button>
</div>
</form>
</section>

<section id="ecran_cle">
<div class="boite">
<h2>🔑 Accès protégé</h2>
<p id="cle_texte"></p>
<button id="btn_cle">🔓 Déverrouiller</button>
<button id="btn_cle_plus_tard" class="sec">Continuer sans clé</button>
<div id="cle_msg"></div>
</div>
</section>

<section id="ecran_totp">
<div class="boite">
<h2>🔐 Accès protégé</h2>
<p>Cette application est protégée par un code TOTP. Entrez le code à 6 chiffres affiché par votre application d'authentification.</p>
<input id="totp_code" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="●●●●●●">
<button id="totp_valider">Valider</button>
<div id="totp_msg"></div>
</div>
</section>

<section class="modal" id="modal_cles" style="display:none">
<button class="danger fermer" id="gc_fermer">✕</button>
<h2>🔑 Clés d'accès</h2>
<div id="gc_liste" class="fiche"></div>
<div class="pied"><button type="button" id="gc_ajouter">＋ Ajouter une clé</button></div>
<div id="totp_zone" class="fiche" style="margin-top:10px"></div>
</section>

<script>
const $=id=>document.getElementById(id);
let EDIT_ID=null, COURANT=null, REVELE=false;
function esc(s){return String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function lienWeb(u){if(!u)return'';return new RegExp('^https?://','i').test(u)?u:'https://'+u}
let TOAST_T=null;
function toast(m,duree=3500){const t=$('toast');t.textContent=m;t.classList.add('visible');clearTimeout(TOAST_T);TOAST_T=setTimeout(()=>t.classList.remove('visible'),duree)}
async function apiPost(url,body){
  const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body||{})});
  if(!r.ok){let m='erreur '+r.status;try{m=(await r.json()).error||m}catch(e){}throw new Error(m)}
  return r.json();
}
async function apiGet(url){
  const r=await fetch(url);
  if(!r.ok){let m='erreur '+r.status;try{m=(await r.json()).error||m}catch(e){}throw new Error(m)}
  return r.json();
}
let TO=null;
async function charger(){
  try{
    const q=$('f_recherche').value.trim();
    const d=await apiGet('/api/data'+(q?'?q='+encodeURIComponent(q):''));
    $('nb').textContent=d.total+' enregistrement'+(d.total>1?'s':'');
    $('tbody').innerHTML=d.enregistrements.map(r=>'<tr>'+
      '<td class="intitule">'+esc(r.intitule)+'</td>'+
      '<td>'+(r.fichier_nom?'<button class="sec" onclick="telecharger('+r.id+')">📎 '+esc(r.fichier_nom)+'</button>':'<span style="color:var(--texte2)">—</span>')+'</td>'+
      '<td class="actions">'+
      '<button class="sec" onclick="apercu('+r.id+')">Aperçu</button>'+
      '<button class="sec" title="Modifier" onclick="modifier('+r.id+')">✎</button>'+
      '<button class="danger" title="Supprimer" onclick="suppr('+r.id+')">✕</button></td></tr>'
    ).join('')||'<tr><td colspan="3" class="vide">'+(q?'Aucun enregistrement ne correspond à cette recherche':'Aucun enregistrement — cliquez sur « ＋ Nouveau »')+'</td></tr>';
  }catch(e){toast('Erreur de chargement : '+e,8000)}
}
function telecharger(id){window.open('/api/fichier?id='+id)}
function voileOn(){ $('voile').style.display='block' }
function voileOff(){ $('voile').style.display='none'; $('modal_apercu').style.display='none'; $('modal_edit').style.display='none'; $('modal_cles').style.display='none' }
const LIBELLES={login:'Login',mdp1:'MdP 1',mdp2:'MdP 2',email:'eMail'};
function copier(txt,lib){
  const ok=function(){toast('✔ '+lib+' copié dans le presse-papiers')};
  const ko=function(){toast('✖ Copie impossible — recopiez manuellement',6000)};
  // voie moderne, puis repli universel (execCommand) si refusé par le
  // navigateur : au moins une des deux réussit sur tous les navigateurs.
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(txt).then(ok,function(){repli()});
  }else{repli()}
  function repli(){
    try{
      const t=document.createElement('textarea');
      t.value=txt;t.setAttribute('readonly','');
      t.style.position='fixed';t.style.left='-9999px';
      document.body.appendChild(t);t.select();t.setSelectionRange(0,txt.length);
      const res=document.execCommand('copy');
      document.body.removeChild(t);
      if(res)ok();else ko();
    }catch(e){ko()}
  }
}
// délégation : les boutons 📋 portent data-copy, la fiche est leur parent
// commun — aucun code JS n'est généré dans les attributs onclick.
document.addEventListener('click',function(ev){
  const b=ev.target.closest('[data-copy]');
  if(!b||!COURANT)return;
  const c=b.getAttribute('data-copy');
  copier(COURANT[c]||'',LIBELLES[c]||c);
  // retour visuel immédiat SUR le bouton, en plus du toast
  const ancien=b.textContent;
  b.textContent='✔';b.classList.add('copie');
  setTimeout(function(){b.textContent=ancien;b.classList.remove('copie')},1000);
});
function voirMdp(i){
  REVELE=!REVELE; afficherFiche(COURANT);
}
function ligneMdp(lib,v,champ){
  // champ vide : affiché clairement, sans bouton de copie
  if(!v)return '<div class="ligne"><span class="lib">'+lib+'</span><span class="val" style="color:var(--texte2);font-weight:400">(vide)</span></div>';
  return '<div class="ligne"><span class="lib">'+lib+'</span><span class="val mdp">'+esc(REVELE?v:'••••••••')+'</span><button class="sec" data-copy="'+champ+'">📋</button></div>';
}
function afficherFiche(r){
  const L=[];
  L.push('<div class="ligne"><span class="lib">Intitulé</span><span class="val">'+esc(r.intitule)+'</span></div>');
  if(r.login) L.push('<div class="ligne"><span class="lib">Login</span><span class="val">'+esc(r.login)+'</span><button class="sec" data-copy="login">📋</button></div>');
  if(r.mdp1||r.mdp2){
    L.push(ligneMdp('MdP 1',r.mdp1,'mdp1'));
    L.push(ligneMdp('MdP 2',r.mdp2,'mdp2'));
    L.push('<div class="ligne" style="justify-content:flex-end"><button class="sec" onclick="voirMdp()">'+(REVELE?'🙈 Masquer':'👁 Afficher')+'</button></div>');
  }
  if(r.adresse_web) L.push('<div class="ligne"><span class="lib">Adresse web</span><span class="val"><a href="'+esc(lienWeb(r.adresse_web))+'" target="_blank" rel="noopener">'+esc(r.adresse_web)+'</a></span></div>');
  if(r.email) L.push('<div class="ligne"><span class="lib">eMail</span><span class="val"><a href="mailto:'+esc(r.email)+'">'+esc(r.email)+'</a></span><button class="sec" data-copy="email">📋</button></div>');
  if(r.tel1) L.push('<div class="ligne"><span class="lib">Téléphone 1</span><span class="val"><a href="tel:'+esc(r.tel1.replace(/[^+0-9]/g,''))+'">'+esc(r.tel1)+'</a></span></div>');
  if(r.tel2) L.push('<div class="ligne"><span class="lib">Téléphone 2</span><span class="val"><a href="tel:'+esc(r.tel2.replace(/[^+0-9]/g,''))+'">'+esc(r.tel2)+'</a></span></div>');
  if(r.divers) L.push('<div class="ligne" style="align-items:flex-start"><span class="lib">Divers</span><span class="val" style="white-space:pre-wrap">'+esc(r.divers)+'</span></div>');
  if(r.fichier_nom) L.push('<div class="ligne"><span class="lib">Fichier</span><span class="val"><a href="/api/fichier?id='+r.id+'" download>📎 '+esc(r.fichier_nom)+'</a></span></div>');
  $('fiche').innerHTML=L.join('');
}
async function apercu(id){
  try{
    COURANT=await apiGet('/api/record?id='+id); REVELE=false;
    afficherFiche(COURANT);
    $('modal_apercu').style.display='block'; voileOn();
  }catch(e){toast(e.message)}
}
function remplirForm(r){
  EDIT_ID=r?r.id:null;
  $('ed_titre').textContent=r?'✎ Modifier : '+r.intitule:'＋ Nouvel enregistrement';
  $('e_int').value=r?r.intitule:''; $('e_login').value=r?(r.login||''):'';
  $('e_mdp1').value=r?(r.mdp1||''):''; $('e_mdp2').value=r?(r.mdp2||''):'';
  $('e_web').value=r?(r.adresse_web||''):''; $('e_mail').value=r?(r.email||''):'';
  $('e_tel1').value=r?(r.tel1||''):''; $('e_tel2').value=r?(r.tel2||''):'';
  $('e_div').value=r?(r.divers||''):'';
  $('e_fichier').value='';
  const bloc=$('e_suppr_fic_bloc');
  if(r&&r.fichier_nom){
    bloc.style.display='block';
    $('e_fic_actuel').textContent='📎 '+r.fichier_nom;
    $('e_fic_dl').href='/api/fichier?id='+r.id;
    $('e_suppr_fic').checked=false;
  }else{ bloc.style.display='none' }
}
async function modifier(id){
  try{
    remplirForm(await apiGet('/api/record?id='+id));
    $('modal_edit').style.display='block'; voileOn();
  }catch(e){toast(e.message)}
}
function nouveau(){ remplirForm(null); $('modal_edit').style.display='block'; voileOn() }
async function uploader(id,fichier){
  const buf=await fichier.arrayBuffer();
  const r=await fetch('/api/fichier?id='+id+'&nom='+encodeURIComponent(fichier.name),{method:'POST',body:buf});
  if(!r.ok){let m='erreur '+r.status;try{m=(await r.json()).error||m}catch(e){}throw new Error(m)}
}
async function enregistrer(ev){
  ev.preventDefault();
  const body={intitule:$('e_int').value,login:$('e_login').value,mdp1:$('e_mdp1').value,
    mdp2:$('e_mdp2').value,adresse_web:$('e_web').value,email:$('e_mail').value,
    tel1:$('e_tel1').value,tel2:$('e_tel2').value,divers:$('e_div').value};
  try{
    let id;
    if(EDIT_ID===null){
      id=(await apiPost('/api/creation',body)).id;
    }else{
      body.id=EDIT_ID;
      body.fichier_supprimer=$('e_suppr_fic').checked&&$('e_suppr_fic_bloc').style.display==='block';
      await apiPost('/api/modification',body);
      id=EDIT_ID;
    }
    const f=$('e_fichier').files[0];
    if(f){
      if(f.size>20*1024*1024)throw new Error('fichier trop volumineux (max 20 Mo)');
      await uploader(id,f);
    }
    voileOff(); charger();
  }catch(e){toast('⚠ '+e.message,6000)}
}
async function suppr(id){
  if(!confirm('Supprimer cet enregistrement (et son fichier joint éventuel) ?'))return;
  try{await apiPost('/api/suppression',{id:id});charger()}catch(e){toast('⚠ '+e.message)}
}
// mode clair/sombre : suit le système par défaut, mémorisé si basculé
function themeActuel(){
  const t=document.documentElement.getAttribute('data-theme');
  if(t)return t;
  return (window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches)?'sombre':'clair';
}
function appliquerTheme(){
  const t=localStorage.getItem('theme');
  if(t)document.documentElement.setAttribute('data-theme',t);
  $('btn_theme').textContent=(themeActuel()==='sombre')?'☀️':'🌙';
}
$('btn_theme').onclick=function(){
  const nv=(themeActuel()==='sombre')?'clair':'sombre';
  document.documentElement.setAttribute('data-theme',nv);
  localStorage.setItem('theme',nv);
  $('btn_theme').textContent=(nv==='sombre')?'☀️':'🌙';
};
appliquerTheme();
$('f_recherche').addEventListener('input',function(){clearTimeout(TO);TO=setTimeout(charger,300)});
$('ap_modifier').onclick=function(){
  if(!COURANT)return;
  const id=COURANT.id;
  voileOff();
  modifier(id);
};
$('ap_suppr').onclick=async function(){
  if(!COURANT)return;
  if(!confirm('Supprimer cet enregistrement (et son fichier joint éventuel) ?'))return;
  try{
    await apiPost('/api/suppression',{id:COURANT.id});
    COURANT=null;
    voileOff();
    charger();
  }catch(e){toast('⚠ '+e.message)}
};
$('btn_nouveau').onclick=nouveau;
$('ed_annuler').onclick=voileOff;
$('ap_fermer').onclick=voileOff;
$('ed_fermer').onclick=voileOff;
$('voile').onclick=voileOff;
$('form_edit').onsubmit=enregistrer;
// ---- cle d'acces (passkey / WebAuthn) ----
const DOMAINE_CLE='mdpmario.duckdns.org';
const SURDOMAINE=location.hostname===DOMAINE_CLE;
let SESSION_OK=false, CONFIGURE=false, MODE_CLE='debloquer';
function b64uEnc(buf){const b=new Uint8Array(buf);let s='';for(let i=0;i<b.length;i++)s+=String.fromCharCode(b[i]);return btoa(s).split('+').join('-').split('/').join('_').split('=').join('')}
function b64uDec(s){s=s.split('-').join('+').split('_').join('/');while(s.length%4)s+='=';const bin=atob(s);const b=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)b[i]=bin.charCodeAt(i);return b}
function cleMsg(m){$('cle_msg').textContent=m;if(m&&$('ecran_cle').style.display!=='flex')toast(m)}
function ecranCle(mode){
  MODE_CLE=mode;
  $('btn_cle').textContent=mode==='creer'?"🔑 Créer ma clé d'accès":'🔓 Déverrouiller';
  $('cle_texte').textContent=mode==='creer'
    ?"Première visite : créez une clé d'accès (empreinte, Face ID ou code de l'appareil). L'appareil restera déverrouillé 30 jours."
    :"Cette application est protégée par une clé d'accès. Déverrouillez avec votre empreinte, Face ID ou code de l'appareil.";
  $('btn_cle_plus_tard').style.display=mode==='creer'?'block':'none';
  $('ecran_cle').style.display='flex';
}
function ouvrirApp(){ $('ecran_cle').style.display='none'; $('ecran_totp').style.display='none'; $('btn_gest').style.display='inline-block'; charger() }
async function creerCle(){
  cleMsg('');
  if(!SURDOMAINE){cleMsg("La clé d'accès n'est disponible que via https://"+DOMAINE_CLE);return}
  if(!window.PublicKeyCredential){cleMsg("Ce navigateur ne gère pas les clés d'accès");return}
  try{
    const r0=await fetch('/api/passkey/options?mode=register');
    const opt=await r0.json();
    if(!r0.ok){cleMsg(opt.error||'erreur');return}
    const cred=await navigator.credentials.create({publicKey:{
      challenge:b64uDec(opt.challenge),
      rp:opt.rp,
      user:{id:b64uDec(opt.user.id),name:opt.user.name,displayName:opt.user.displayName},
      pubKeyCredParams:opt.pubKeyCredParams,
      timeout:opt.timeout,
      attestation:opt.attestation,
      excludeCredentials:(opt.excludeCredentials||[]).map(c=>({type:c.type,id:b64uDec(c.id)})),
      authenticatorSelection:opt.authenticatorSelection}});
    const corps={id:cred.id,rawId:b64uEnc(cred.rawId),type:cred.type,challenge:opt.challenge,
      response:{clientDataJSON:b64uEnc(cred.response.clientDataJSON),
                attestationObject:b64uEnc(cred.response.attestationObject)}};
    const r=await fetch('/api/passkey/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(corps)});
    const d=await r.json();
    if(!r.ok){cleMsg(d.error||'erreur');return}
    SESSION_OK=true;CONFIGURE=true;ouvrirApp();
    if($('modal_cles').style.display==='block')listerCles();
  }catch(e){cleMsg("Création annulée ou impossible : "+(e&&e.name?e.name+(e.message?' — '+e.message:''):String(e)))}
}
async function debloquer(){
  cleMsg('');
  if(!SURDOMAINE){cleMsg("Ouvrez https://"+DOMAINE_CLE+" pour déverrouiller (les clés d'accès exigent un nom de domaine)");return}
  try{
    const r0=await fetch('/api/passkey/options?mode=auth');
    const opt=await r0.json();
    if(!r0.ok){cleMsg(opt.error||'erreur');return}
    const cred=await navigator.credentials.get({publicKey:{
      challenge:b64uDec(opt.challenge),
      rpId:opt.rpId,
      timeout:opt.timeout,
      userVerification:opt.userVerification,
      allowCredentials:opt.allowCredentials}});
    const corps={id:cred.id,rawId:b64uEnc(cred.rawId),type:cred.type,challenge:opt.challenge,
      response:{clientDataJSON:b64uEnc(cred.response.clientDataJSON),
                authenticatorData:b64uEnc(cred.response.authenticatorData),
                signature:b64uEnc(cred.response.signature)}};
    const r=await fetch('/api/passkey/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(corps)});
    const d=await r.json();
    if(!r.ok){cleMsg(d.error||'erreur');return}
    SESSION_OK=true;ouvrirApp();
  }catch(e){cleMsg("Déverrouillage annulé ou impossible : "+(e&&e.name?e.name+(e.message?' — '+e.message:''):String(e)))}
}
$('btn_cle').onclick=()=>{MODE_CLE==='creer'?creerCle():debloquer()};
$('btn_cle_plus_tard').onclick=()=>{SESSION_OK=false;ouvrirApp()};
async function listerCles(){
  const r=await fetch('/api/passkey/list');
  const d=await r.json();
  if(!r.ok){toast('⚠ '+(d.error||'erreur'));return}
  const liste=d.cles||[];
  $('gc_liste').innerHTML=liste.map(c=>'<div class="gcrow"><span class="nom">'+esc(c.nom||c.id)+'</span><span style="color:var(--texte2);font-size:.72rem;white-space:nowrap">'+esc(c.cree||'')+'</span><button class="danger" data-delcle="'+esc(c.id)+'" title="Supprimer">✕</button></div>').join('')||'<span style="color:var(--texte2)">Aucune clé enregistrée</span>';
}
$('gc_liste').addEventListener('click',async ev=>{
  const btn=ev.target.closest('[data-delcle]');
  if(!btn)return;
  await fetch('/api/passkey/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:btn.dataset.delcle})});
  listerCles();
});
$('gc_fermer').onclick=voileOff;
$('btn_gest').onclick=()=>{$('modal_cles').style.display='block';$('voile').style.display='block';listerCles();zoneTotp()};
$('gc_ajouter').onclick=creerCle;
// ---- code TOTP (protection de l'acces par IP) ----
let TOTP_CONF=false, TOTP_OK=false;
function ecranTotp(){
  $('ecran_totp').style.display='flex';
  $('totp_code').value='';
  $('totp_msg').textContent='';
  setTimeout(()=>$('totp_code').focus(),60);
}
async function validerTotp(){
  $('totp_msg').textContent='';
  const c=$('totp_code').value.replace(/[^0-9]/g,'');
  if(c.length!==6){$('totp_msg').textContent='Entrez les 6 chiffres du code';return}
  try{
    const r=await fetch('/api/totp/verifier',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:c})});
    const d=await r.json();
    if(!r.ok){$('totp_msg').textContent=d.error||'erreur';return}
    TOTP_OK=true;ouvrirApp();
  }catch(e){$('totp_msg').textContent='Erreur : '+(e.message||e)}
}
$('totp_valider').onclick=validerTotp;
$('totp_code').addEventListener('keydown',e=>{if(e.key==='Enter')validerTotp()});
async function zoneTotp(){
  const z=$('totp_zone');
  let tt=null;
  try{tt=await(await fetch('/api/totp/status')).json()}catch(e){}
  const conf=!!(tt&&tt.configure);
  TOTP_CONF=conf;TOTP_OK=!!(tt&&tt.debloque);
  if(!conf){
    z.innerHTML='<div class="gcrow"><span class="nom">Code TOTP — protection de l’accès par IP (désactivé)</span><button type="button" id="totp_on">Activer</button></div>';
    $('totp_on').onclick=activerTotp;
    return;
  }
  z.innerHTML='<div class="gcrow"><span class="nom">Code TOTP actif — protection de l’accès par IP</span><button type="button" class="danger" id="totp_off" title="Désactiver le code TOTP">✕</button></div>';
  $('totp_off').onclick=async()=>{
    try{
      await apiPost('/api/totp/supprimer',{});
      toast('Code TOTP désactivé — l’accès par IP redevient simple (Basic Auth seule)');
    }catch(e){toast('⚠ '+(e.message||e),6000)}
    zoneTotp();
  };
}
async function activerTotp(){
  try{
    const r0=await fetch('/api/totp/nouveau');
    const d0=await r0.json();
    if(!r0.ok){toast('⚠ '+(d0.error||'erreur'),6000);return}
    const z=$('totp_zone');
    z.innerHTML='<div style="text-align:left">'
      +'<p style="font-size:.85rem;color:var(--texte2);margin:6px 0">1. Dans votre application d’authentification (Google Authenticator, Aegis…), ajoutez un compte « Saisir une clé de configuration » et recopiez cette clé :</p>'
      +'<div class="gcrow"><span class="nom" style="font-family:monospace;letter-spacing:1px">'+esc(d0.secret)+'</span><button type="button" data-copie="'+esc(d0.secret)+'" title="Copier la clé">📋</button></div>'
      +'<p style="font-size:.85rem;color:var(--texte2);margin:10px 0 4px">2. Tapez le code à 6 chiffres affiché par l’application :</p>'
      +'<input id="totp_act_code" inputmode="numeric" maxlength="6" placeholder="123456" style="width:100%;padding:9px;border:1px solid var(--bord);border-radius:8px;background:var(--fond);color:var(--texte);font-size:1rem">'
      +'<button type="button" id="totp_act_ok" style="margin-top:8px">Valider et activer</button></div>';
    z.addEventListener('click',async ev=>{
      const b=ev.target.closest('[data-copie]');
      if(!b)return;
      try{await navigator.clipboard.writeText(b.dataset.copie)}catch(e){}
      toast('Clé copiée');
    });
    $('totp_act_ok').onclick=async()=>{
      const code=$('totp_act_code').value.replace(/[^0-9]/g,'');
      try{
        const r=await fetch('/api/totp/activer',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({secret:d0.secret,code:code})});
        const d=await r.json();
        if(!r.ok){toast('⚠ '+(d.error||'erreur'),6000);return}
        TOTP_CONF=true;TOTP_OK=true;
        toast('✅ Code TOTP activé — protection de l’accès par IP');
        zoneTotp();
      }catch(e){toast('⚠ '+(e.message||e),6000)}
    };
  }catch(e){toast('⚠ '+(e.message||e),6000)}
}
async function initCle(){
  let st=null;
  try{st=await(await fetch('/api/passkey/status')).json()}catch(e){}
  CONFIGURE=!!(st&&st.configure);
  SESSION_OK=!!(st&&st.debloque);
  if(SURDOMAINE){
    if(SESSION_OK){ouvrirApp();return}
    ecranCle(CONFIGURE?'debloquer':'creer');
    return;
  }
  let tt=null;
  try{tt=await(await fetch('/api/totp/status')).json()}catch(e){}
  TOTP_CONF=!!(tt&&tt.configure);
  TOTP_OK=!!(tt&&tt.debloque);
  if(TOTP_OK||!TOTP_CONF){ouvrirApp();return}
  ecranTotp();
}
initCle();
</script></body></html>"""

# ---------------------------------------------------------------- serveur
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _json(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json_session(self, obj, token, cookie="mdp_sk"):
        """Reponse JSON + cookie de session debloquee (30 jours)."""
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Set-Cookie",
                         cookie + "=" + token + "; Path=/; HttpOnly; Secure; "
                         "SameSite=Strict; Max-Age=2592000")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = dict(parse_qsl(u.query))
        try:
            if u.path in ("/", "/index.html"):
                data = PAGE.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            elif u.path == "/api/passkey/status":
                self._json({"configure": nb_passkeys() > 0,
                            "debloque": session_ok(self), "rp": RP_ID,
                            "sur_domaine": sur_domaine(self)})
            elif u.path == "/api/passkey/options":
                obj, code, _ = passkey_options(self, q)
                self._json(obj, code)
            elif u.path == "/api/passkey/list":
                obj, code = passkey_liste(self)
                self._json(obj, code)
            elif u.path == "/api/totp/status":
                self._json(totp_statut(self))
            elif u.path == "/api/totp/nouveau":
                obj, code = totp_nouveau(self)
                self._json(obj, code)
            elif u.path == "/api/data":
                if not acces_donnees(self):
                    self._json({"error": "verrouille"}, 401); return
                self._json(api_liste(q))
            elif u.path == "/api/record":
                if not acces_donnees(self):
                    self._json({"error": "verrouille"}, 401); return
                self._json(api_record(q))
            elif u.path == "/api/fichier":
                if not acces_donnees(self):
                    self._json({"error": "verrouille"}, 401); return
                rec = api_record(q)
                if not rec["fichier"]:
                    self.send_error(404); return
                chemin = chemin_fichier(rec["fichier"])
                if not os.path.isfile(chemin):
                    self.send_error(404); return
                taille = os.path.getsize(chemin)
                nom = rec["fichier_nom"] or rec["fichier"]
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition",
                                 "attachment; filename=\"document\"; "
                                 "filename*=UTF-8''" + quote(nom))
                self.send_header("Content-Length", str(taille))
                self.end_headers()
                with open(chemin, "rb") as f:
                    while True:
                        morceau = f.read(65536)
                        if not morceau:
                            break
                        self.wfile.write(morceau)
            else:
                self.send_error(404)
        except ValueError as e:
            self._json({"error": str(e)}, 400)
        except Exception as e:
            self._json({"error": "Erreur interne : " + repr(e)}, 500)

    def do_POST(self):
        u = urlparse(self.path)
        q = dict(parse_qsl(u.query))
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_TAILLE + 1024:
            self._json({"error": "corps trop volumineux"}, 413); return
        corps = self.rfile.read(length)
        try:
            if u.path == "/api/passkey/register":
                try:
                    body = json.loads(corps or b"{}")
                except ValueError:
                    body = {}
                obj, code, token = passkey_register(self, body)
                if token: self._json_session(obj, token)
                else: self._json(obj, code)
            elif u.path == "/api/passkey/verify":
                try:
                    body = json.loads(corps or b"{}")
                except ValueError:
                    body = {}
                obj, code, token = passkey_verify(self, body)
                if token: self._json_session(obj, token)
                else: self._json(obj, code)
            elif u.path == "/api/passkey/delete":
                try:
                    body = json.loads(corps or b"{}")
                except ValueError:
                    body = {}
                obj, code, _ = passkey_suppr(self, body)
                self._json(obj, code)
            elif u.path in ("/api/totp/activer", "/api/totp/verifier",
                            "/api/totp/supprimer"):
                try:
                    body = json.loads(corps or b"{}")
                except ValueError:
                    body = {}
                if u.path == "/api/totp/activer":
                    obj, code, token = totp_activer(self, body)
                elif u.path == "/api/totp/verifier":
                    obj, code, token = totp_verifier(self, body)
                else:
                    obj, code, token = totp_suppr(self, body)
                if token: self._json_session(obj, token, TOTP_COOKIE)
                else: self._json(obj, code)
            elif u.path == "/api/fichier":
                if not acces_donnees(self):
                    self._json({"error": "verrouille"}, 401); return
                self._json(api_upload_fichier(self, q, corps))
            else:
                if not u.path.startswith("/api/"):
                    self.send_error(404); return
                try:
                    body = json.loads(corps or b"{}")
                except ValueError:
                    body = {}
                action = {
                    "/api/creation": api_creation,
                    "/api/modification": api_modification,
                    "/api/suppression": api_suppression,
                }.get(u.path)
                if action is not None and not acces_donnees(self):
                    self._json({"error": "verrouille"}, 401); return
                if action is None:
                    self.send_error(404); return
                self._json(action(body))
        except ValueError as e:
            self._json({"error": str(e)}, 400)
        except Exception as e:
            self._json({"error": "Erreur interne : " + repr(e)}, 500)

if __name__ == "__main__":
    try:
        os.makedirs(DOSSIER_FICHIERS, exist_ok=True)
    except OSError as e:
        sys.exit(f"✖ Impossible de créer le dossier de l'application ({e})")
    init_db()
    print(f"✔ Base    : {DB_PATH}")
    print(f"✔ Fichiers: {DOSSIER_FICHIERS}")
    print(f"▶ Application : http://localhost:{PORT}  (Ctrl+C pour arrêter)")
    try:
        server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
