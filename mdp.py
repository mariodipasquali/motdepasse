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

import json
import os
import re
import sqlite3
import sys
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
</style></head><body>
<header>
<h1>🔐 Mots de passe &amp; coordonnées</h1>
<span class="nb" id="nb"></span>
<button class="sec" id="btn_theme" title="Basculer mode clair/sombre">🌙</button>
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
function voileOff(){ $('voile').style.display='none'; $('modal_apercu').style.display='none'; $('modal_edit').style.display='none' }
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
charger();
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
            elif u.path == "/api/data":
                self._json(api_liste(q))
            elif u.path == "/api/record":
                self._json(api_record(q))
            elif u.path == "/api/fichier":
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
            if u.path == "/api/fichier":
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
