"""
Date : 11/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""
# =============================================================
# config.py — Chargement de la configuration NetSentinel
# Outil de surveillance réseau et défense automatisée
# =============================================================
# Ce module charge config.json, fusionne les secrets depuis .env,
# et résout dynamiquement la whitelist automatique (IP locale,
# passerelle, IP MySQL) pour éviter tout auto-blocage.
# =============================================================

import json
import os
import socket
import subprocess
from pathlib import Path
from dotenv import load_dotenv

# ── Chargement des variables d'environnement (.env) ─────────
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

# ── Chemin du fichier de configuration ──────────────────────
CONFIG_PATH = BASE_DIR / "config.json"


def _charger_json():
    """Lit et retourne le contenu brut de config.json."""
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _obtenir_ip_locale():
    """
    Retourne l'IP locale de la machine (celle utilisée pour sortir
    sur le réseau), sans dépendre d'une vraie connexion sortante.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Astuce classique : on "prétend" se connecter (aucun paquet
        # n'est réellement envoyé avec UDP + connect()), juste pour
        # forcer l'OS à choisir la bonne interface réseau.
        s.connect(("8.8.8.8", 80))
        ip_locale = s.getsockname()[0]
    except Exception:
        ip_locale = "127.0.0.1"
    finally:
        s.close()
    return ip_locale


def _obtenir_passerelle_par_defaut():
    """
    Retourne l'IP de la passerelle par défaut (gateway) sous Windows,
    en interrogeant la table de routage via 'route print'.
    """
    try:
        resultat = subprocess.run(
            ["route", "print", "0.0.0.0"],
            capture_output=True, text=True, errors="replace", timeout=5
        )
        for ligne in resultat.stdout.splitlines():
            if "0.0.0.0" in ligne:
                parties = ligne.split()
                # Format typique : Network  Netmask  Gateway  Interface  Metric
                if len(parties) >= 3:
                    candidat = parties[2]
                    if candidat.count(".") == 3:
                        return candidat
    except Exception:
        pass
    return None


def _resoudre_whitelist(config):
    """
    Remplace les placeholders de whitelist_automatique par les
    vraies valeurs calculées dynamiquement. Exigence critique :
    ne jamais bloquer accidentellement la machine locale, la
    passerelle, ou le serveur MySQL local.
    """
    whitelist_brute = config["defense"]["whitelist_automatique"]
    whitelist_resolue = []

    ip_locale = _obtenir_ip_locale()
    passerelle = _obtenir_passerelle_par_defaut()
    ip_mysql = config["database"]["host"]
    try:
        # Une whitelist ne compare que des IP : on résout le nom d'hôte
        ip_mysql = socket.gethostbyname(ip_mysql)
    except OSError:
        pass

    for entree in whitelist_brute:
        if entree == "ip_locale_auto":
            whitelist_resolue.append(ip_locale)
        elif entree == "passerelle_par_defaut_auto":
            if passerelle:
                whitelist_resolue.append(passerelle)
        elif entree == "ip_mysql_local":
            whitelist_resolue.append(ip_mysql)
        else:
            whitelist_resolue.append(entree)

    # Suppression des doublons tout en gardant l'ordre
    vus = set()
    whitelist_finale = []
    for ip in whitelist_resolue:
        if ip not in vus:
            vus.add(ip)
            whitelist_finale.append(ip)

    return whitelist_finale


def _lire_env(nom, defaut, conversion):
    """
    Lit une variable d'environnement et la convertit. Une valeur
    absente, vide ou invalide laisse la valeur de config.json.
    """
    brut = os.getenv(nom, "").strip()
    if not brut:
        return defaut
    try:
        return conversion(brut)
    except ValueError:
        print(f"[CONFIG] {nom}={brut!r} invalide, valeur conservée : {defaut}")
        return defaut


def _entier_positif(texte):
    valeur = int(texte)
    if valeur <= 0:
        raise ValueError(texte)
    return valeur


def _booleen(texte):
    valeurs = {"true": True, "1": True, "oui": True,
               "false": False, "0": False, "non": False}
    if texte.lower() not in valeurs:
        raise ValueError(texte)
    return valeurs[texte.lower()]


def _mode_defense(texte):
    if texte.lower() not in ("passif", "actif"):
        raise ValueError(texte)
    return texte.lower()


# Variable .env → (section, clé) de config.json, conversion
VARIABLES_ENV = {
    "MYSQL_HOST": ("database", "host", str),
    "MYSQL_PORT": ("database", "port", _entier_positif),
    "MYSQL_DATABASE": ("database", "nom", str),
    "MYSQL_USER": ("database", "utilisateur", str),
    "SEUIL_SCAN_PORTS": ("surveillance", "seuil_scan_ports", _entier_positif),
    "FENETRE_SCAN_SECONDES": ("surveillance", "fenetre_temps_scan_secondes", _entier_positif),
    "SEUIL_BRUTE_FORCE": ("surveillance", "seuil_brute_force", _entier_positif),
    "FENETRE_BRUTE_FORCE_SECONDES": ("surveillance", "fenetre_temps_brute_force_secondes", _entier_positif),
    "SEUIL_EXFILTRATION_MO": ("surveillance", "seuil_exfiltration_mo", _entier_positif),
    "MODE_DEFENSE_DEFAUT": ("defense", "mode_defaut", _mode_defense),
    "DUREE_BLOCAGE_MINUTES": ("defense", "duree_blocage_minutes", _entier_positif),
    "BLOCAGE_PERMANENT_AUTORISE": ("defense", "blocage_permanent_autorise", _booleen),
    "CONFIRMATION_REQUISE_MODE_ACTIF": ("defense", "confirmation_requise_mode_actif", _booleen),
}


def charger_configuration():
    """
    Point d'entrée principal. Charge config.json, applique les
    valeurs du .env (prioritaires), et résout la whitelist dynamique.

    Retourne :
        dict : configuration complète prête à l'emploi
    """
    config = _charger_json()

    # ── Le .env est prioritaire sur config.json ─────────────
    config["database"]["mot_de_passe"] = os.getenv("MYSQL_PASSWORD", "")
    for nom, (section, cle, conversion) in VARIABLES_ENV.items():
        config[section][cle] = _lire_env(nom, config[section][cle], conversion)

    # ── Résolution de la whitelist automatique ──────────────
    config["defense"]["whitelist_automatique"] = _resoudre_whitelist(config)

    return config


# ── Instance unique chargée au démarrage de l'application ───
# Les autres modules font : from config import CONFIG
CONFIG = charger_configuration()


if __name__ == "__main__":
    # Test manuel : python config.py
    import pprint
    affichage = json.loads(json.dumps(CONFIG))
    affichage["database"]["mot_de_passe"] = "********"
    pprint.pprint(affichage)