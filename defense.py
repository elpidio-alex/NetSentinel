"""
Date : 11/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

# =============================================================
# defense.py — Blocage IP, coupure TCP et gestion whitelist
# NetSentinel — Surveillance réseau et défense automatisée
# =============================================================
# Ce module exécute les actions de défense : blocage d'IP (mode
# passif = simulation/log, mode actif = vrai netsh), coupure TCP
# RST, et protection stricte contre l'auto-blocage via whitelist.
# Chaque blocage/déblocage réussi est journalisé dans history_log.
#
# SÉCURITÉ CRITIQUE : aucune IP de la whitelist ne peut être
# bloquée, même en mode actif, même par erreur d'appel.
# =============================================================

import ipaddress
import subprocess
import threading
import time
from datetime import datetime, timedelta

from scapy.all import send, IP, TCP
from config import CONFIG
from db import executer_requete, recuperer_un, recuperer_plusieurs
from history_log import logger_blocage, logger_deblocage


def normaliser_ip(ip):
    """Retourne l'IP sous sa forme canonique, ou None si elle est invalide."""
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        return None


class ModuleDefense:
    """
    Gère le blocage des IP et la coupure de connexions suspectes.

    Utilisation typique :
        defense = ModuleDefense()
        resultat = defense.bloquer_ip("203.0.113.42", raison="Scan de ports",
                                        mode="actif", confirme_par_utilisateur=True)
    """

    # Un seul thread de nettoyage pour toute l'application, même si
    # plusieurs vues créent leur propre ModuleDefense
    _nettoyage_lance = False
    _verrou = threading.RLock()

    def __init__(self):
        self.mode_defaut = CONFIG["defense"]["mode_defaut"]
        self.duree_blocage_minutes = CONFIG["defense"]["duree_blocage_minutes"]
        self.blocage_permanent_autorise = CONFIG["defense"]["blocage_permanent_autorise"]
        self.confirmation_requise = CONFIG["defense"]["confirmation_requise_mode_actif"]
        self.whitelist = set(CONFIG["defense"]["whitelist_automatique"])

        self._synchroniser_whitelist_db()
        self._demarrer_nettoyage_automatique()

    # ─────────────────────────────────────────────────────────
    # Whitelist
    # ─────────────────────────────────────────────────────────
    def _synchroniser_whitelist_db(self):
        """
        Charge en mémoire la whitelist depuis la base (table
        whitelist_ips) en plus de celle auto-calculée par config.py,
        et enregistre les IP auto-calculées en base si absentes.
        """
        lignes = recuperer_plusieurs("SELECT ip FROM whitelist_ips")
        for ligne in lignes:
            self.whitelist.add(ligne["ip"])

        for ip in CONFIG["defense"]["whitelist_automatique"]:
            existe = recuperer_un("SELECT id FROM whitelist_ips WHERE ip = %s", (ip,))
            if not existe:
                executer_requete(
                    "INSERT INTO whitelist_ips (ip, raison) VALUES (%s, %s)",
                    (ip, "Ajout automatique (protection anti-auto-blocage)"),
                    commit=True
                )

    def est_dans_whitelist(self, ip):
        """
        Vérifie si une IP est protégée (jamais bloquable). La base est
        consultée à chaque fois : une autre vue a pu ajouter l'IP.
        """
        ip = normaliser_ip(ip) or ip
        if ip in self.whitelist:
            return True
        if recuperer_un("SELECT id FROM whitelist_ips WHERE ip = %s", (ip,)):
            self.whitelist.add(ip)
            return True
        return False

    def ajouter_a_whitelist(self, ip, raison=""):
        """Ajoute manuellement une IP à la whitelist (ex: depuis blacklist_view.py)."""
        ip_valide = normaliser_ip(ip)
        if ip_valide is None:
            return {"succes": False, "message": f"Adresse IP invalide : {ip}"}
        ip = ip_valide

        if self.est_dans_whitelist(ip):
            return {"succes": False, "message": "IP déjà dans la whitelist."}

        if not executer_requete(
            "INSERT INTO whitelist_ips (ip, raison) VALUES (%s, %s)",
            (ip, raison[:255]), commit=True
        ):
            return {"succes": False, "message": "Enregistrement en base impossible."}
        self.whitelist.add(ip)

        # Une IP protégée ne doit pas rester bloquée
        message = f"{ip} ajoutée à la whitelist."
        if recuperer_un("SELECT id FROM blocked_ips WHERE ip = %s AND active = TRUE", (ip,)):
            message += " " + self.debloquer_ip(ip)["message"]
        return {"succes": True, "message": message}

    # ─────────────────────────────────────────────────────────
    # Blocage IP
    # ─────────────────────────────────────────────────────────
    def bloquer_ip(self, ip, raison, mode=None, confirme_par_utilisateur=False, permanent=False):
        """
        Bloque une IP en mode passif (log/GUI uniquement) ou actif
        (vraie règle pare-feu Windows via netsh).

        Paramètres :
            ip (str)
            raison (str)
            mode (str|None)  : "passif" ou "actif" — défaut = config
            confirme_par_utilisateur (bool) : requis en mode actif
            permanent (bool) : ignoré si blocage_permanent_autorise = False

        Retourne :
            dict : {"succes": bool, "message": str}
        """
        mode = mode or self.mode_defaut
        if mode not in ("passif", "actif"):
            return {"succes": False, "message": f"Mode de blocage inconnu : {mode}"}

        ip_valide = normaliser_ip(ip)
        if ip_valide is None:
            return {"succes": False, "message": f"Adresse IP invalide : {ip}"}
        ip = ip_valide
        adresse = ipaddress.ip_address(ip)
        if adresse.is_loopback or adresse.is_multicast or adresse.is_unspecified \
                or ip == "255.255.255.255":
            return {"succes": False, "message": f"{ip} est une adresse réservée, blocage refusé."}

        with self._verrou:
            return self._bloquer_ip_valide(ip, raison, mode, confirme_par_utilisateur, permanent)

    def _bloquer_ip_valide(self, ip, raison, mode, confirme_par_utilisateur, permanent):
        """Suite de bloquer_ip(), une fois l'adresse et le mode contrôlés."""
        # ── Protection anti-auto-blocage (prioritaire, non contournable) ──
        if self.est_dans_whitelist(ip):
            return {
                "succes": False,
                "message": f"⛔ Blocage refusé : {ip} est dans la whitelist (protection anti-auto-blocage)."
            }

        deja_bloquee = recuperer_un(
            "SELECT id, mode FROM blocked_ips WHERE ip = %s AND active = TRUE", (ip,)
        )
        # Un blocage passif (simple log) peut être renforcé en blocage actif
        if deja_bloquee and not (deja_bloquee["mode"] == "passif" and mode == "actif"):
            return {"succes": False, "message": f"{ip} est déjà bloquée."}

        # ── Mode actif : confirmation obligatoire ──
        if mode == "actif":
            if self.confirmation_requise and not confirme_par_utilisateur:
                return {
                    "succes": False,
                    "message": "Confirmation utilisateur requise avant blocage réel (mode actif)."
                }
            resultat_pare_feu = self._appliquer_regle_pare_feu(ip)
            if not resultat_pare_feu["succes"]:
                return resultat_pare_feu

        # ── Calcul de l'expiration ──
        permanent_effectif = permanent and self.blocage_permanent_autorise
        date_expiration = None
        if not permanent_effectif:
            date_expiration = datetime.now() + timedelta(minutes=self.duree_blocage_minutes)

        # La colonne ip est UNIQUE : une IP déjà débloquée a encore sa ligne,
        # il faut la réactiver et non en insérer une seconde.
        enregistre = executer_requete(
            """INSERT INTO blocked_ips (ip, raison, mode, expires_at, active)
               VALUES (%s, %s, %s, %s, TRUE)
               ON DUPLICATE KEY UPDATE
                   raison = VALUES(raison), mode = VALUES(mode),
                   expires_at = VALUES(expires_at), active = TRUE,
                   blocked_at = CURRENT_TIMESTAMP""",
            (ip, (raison or "")[:255], mode, date_expiration),
            commit=True
        )
        if not enregistre:
            # Sans trace en base, la règle ne serait jamais retirée
            if mode == "actif":
                self._supprimer_regle_pare_feu(ip)
            return {"succes": False, "message": f"Blocage de {ip} annulé : enregistrement en base impossible."}

        logger_blocage(ip, mode, raison)

        type_message = "permanent" if permanent_effectif else f"temporaire ({self.duree_blocage_minutes} min)"
        return {
            "succes": True,
            "message": f"IP {ip} bloquée en mode {mode} ({type_message})."
        }

    @staticmethod
    def _netsh(*arguments):
        """Exécute « netsh advfirewall firewall ... » et retourne le résultat."""
        return subprocess.run(
            ["netsh", "advfirewall", "firewall", *arguments],
            capture_output=True, text=True, errors="replace", timeout=10
        )

    def _appliquer_regle_pare_feu(self, ip):
        """
        Bloque l'IP dans le pare-feu Windows, en entrée et en sortie
        (la sortie est indispensable contre l'exfiltration).
        Nécessite les droits administrateur.
        """
        nom_regle = f"NetSentinel_Block_{ip}"
        try:
            for sens in ("in", "out"):
                resultat = self._netsh(
                    "add", "rule", f"name={nom_regle}",
                    f"dir={sens}", "action=block", f"remoteip={ip}"
                )
                if resultat.returncode != 0:
                    self._supprimer_regle_pare_feu(ip)
                    detail = (resultat.stderr or resultat.stdout or "").strip()
                    return {
                        "succes": False,
                        "message": f"Échec netsh (droits admin requis ?) : {detail}"
                    }
            return {"succes": True, "message": "Règles pare-feu ajoutées."}
        except Exception as e:
            self._supprimer_regle_pare_feu(ip)
            return {"succes": False, "message": f"Erreur lors de l'appel netsh : {e}"}

    def _supprimer_regle_pare_feu(self, ip):
        """
        Retire les règles Windows Firewall associées à une IP.

        Retourne :
            bool : True si plus aucune règle ne subsiste
        """
        nom_regle = f"NetSentinel_Block_{ip}"
        try:
            if self._netsh("delete", "rule", f"name={nom_regle}").returncode == 0:
                return True
            # Code non nul : soit la règle n'existe pas, soit les droits
            # manquent. « show » échoue seulement si elle n'existe pas.
            return self._netsh("show", "rule", f"name={nom_regle}").returncode != 0
        except Exception:
            return False

    # ─────────────────────────────────────────────────────────
    # Déblocage
    # ─────────────────────────────────────────────────────────
    def debloquer_ip(self, ip):
        """Débloque une IP spécifique (retire les règles pare-feu si présentes)."""
        with self._verrou:
            if not self._supprimer_regle_pare_feu(ip):
                # L'IP reste « active » en base : elle est encore bloquée
                return {
                    "succes": False,
                    "message": f"{ip} toujours bloquée : règle pare-feu non retirée "
                               "(relancez l'application en administrateur)."
                }
            if not executer_requete(
                "UPDATE blocked_ips SET active = FALSE WHERE ip = %s AND active = TRUE",
                (ip,), commit=True
            ):
                return {"succes": False, "message": f"{ip} : mise à jour de la base impossible."}
        logger_deblocage(ip)
        return {"succes": True, "message": f"{ip} débloquée."}

    def debloquer_tout(self):
        """
        Débloque toutes les IP actives. Utilisé par le bouton
        "Débloquer tout" dans blacklist_view.py (garde-fou manuel).
        """
        lignes = recuperer_plusieurs("SELECT ip FROM blocked_ips WHERE active = TRUE")
        echecs = [l["ip"] for l in lignes if not self.debloquer_ip(l["ip"])["succes"]]

        message = f"{len(lignes) - len(echecs)} IP débloquées."
        if echecs:
            message += (" Toujours bloquées (droits administrateur requis ?) : "
                        + ", ".join(echecs))
        return {"succes": not echecs, "message": message}

    def lister_ip_bloquees(self):
        """Retourne la liste des IP actuellement bloquées (pour blacklist_view.py)."""
        return recuperer_plusieurs(
            "SELECT * FROM blocked_ips WHERE active = TRUE ORDER BY blocked_at DESC"
        )

    # ─────────────────────────────────────────────────────────
    # Nettoyage automatique des blocages expirés
    # ─────────────────────────────────────────────────────────
    def _demarrer_nettoyage_automatique(self):
        """Lance un thread daemon qui débloque automatiquement les IP expirées."""
        with ModuleDefense._verrou:
            if ModuleDefense._nettoyage_lance:
                return
            ModuleDefense._nettoyage_lance = True

        def boucle():
            while True:
                try:
                    self._nettoyer_blocages_expires()
                except Exception as e:
                    # Le thread doit survivre, sinon plus rien n'expire
                    print(f"[DEFENSE] Nettoyage des blocages : {e}")
                time.sleep(30)

        thread = threading.Thread(target=boucle, daemon=True)
        thread.start()

    def _nettoyer_blocages_expires(self):
        expirees = recuperer_plusieurs(
            """SELECT ip FROM blocked_ips
               WHERE active = TRUE AND expires_at IS NOT NULL AND expires_at <= NOW()"""
        )
        for ligne in expirees:
            self.debloquer_ip(ligne["ip"])

    # ─────────────────────────────────────────────────────────
    # Coupure TCP (RST spoofé) — indépendante du blocage pare-feu
    # ─────────────────────────────────────────────────────────
    def couper_connexion_tcp(self, ip_source, port_source, ip_destination, port_destination, seq=0):
        """
        Envoie un paquet TCP RST pour interrompre immédiatement
        une connexion suspecte, sans attendre la règle pare-feu.

        Nécessite les droits administrateur (Scapy).
        """
        if self.est_dans_whitelist(ip_source) or self.est_dans_whitelist(ip_destination):
            return {"succes": False, "message": "⛔ Coupure refusée : IP protégée (whitelist)."}

        try:
            paquet = (
                IP(src=ip_destination, dst=ip_source) /
                TCP(sport=port_destination, dport=port_source, flags="R", seq=seq)
            )
            send(paquet, verbose=False)
            return {"succes": True, "message": "Connexion coupée (RST envoyé)."}
        except Exception as e:
            return {"succes": False, "message": f"Erreur lors de l'envoi du RST : {e}"}


if __name__ == "__main__":
    # Test manuel : python defense.py
    defense = ModuleDefense()
    print("Whitelist active :", defense.whitelist)

    # Test blocage passif (sans danger)
    resultat = defense.bloquer_ip("203.0.113.42", raison="Test manuel", mode="passif")
    print(resultat)

    print("IP bloquées :", defense.lister_ip_bloquees())