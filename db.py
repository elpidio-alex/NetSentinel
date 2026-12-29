"""
Date : 11/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

# =============================================================
# db.py — Connexion et opérations base de données NetSentinel
# Outil de surveillance réseau et défense automatisée
# =============================================================

import queue
import threading

import mysql.connector
from mysql.connector import Error
from config import CONFIG

# ── Connexion persistante pour les insertions en masse ───────
# Utilisée uniquement par executer_lot() pendant la
# capture réseau (évite d'ouvrir une nouvelle connexion SSL
# pour chaque paquet, ce qui bloquait le thread Tkinter).
_connexion_persistante = None


HOTES_LOCAUX = {"localhost", "127.0.0.1", "::1"}


def obtenir_connexion():
    """
    Ouvre et retourne une nouvelle connexion MySQL vers netsentinel_db.
    SSL n'est désactivé que si le serveur est sur cette machine.
    """
    try:
        connexion = mysql.connector.connect(
            host=CONFIG["database"]["host"],
            port=CONFIG["database"]["port"],
            database=CONFIG["database"]["nom"],
            user=CONFIG["database"]["utilisateur"],
            password=CONFIG["database"]["mot_de_passe"],
            ssl_disabled=CONFIG["database"]["host"] in HOTES_LOCAUX,
            use_pure=True
        )
        return connexion
    except Error as e:
        print(f"[ERREUR DB] Connexion échouée : {e}")
        return None


def obtenir_connexion_persistante():
    """
    Retourne une connexion réutilisable (ouverte une seule fois).
    Utilisée pendant la capture pour éviter le coût SSL à chaque paquet.
    """
    global _connexion_persistante
    try:
        if _connexion_persistante is None or not _connexion_persistante.is_connected():
            _connexion_persistante = obtenir_connexion()
        return _connexion_persistante
    except Exception:
        _connexion_persistante = None
        return None


def executer_requete(requete, valeurs=None, commit=False, retour_id=False):
    """
    Exécute une requête SQL générique (INSERT/UPDATE/DELETE).
    Ouvre et ferme une connexion à chaque appel — ne pas utiliser
    pendant la boucle de capture (utiliser EcrivainPaquets).
    """
    connexion = obtenir_connexion()
    if connexion is None:
        return False

    curseur = None
    try:
        curseur = connexion.cursor()
        curseur.execute(requete, valeurs or ())
        if commit:
            connexion.commit()
        if retour_id:
            return curseur.lastrowid
        return True
    except Error as e:
        print(f"[ERREUR DB] Requête échouée : {e}")
        return False
    finally:
        if curseur is not None:
            curseur.close()
        connexion.close()


def executer_lot(requete, lignes):
    """
    Insère plusieurs lignes en une seule transaction, via la connexion
    persistante. Réservée au thread d'écriture des paquets (voir
    EcrivainPaquets) : une connexion MySQL ne se partage pas.
    """
    global _connexion_persistante
    connexion = obtenir_connexion_persistante()
    if connexion is None:
        return False

    try:
        curseur = connexion.cursor()
        curseur.executemany(requete, lignes)
        connexion.commit()
        curseur.close()
        return True
    except Error as e:
        print(f"[ERREUR DB] Insertion par lot échouée : {e}")
        # Connexion peut être corrompue — on la réinitialise
        try:
            connexion.close()
        except Error:
            pass
        _connexion_persistante = None
        return False


class EcrivainPaquets:
    """
    Enregistre les paquets capturés depuis un thread dédié, par lots,
    pour que la base ne ralentisse jamais l'interface.
    """

    TAILLE_LOT = 500
    REQUETE = """INSERT INTO captured_packets
        (session_id, horodatage, ip_source, ip_destination,
         protocole, port_source, port_destination, taille, flags_tcp)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)"""

    def __init__(self):
        self._file = queue.Queue()
        self._thread = threading.Thread(target=self._boucle, daemon=True)
        self._thread.start()

    def ajouter(self, ligne):
        self._file.put(ligne)

    def terminer(self, delai=5):
        """Écrit ce qui reste puis arrête le thread (attend au plus `delai` s)."""
        self._file.put(None)
        self._thread.join(delai)

    def _boucle(self):
        fini = False
        while not fini:
            lot = [self._file.get()]
            while len(lot) < self.TAILLE_LOT:
                try:
                    lot.append(self._file.get_nowait())
                except queue.Empty:
                    break
            if None in lot:
                fini = True
                lot = [ligne for ligne in lot if ligne is not None]
            if lot:
                executer_lot(self.REQUETE, lot)


def recuperer_un(requete, valeurs=None):
    """
    Exécute une requête SELECT et retourne une seule ligne.
    """
    connexion = obtenir_connexion()
    if connexion is None:
        return None

    curseur = None
    try:
        curseur = connexion.cursor(dictionary=True)
        curseur.execute(requete, valeurs or ())
        return curseur.fetchone()
    except Error as e:
        print(f"[ERREUR DB] Requête échouée : {e}")
        return None
    finally:
        if curseur is not None:
            curseur.close()
        connexion.close()


def recuperer_plusieurs(requete, valeurs=None):
    """
    Exécute une requête SELECT et retourne toutes les lignes.
    """
    connexion = obtenir_connexion()
    if connexion is None:
        return []

    curseur = None
    try:
        curseur = connexion.cursor(dictionary=True)
        curseur.execute(requete, valeurs or ())
        return curseur.fetchall()
    except Error as e:
        print(f"[ERREUR DB] Requête échouée : {e}")
        return []
    finally:
        if curseur is not None:
            curseur.close()
        connexion.close()


def tester_connexion():
    """
    Vérifie que la connexion à netsentinel_db fonctionne.
    """
    connexion = obtenir_connexion()
    if connexion is not None and connexion.is_connected():
        connexion.close()
        return True
    return False


if __name__ == "__main__":
    if tester_connexion():
        print("✅ Connexion à netsentinel_db réussie.")
    else:
        print("❌ Échec de connexion à netsentinel_db.")