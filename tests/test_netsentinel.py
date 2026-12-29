"""
Tests NetSentinel — aucun accès réel à MySQL ni au pare-feu.
Lancement, depuis la racine du projet : python -m unittest discover tests
"""
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config
import defense
import ids_engine


class FauxPareFeu:
    """Imite netsh : garde les règles en mémoire."""

    def __init__(self):
        self.regles = []
        self.admin = True

    def __call__(self, action, _rule, nom, *reste):
        existe = nom in self.regles
        if action == "show":
            return SimpleNamespace(returncode=0 if existe else 1, stdout="", stderr="")
        if not self.admin or (action == "delete" and not existe):
            return SimpleNamespace(returncode=1, stdout="refusé", stderr="")
        if action == "add":
            self.regles.append(nom)
        else:
            self.regles = [r for r in self.regles if r != nom]
        return SimpleNamespace(returncode=0, stdout="", stderr="")


class FausseBase:
    """Tables blocked_ips et whitelist_ips en mémoire."""

    def __init__(self):
        self.bloquees, self.whitelist, self.en_panne = {}, set(), False

    def executer(self, requete, valeurs=None, commit=False, retour_id=False):
        if self.en_panne:
            return False
        if "INTO whitelist_ips" in requete:
            self.whitelist.add(valeurs[0])
        elif "INTO blocked_ips" in requete:
            if valeurs[0] in self.bloquees and "ON DUPLICATE KEY" not in requete:
                return False
            self.bloquees[valeurs[0]] = {"id": 1, "mode": valeurs[2], "active": True}
        elif "UPDATE blocked_ips" in requete:
            self.bloquees[valeurs[0]]["active"] = False
        return True

    def un(self, requete, valeurs=None):
        if "whitelist_ips" in requete:
            return {"id": 1} if valeurs[0] in self.whitelist else None
        ligne = self.bloquees.get(valeurs[0])
        return ligne if ligne and ligne["active"] else None

    def plusieurs(self, requete, valeurs=None):
        if "whitelist_ips" in requete:
            return [{"ip": ip} for ip in self.whitelist]
        return [{"ip": ip} for ip, l in self.bloquees.items() if l["active"]]


class TestDefense(unittest.TestCase):
    IP = "203.0.113.42"

    def setUp(self):
        self.base, self.pare_feu = FausseBase(), FauxPareFeu()
        for cible, valeur in (
            ("executer_requete", self.base.executer),
            ("recuperer_un", self.base.un),
            ("recuperer_plusieurs", self.base.plusieurs),
            ("logger_blocage", mock.Mock()),
            ("logger_deblocage", mock.Mock()),
        ):
            p = mock.patch.object(defense, cible, valeur)
            p.start()
            self.addCleanup(p.stop)
        for cible, valeur in (
            ("_netsh", self.pare_feu),
            ("_demarrer_nettoyage_automatique", lambda s: None),
        ):
            p = mock.patch.object(defense.ModuleDefense, cible, valeur)
            p.start()
            self.addCleanup(p.stop)
        self.defense = defense.ModuleDefense()

    def bloquer(self, ip=IP, mode="actif"):
        return self.defense.bloquer_ip(ip, "test", mode, confirme_par_utilisateur=True)

    def test_rebloquer_une_ip_debloquee_reste_visible_en_base(self):
        for _ in range(2):
            self.assertTrue(self.bloquer()["succes"])
            self.assertIsNotNone(self.base.un("blocked_ips", (self.IP,)))
            self.assertTrue(self.defense.debloquer_ip(self.IP)["succes"])
            self.assertEqual(self.pare_feu.regles, [])

    def test_blocage_en_entree_et_en_sortie(self):
        self.bloquer()
        self.assertEqual(len(self.pare_feu.regles), 2)

    def test_base_en_panne_ne_laisse_pas_de_regle(self):
        self.base.en_panne = True
        self.assertFalse(self.bloquer()["succes"])
        self.assertEqual(self.pare_feu.regles, [])

    def test_deblocage_sans_droits_garde_le_blocage_en_base(self):
        self.bloquer()
        self.pare_feu.admin = False
        self.assertFalse(self.defense.debloquer_ip(self.IP)["succes"])
        self.assertTrue(self.base.bloquees[self.IP]["active"])

    def test_blocage_passif_renforcable_en_actif(self):
        self.assertTrue(self.bloquer(mode="passif")["succes"])
        self.assertEqual(self.pare_feu.regles, [])
        self.assertTrue(self.bloquer(mode="actif")["succes"])
        self.assertFalse(self.bloquer(mode="actif")["succes"])

    def test_whitelist_partagee_entre_les_vues(self):
        autre_vue = defense.ModuleDefense()
        self.assertTrue(autre_vue.ajouter_a_whitelist(self.IP)["succes"])
        self.assertFalse(self.bloquer()["succes"])
        self.assertEqual(self.pare_feu.regles, [])

    def test_mettre_en_whitelist_debloque(self):
        self.bloquer()
        self.defense.ajouter_a_whitelist(self.IP)
        self.assertEqual(self.pare_feu.regles, [])

    def test_adresses_refusees(self):
        for ip in ("", "abc", "any", "0.0.0.0", "127.0.0.2", "224.0.0.1", "10.0.0.0/8"):
            self.assertFalse(self.bloquer(ip)["succes"], ip)
        self.assertEqual(self.pare_feu.regles, [])

    def test_confirmation_exigee(self):
        with mock.patch.object(self.defense, "confirmation_requise", True):
            self.assertFalse(self.defense.bloquer_ip(self.IP, "t", "actif")["succes"])


class TestIDS(unittest.TestCase):
    def setUp(self):
        for cible in ("executer_requete", "logger_alerte"):
            p = mock.patch.object(ids_engine, cible)
            p.start()
            self.addCleanup(p.stop)
        self.moteur = ids_engine.MoteurIDS(session_id=1)

    def envoyer(self, src="192.168.1.50", dst="192.168.1.10", sport=40000,
                dport=80, proto="tcp", flags="S", taille=60):
        self.moteur.analyser_paquet({
            "ip_source": src, "ip_destination": dst, "port_source": sport,
            "port_destination": dport, "protocole": proto,
            "flags_tcp": flags, "taille": taille,
        })

    def types(self):
        return [a["type_menace"] for a in self.moteur.recuperer_alertes_recentes()]

    def test_scans_detectes(self):
        for flags in ("S", "F", "", "FPU"):
            with self.subTest(flags=flags):
                self.setUp()
                for port in range(1, self.moteur.seuil_scan_ports + 1):
                    self.envoyer(dport=port, flags=flags)
                self.assertEqual(self.types(), ["Scan de ports"])

    def test_scan_long_signale_une_seule_fois(self):
        for port in range(1, 2000):
            self.envoyer(dport=port)
        self.assertEqual(len(self.types()), 1)

    def test_reponses_de_serveur_ignorees(self):
        for port in range(50000, 50100):
            self.envoyer(src="1.1.1.1", sport=443, dport=port, flags="SA")
            self.envoyer(src="8.8.8.8", sport=53, dport=port, proto="udp", flags=None)
        self.assertEqual(self.types(), [])

    def test_brute_force(self):
        for _ in range(self.moteur.seuil_brute_force):
            self.envoyer(dport=22)
        self.assertEqual(self.types(), ["Tentative de brute-force"])

    def test_telechargement_n_est_pas_une_exfiltration(self):
        paquets = self.moteur.seuil_exfiltration_mo * 1024 * 1024 // 1500 + 10
        for _ in range(paquets):
            self.envoyer(src="8.8.8.8", dst="192.168.1.10", flags="A", taille=1500)
        self.assertEqual(self.types(), [])
        for _ in range(paquets):
            self.envoyer(src="192.168.1.10", dst="8.8.8.8", flags="A", taille=1500)
        self.assertEqual(len(self.types()), 1)


class TestConfig(unittest.TestCase):
    def test_env_prioritaire_et_valeur_invalide_ignoree(self):
        env = {"SEUIL_SCAN_PORTS": "42", "SEUIL_BRUTE_FORCE": "abc",
               "FENETRE_SCAN_SECONDES": "-1", "BLOCAGE_PERMANENT_AUTORISE": "true"}
        with mock.patch.dict(os.environ, env), mock.patch("builtins.print"):
            c = config.charger_configuration()
        self.assertEqual(c["surveillance"]["seuil_scan_ports"], 42)
        self.assertEqual(c["surveillance"]["seuil_brute_force"], 5)
        self.assertEqual(c["surveillance"]["fenetre_temps_scan_secondes"], 10)
        self.assertIs(c["defense"]["blocage_permanent_autorise"], True)


if __name__ == "__main__":
    unittest.main()
