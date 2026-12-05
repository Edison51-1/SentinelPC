# Sentinel PC

Diagnostic complet du PC (CPU, RAM, disques avec durée de vie SMART, batterie, GPU), analyse et fermeture
des ports ouverts, protection automatique dès la connexion à Internet (pare-feu, DNS chiffré, surveillance
des connexions), coffre de mots de passe chiffré, nettoyage et optimisation. Windows et Linux.

## Installation

Windows : `pip install -r requirements.txt`
Kali / Linux : `sudo apt install python3-pyside6.qtwidgets python3-pyside6.qtsvg python3-psutil python3-cryptography smartmontools ufw`
(ou un venv avec `--system-site-packages`).

## Lancement (en administrateur pour appliquer les protections)

- Windows : clic droit sur un terminal > Exécuter en tant qu'administrateur, puis `python main.py`
- Linux : `sudo -E python3 main.py` (ou `pkexec`)
- Sans droits admin : analyse en lecture seule.

## Nouveautés 1.1
- Nouvelle interface : jauge de santé, icônes, activité en direct, thème sombre ou clair.
- Audit de sécurité (pare-feu, mises à jour, SSH, comptes, permissions, antivirus, chiffrement du disque, Wi-Fi, Secure Boot, Defender, UAC, RDP, SMBv1) avec corrections automatiques sûres et export de rapport HTML.
- Détection des tentatives de connexion par force brute avec blocage automatique des IP (réversible).
- Alerte quand un nouveau port s'ouvre sur le PC.
- Appareils du réseau : repère les intrus sur votre Wi-Fi.
- Intégrité des fichiers critiques : signale toute modification suspecte.

## Ligne de commande

    python main.py scan [--json]       analyse complète
    python main.py ports               ports ouverts
    python main.py close-risky --yes   bloquer les ports à risque (admin)
    python main.py reopen              retirer les règles Sentinel PC (admin)
    python main.py protect             activer la protection maintenant (admin)
    python main.py clean [--yes]       nettoyer les temporaires
    python main.py startup             applications au démarrage
    python main.py audit               audit de sécurité
    python main.py intrusions          tentatives de connexion par force brute
    python main.py lan                 appareils du réseau
    python main.py integrity [--init]  intégrité des fichiers critiques
    python main.py report [fichier]    rapport HTML

## Ce que fait (et ne fait pas) chaque protection

- Ports : ajoute une règle de pare-feu entrante réversible ; le programme écoute toujours en local mais n'est plus joignable de l'extérieur.
- Pare-feu : active Windows Defender Firewall / ufw, entrant refusé par défaut. Attention sur une machine administrée à distance en SSH.
- DNS chiffré : DoT (Linux, systemd-resolved requis) / DoH (Windows 11). Quad9 filtre les domaines malveillants connus.
- Trafic : le chiffrement du trafic web dépend de HTTPS. Pour masquer votre IP, un VPN reste nécessaire.
- Pistage : blocage de quelques domaines connus via le fichier hosts (sauvegarde dans ~/.sentinelpc/hosts.bak).
- Coffre : AES-256-GCM + scrypt. Le mot de passe maître est irrécupérable.
- Aucun logiciel ne garantit une protection totale : c'est une couche de défense, pas un antivirus.

## Créer l'exécutable

    pip install pyinstaller
    pyinstaller --noconsole --onefile --name SentinelPC main.py
