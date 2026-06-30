import json
import os

print("[-] Génération d'une simulation d'attaque dans les données...")

# On crée un faux rapport de scan avec une machine normale et une machine piratée
fausses_donnees = [
    {
        "ip": "127.0.0.1",
        "statut": "up",
        "ports_ouverts": [{"port": 80, "service": "http", "version": "1.0"}]
    },
    {
        "ip": "192.168.56.105",
        "statut": "up",
        # On lui met 12 ports ouverts d'un coup (ce qui est anormal pour notre IA)
        "ports_ouverts": [{"port": p, "service": "unknown", "version": "1.0"} for p in range(20, 32)]
    }
]

os.makedirs('data', exist_ok=True)
with open('data/dernier_scan.json', 'w') as f:
    json.dump(fausses_donnees, f, indent=4)

print("[+] Simulation injectée avec succès dans 'data/dernier_scan.json' !")