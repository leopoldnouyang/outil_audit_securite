import nmap
import json
import os
import sys

def executer_scan(cible="127.0.0.1"):
    print(f"[-] Démarrage du scan de sécurité sur : {cible}")
    nm = nmap.PortScanner()
    
    # Scan des ports principaux (plus rapide pour un réseau entier) 
    # Détection de version de service (-sV)
    nm.scan(cible, '20-1024', '-sV')
    
    resultats = []
    for hote in nm.all_hosts():
        infos_hote = {
            "ip": hote,
            "statut": nm[hote].state(),
            "ports_ouverts": []
        }
        
        for protocole in nm[hote].all_protocols():
            ports = nm[hote][protocole].keys()
            for port in ports:
                if nm[hote][protocole][port]['state'] == 'open':
                    infos_hote["ports_ouverts"].append({
                        "port": port,
                        "service": nm[hote][protocole][port]['name'],
                        "version": nm[hote][protocole][port]['version']
                    })
        resultats.append(infos_hote)
    
    # Sauvegarde dans le dossier data
    os.makedirs('data', exist_ok=True)
    with open('data/dernier_scan.json', 'w') as f:
        json.dump(resultats, f, indent=4)
        
    print(f"[+] Scan terminé. {len(resultats)} hôte(s) détecté(s).")
    print("[+] Résultats enregistrés dans 'data/dernier_scan.json'")

if __name__ == "__main__":
    # Si on donne un argument au script (ex: python3 scanner.py 192.168.56.0/24)
    if len(sys.argv) > 1:
        adresse_cible = sys.argv[1]
    else:
        adresse_cible = "127.0.0.1"
        
    executer_scan(adresse_cible)