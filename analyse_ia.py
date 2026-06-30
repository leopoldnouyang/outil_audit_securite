import json
import numpy as np
import os
import sys
from sklearn.ensemble import IsolationForest

path_json = 'data/dernier_scan.json'
if not os.path.exists(path_json):
    print("[!] Fichier d'échange JSON introuvable. Lancez d'abord le scan.")
    sys.exit(1)

with open(path_json, 'r', encoding='utf-8') as f:
    hosts_data = json.load(f)

# BASELINE D'ENTRAÎNEMENT (Profil sain : très peu de ports, 0% de suspicion)
# L'IA apprend qu'une machine normale a 1 ou 2 ports ouverts et aucun service inconnu.
X_train = np.array([
    [1, 0.0],
    [2, 0.0],
    [1, 0.0],
    [0, 0.0]
])

# Configuration de l'Isolation Forest
model_ia = IsolationForest(contamination=0.15, random_state=42)
model_ia.fit(X_train)

data_enrichie = []
for hote in hosts_data:
    liste_ports = hote.get("ports_ouverts", [])
    total_ports = len(liste_ports)
    
    # 1. CALCUL DYNAMIQUE DU RATIO DE SUSPICION (Valable pour n'importe quelle machine)
    nb_suspects = 0
    for p in liste_ports:
        service_name = str(p.get('service', '')).lower()
        version_info = str(p.get('version', '')).lower()
        
        # Si le service est inconnu ou contient des mots clés à risque
        if service_name == 'unknown' or 'obsolete' in version_info or 'vuln' in version_info or 'backdoor' in version_info:
            nb_suspects += 1
            
    ratio_suspicion = nb_suspects / total_ports if total_ports > 0 else 0.0
    
    # 2. PRÉDICTION DE L'IA (Prend en compte le comportement détecté)
    if total_ports > 0:
        features_hote = np.array([[total_ports, ratio_suspicion]])
        prediction = model_ia.predict(features_hote)[0] # 1 = Normal, -1 = Anomalie
    else:
        prediction = 1 # Pas de ports ouverts = Pas de menace active
    
    hote["score_ia"] = int(prediction)
    hote["danger_ratio"] = round(ratio_suspicion * 100, 1)
    
    # 3. CLASSIFICATION DE LA CRITICITÉ (Règles universelles)
    if prediction == -1 or ratio_suspicion > 0.4:
        hote["criticite"] = "CRITICAL"
    elif total_ports > 3:
        hote["criticite"] = "HIGH"
    elif total_ports > 0:
        hote["criticite"] = "MEDIUM"
    else:
        hote["criticite"] = "LOW"
        
    # Affichage dynamique dans le terminal
    print(f"Hôte analysé : {hote['ip']} | Ports ouverts : {total_ports} | Indice de suspicion : {hote['danger_ratio']}%")
    print(f"[>] Gravité attribuée : {hote['criticite']}")
    
    data_enrichie.append(hote)

with open(path_json, 'w', encoding='utf-8') as f:
    json.dump(data_enrichie, f, indent=4, ensure_ascii=False)
print("[+] Analyse de risques achevée avec succès.")