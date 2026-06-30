import json
from datetime import datetime

def charger_donnees():
    try:
        with open('data/dernier_scan.json', 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        print("[!] Aucun fichier de scan trouvé.")
        return None

def generer_page_html():
    donnees = charger_donnees()
    if not donnees:
        return

    print("[-] Génération du tableau de bord Cyber SOC...")
    date_rapport = datetime.now().strftime("%d/%m/%Y à %H:%M")
    
    html_content = f"""
    <!DOCTYPE html>
    <html lang="fr">
    <head>
        <meta charset="utf-8">
        <title>CyberSOC - Rapport d'Audit</title>
        <style>
            body {{ font-family: 'Segoe UI', Arial, sans-serif; background-color: #0f172a; color: #e2e8f0; margin: 0; padding: 40px; }}
            .container {{ max-width: 1000px; margin: auto; }}
            .header {{ background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%); padding: 30px; border-radius: 12px; border: 1px solid #334155; margin-bottom: 30px; }}
            h1 {{ color: #38bdf8; margin: 0; font-size: 24px; letter-spacing: 0.5px; }}
            .meta {{ color: #94a3b8; margin-top: 10px; font-size: 14px; }}
            .card {{ background-color: #1e293b; border-radius: 10px; border: 1px solid #334155; padding: 25px; margin-bottom: 20px; transition: transform 0.2s; }}
            .card:hover {{ transform: translateY(-2px); }}
            .status-ras {{ border-left: 6px solid #10b981; }}
            .status-alert {{ border-left: 6px solid #ef4444; box-shadow: 0 0 15px rgba(239, 68, 68, 0.1); }}
            .card-header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; padding-bottom: 15px; margin-bottom: 15px; }}
            .ip-title {{ font-size: 18px; font-weight: bold; color: #f8fafc; }}
            .badge {{ padding: 6px 12px; font-weight: bold; border-radius: 6px; font-size: 12px; text-transform: uppercase; }}
            .badge-ras {{ background-color: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid #10b981; }}
            .badge-alert {{ background-color: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid #ef4444; }}
            .info-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 15px; margin-bottom: 15px; }}
            .info-item {{ background-color: #0f172a; padding: 12px; border-radius: 6px; border: 1px solid #1e293b; }}
            .info-label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
            .info-value {{ font-size: 15px; font-weight: 600; margin-top: 4px; }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 15px; background-color: #0f172a; border-radius: 6px; overflow: hidden; }}
            th {{ background-color: #334155; color: #f8fafc; text-align: left; padding: 10px 15px; font-size: 13px; }}
            td {{ padding: 10px 15px; border-bottom: 1px solid #1e293b; font-size: 14px; }}
            tr:last-child td {{ border-bottom: none; }}
            .port-num {{ color: #38bdf8; font-weight: bold; }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>🛡️ Plateforme CyberSOC — Analyse de Risques IA</h1>
                <div class="meta">Rapport d'audit automatisé généré le {date_rapport} | ECE Paris — Sujet 9</div>
            </div>
    """

    for hote in donnees:
        # Lecture du score injecté par l'IA (-1 = Alerte)
        est_anormal = hote.get("score_ia", 1) == -1
        nb_ports = len(hote["ports_ouverts"])
        danger_ratio = hote.get("danger_ratio", 0.0)
        
        classe_card = "status-alert" if est_anormal else "status-ras"
        badge = '<span class="badge badge-alert">🚨 Danger / Anomalie IA</span>' if est_anormal else '<span class="badge badge-ras">✓ Conforme</span>'
        
        html_content += f"""
            <div class="card {classe_card}">
                <div class="card-header">
                    <div class="ip-title">Machine : {hote['ip']}</div>
                    {badge}
                </div>
                <div class="info-grid">
                    <div class="info-item">
                        <div class="info-label">Statut Système</div>
                        <div class="info-value" style="color: #34d399;">{hote['statut'].upper()}</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">Flux suspects (Services inconnus)</div>
                        <div class="info-value" style="color: {'#f87171' if danger_ratio > 0 else '#94a3b8'};">{danger_ratio}%</div>
                    </div>
                </div>
                <p style="margin: 5px 0; font-size: 14px;"><strong>Ports ouverts détectés :</strong> {nb_ports}</p>
        """
        
        if nb_ports > 0:
            html_content += """
                <table>
                    <thead>
                        <tr>
                            <th>Port</th>
                            <th>Service Réseau</th>
                            <th>Version Logitielle Détectée</th>
                        </tr>
                    </thead>
                    <tbody>
            """
            for p in hote["ports_ouverts"]:
                html_content += f"""
                        <tr>
                            <td class="port-num">#{p['port']}</td>
                            <td><code style="background:#1e293b; padding:2px 6px; border-radius:4px;">{p['service']}</code></td>
                            <td style="color: #94a3b8;">{p['version'] if p['version'] else 'Non spécifiée'}</td>
                        </tr>
                """
            html_content += "</tbody></table>"
        else:
            html_content += "<p style='color: #94a3b8; font-style: italic; font-size: 13px; margin-top: 10px;'>Aucune menace apparente sur la plage de ports scannée.</p>"
            
        html_content += "</div>"

    html_content += """
        </div>
    </body>
    </html>
    """

    with open('rapport_audit.html', 'w', encoding='utf-8') as f:
        f.write(html_content)
        
    print("[+] Superbe Dashboard 'rapport_audit.html' mis à jour avec succès !")

if __name__ == "__main__":
    generer_page_html()