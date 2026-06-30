#!/bin/bash

echo "=================================================="
echo "   LANCEMENT DE L'OUTIL D'AUDIT AUTOMATISÉ        "
echo "=================================================="

# 1. Étape du scan réseau (cible locale par défaut ou passée en argument)
CIBLE=${1:-"127.0.0.1"}
python3 scanner.py "$CIBLE"

# 2. Étape de l'analyse IA
python3 analyse_ia.py

# 3. Étape de génération du rapport HTML
python3 generer_rapport.py

echo "=================================================="
echo "   AUDIT TERMINÉ ! CONSULTEZ LE RAPPORT HTML      "
echo "=================================================="