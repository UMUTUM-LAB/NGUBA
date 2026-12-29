#!/bin/sh
# Relance train_cycles.py s'il s'arrête avant la fin (manque de mémoire...), au plus 8 fois.
D=/data/sorel/complet/cycles; L=/data/sorel/complet/cycles.log
S=/mnt/project-files/cubic-defender/sorel-prive/complet/modele-en-cours
n=0
while [ $n -lt 8 ]; do
  if grep -q "fin : arbres" $L; then exit 0; fi
  if ! pgrep -f "train_cycles.py $D" >/dev/null; then
    n=$((n+1)); echo "$(date +%T) relance $n" >> $L
    python3 -I /home/user/cubic-defender/tools/ml/sorel/complet/train_cycles.py $D --sauvegarde $S --lr 0.05 --par-etape 60 --fixe >> $L 2>&1
  fi
  sleep 30
done
