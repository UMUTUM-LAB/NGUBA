#!/bin/sh
# passe.sh archive.zip nom : vectorise en entier (code Rust de Nguba) et range en classes uint8.
set -e
Z=$1; N=$2; O=/data/ember_full/b; mkdir -p $O
[ -e $O/$N.ok ] && exit 0
rm -f $O/$N.x; mkfifo $O/$N.x
python3 -I /home/user/cubic-defender/tools/ml/ember_complet/binner.py $O/$N.x $O/$N.b /data/ember_full/cuts.npz > $O/$N.binlog 2>&1 &
P=$!
unzip -p "$Z" | /home/user/cubic-defender/target/release/nguba-ml-tool vectorize $O/$N - > $O/$N.log 2>&1
wait $P
rm -f $O/$N.x
cat $O/$N.log $O/$N.binlog
touch $O/$N.ok
