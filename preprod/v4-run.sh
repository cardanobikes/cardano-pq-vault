#!/bin/bash
# Vault v4 (BIKES/pq-vault/v4) on preprod: deposit twice to key 1, sweep both with one signature
# (5 tADA out, the rest to key 2), then key 2 pays everything out. Steps as preprod/README.md.
# usage: run.sh <funding txin> <lovelace>     (run from this directory on the node's machine)
set -euo pipefail
export CARDANO_NODE_SOCKET_PATH=$HOME/preprod/node.socket
M="--testnet-magic 1"; FIN=$1; FVAL=$2
q() { cardano-cli conway query utxo $M --tx-in "$1" --output-json | python3 -c 'import json,sys;d=json.load(sys.stdin);print(sum(v["value"]["lovelace"] for v in d.values()) if d else 0)'; }
wait_for() { for i in $(seq 1 60); do [ "$(q "$1")" != "0" ] && return 0; sleep 5; done; echo "timeout waiting for $1"; exit 1; }
fee() { cardano-cli conway transaction calculate-min-fee --tx-body-file "$1" --protocol-params-file pparams.json --witness-count 1 --reference-script-size $RSS | python3 -c 'import json,sys;print(json.load(sys.stdin)["fee"]+1000)'; }
cp $HOME/preprod/cc/fund.skey payment.skey; cp $HOME/preprod/cc/fund.addr payment.addr; PAY=$(cat payment.addr)
[ -f vault.plutus ] || python3 offchain/pqv.py script plutus.json vault.plutus 2>&1 | tee script.log
! grep -q "^warning" script.log || { echo "pqv.py builds addresses for another script; stopping"; exit 1; }
[ -f keys/master.seed ] || python3 offchain/pqv.py init
RSS=$(python3 -c 'import json;b=bytes.fromhex(json.load(open("vault.plutus"))["cborHex"]);h=b[0]&31;n={24:1,25:2,26:4}.get(h,0);print(len(b)-1-n)')
A1=$(python3 offchain/pqv.py addr 1); A2=$(python3 offchain/pqv.py addr 2)
echo "script $(cardano-cli hash script --script-file vault.plutus) size $RSS"; echo "A1 $A1"; echo "A2 $A2"
cardano-cli conway query protocol-parameters $M --out-file pparams.json
python3 offchain/pqv.py placeholder r-draft.cbor; python3 offchain/pqv.py empty r-empty.cbor
SIG_EX="(450000000,1100000)"; DEF_EX="(25000000,60000)"
if [ ! -f deposit.signed ]; then
  cardano-cli conway transaction build $M --tx-in $FIN --tx-out $A1+100000000 --tx-out $A1+50000000 --tx-out $PAY+20000000 --tx-out-reference-script-file vault.plutus --change-address $PAY --out-file deposit.raw
  cardano-cli conway transaction sign --tx-body-file deposit.raw --signing-key-file payment.skey $M --out-file deposit.signed
  cardano-cli conway transaction submit $M --tx-file deposit.signed
fi
DEP=$(cardano-cli conway transaction txid --tx-file deposit.signed --output-text); wait_for $DEP#3; echo "deposit $DEP"
sweep() {  # $1 out file, $2 redeemer, $3 fee, $4 rest
  cardano-cli conway transaction build-raw --tx-in $DEP#0 --spending-tx-in-reference $DEP#2 --spending-plutus-script-v3 --spending-reference-tx-in-redeemer-cbor-file $2 --spending-reference-tx-in-execution-units "$SIG_EX" --tx-in $DEP#1 --spending-tx-in-reference $DEP#2 --spending-plutus-script-v3 --spending-reference-tx-in-redeemer-cbor-file r-empty.cbor --spending-reference-tx-in-execution-units "$DEF_EX" --tx-in-collateral $DEP#3 --tx-out $PAY+5000000 --tx-out $A2+$4 --fee $3 --protocol-params-file pparams.json --out-file $1; }
if [ ! -f sweep.signed ]; then
  sweep sweep.draft r-draft.cbor 400000 144600000; FEE=$(fee sweep.draft); REST=$((150000000 - 5000000 - FEE))
  sweep sweep.draft r-draft.cbor $FEE $REST
  python3 offchain/pqv.py sign 1 sweep.draft r-sweep.cbor
  sweep sweep.raw r-sweep.cbor $FEE $REST
  python3 offchain/pqv.py verify 1 sweep.raw r-sweep.cbor
  cardano-cli conway transaction sign --tx-body-file sweep.raw --signing-key-file payment.skey $M --out-file sweep.signed
  cardano-cli conway transaction calculate-plutus-script-cost online $M --tx-file sweep.signed | tee cost-sweep.json
  cardano-cli conway transaction submit $M --tx-file sweep.signed
fi
SW=$(cardano-cli conway transaction txid --tx-file sweep.signed --output-text); wait_for $SW#1; echo "sweep $SW"
V=$(q $SW#1)
close() { cardano-cli conway transaction build-raw --tx-in $SW#1 --spending-tx-in-reference $DEP#2 --spending-plutus-script-v3 --spending-reference-tx-in-redeemer-cbor-file $2 --spending-reference-tx-in-execution-units "$SIG_EX" --tx-in-collateral $DEP#3 --tx-out $PAY+$((V - $3)) --fee $3 --protocol-params-file pparams.json --out-file $1; }
if [ ! -f close.signed ]; then
  close close.draft r-draft.cbor 400000; FEE2=$(fee close.draft); close close.draft r-draft.cbor $FEE2
  python3 offchain/pqv.py sign 2 close.draft r-close.cbor
  close close.raw r-close.cbor $FEE2
  python3 offchain/pqv.py verify 2 close.raw r-close.cbor
  cardano-cli conway transaction sign --tx-body-file close.raw --signing-key-file payment.skey $M --out-file close.signed
  cardano-cli conway transaction calculate-plutus-script-cost online $M --tx-file close.signed | tee cost-close.json
  cardano-cli conway transaction submit $M --tx-file close.signed
fi
CL=$(cardano-cli conway transaction txid --tx-file close.signed --output-text); wait_for $CL#0; echo "close $CL"
echo "fees: sweep $(fee sweep.raw) close $(fee close.raw) (min+1000)"
