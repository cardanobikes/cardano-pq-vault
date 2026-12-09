# Preprod run

The vault's spends on Cardano's preprod testnet on 9 December 2026, listed under [On preprod](../README.md#on-preprod), were made with these commands and `offchain/pqv.py`. `2026-12-09.json` is the record: script and addresses, transaction ids, signed intents, fees, sizes, declared and used execution, and the dry runs. No keys are in it.

## How each spend was checked before it was submitted

1. Build the transaction with `cardano-cli conway transaction build-raw`. Use a placeholder redeemer the size of the real one, declared execution units and a placeholder fee, then compute the fee and rebuild with the real amounts. The vault pays its own fee, so the outputs depend on it.
2. Read the intent back from the transaction body (`pqv.py sign` does this): the inputs in ledger order and the outputs as Plutus V3 `TxInfo` Data, under the vault's domain tag. Sign it with the key, then rebuild with the signature.
3. Check the signature against the rebuilt transaction (`pqv.py verify`).
4. Witness the collateral input with the classical key, then run the transaction through the ledger's own script evaluator (`calculate-plutus-script-cost online`). Every script must come in under its declared units.
5. Submit.

A WOTS+C key signs once, so the fee, the outputs and the budget are all fixed before the signature exists. The declared units come from dry runs of the same transaction shape (`calculate-plutus-script-cost offline` on fake UTxOs), at the largest cost seen plus about 0.5%. That's safe because the cost hardly varies: WOTS+C fixes the digit sum, so every signature walks the same number of hash steps. `pqv.py sign` records each key's intent and refuses a different one. A failed submission is retried with the same signed file.

## Setup

A synced preprod node and its socket, cardano-cli, Python 3 and jq. Then, from the repository root:

```
SOCK=/path/to/node.socket
```
```
python3 offchain/pqv.py script plutus.json vault.plutus
```
```
python3 offchain/pqv.py init
```
```
cardano-cli conway address key-gen --verification-key-file payment.vkey --signing-key-file payment.skey
```
```
cardano-cli conway address build --payment-verification-key-file payment.vkey --testnet-magic 1 --out-file payment.addr
```
```
PAY=$(cat payment.addr)
```
```
A1=$(python3 offchain/pqv.py addr 1)
```
```
A2=$(python3 offchain/pqv.py addr 2)
```

Fund `payment.addr` from the preprod faucet, and set `FAUCET=<txhash>#<index>`.

## 1. Deposit twice to key 1, and publish the vault as a reference script

```
cardano-cli conway transaction build --testnet-magic 1 --socket-path $SOCK --tx-in $FAUCET --tx-out $A1+100000000 --tx-out $A1+50000000 --tx-out $PAY+20000000 --tx-out-reference-script-file vault.plutus --change-address $PAY --out-file deposit.raw
```
```
cardano-cli conway transaction sign --tx-body-file deposit.raw --signing-key-file payment.skey --testnet-magic 1 --out-file deposit.signed
```
```
cardano-cli conway transaction submit --testnet-magic 1 --socket-path $SOCK --tx-file deposit.signed
```
```
DEP=$(cardano-cli conway transaction txid --tx-file deposit.signed --output-text)
```

Outputs: #0 and #1 are the deposits, #2 the reference script, #3 the change (the collateral below).

## 2. Sweep both deposits with one signature: 5 tADA out, the rest to key 2

```
cardano-cli conway query protocol-parameters --testnet-magic 1 --socket-path $SOCK --out-file pparams.json
```
```
python3 offchain/pqv.py placeholder r-draft.cbor
```
```
python3 offchain/pqv.py empty r-empty.cbor
```
```
cardano-cli conway transaction build-raw --tx-in $DEP#0 --spending-tx-in-reference $DEP#2 --spending-plutus-script-v3 --spending-reference-tx-in-redeemer-cbor-file r-draft.cbor --spending-reference-tx-in-execution-units "(412500000,1013000)" --tx-in $DEP#1 --spending-tx-in-reference $DEP#2 --spending-plutus-script-v3 --spending-reference-tx-in-redeemer-cbor-file r-empty.cbor --spending-reference-tx-in-execution-units "(21000000,47200)" --tx-in-collateral $DEP#3 --tx-out $PAY+5000000 --tx-out $A2+144600000 --fee 400000 --protocol-params-file pparams.json --out-file sweep.draft
```
```
FEE=$(( $(cardano-cli conway transaction calculate-min-fee --tx-body-file sweep.draft --protocol-params-file pparams.json --witness-count 1 --reference-script-size 1598 | jq .fee) + 1000 ))
```
```
REST=$((150000000 - 5000000 - FEE))
```

Run the same `build-raw` again with `--tx-out $A2+$REST --fee $FEE`, then:

```
python3 offchain/pqv.py sign 1 sweep.draft r-sweep.cbor
```

Run `build-raw` once more with `r-sweep.cbor` in place of `r-draft.cbor` and `--out-file sweep.raw`, then:

```
python3 offchain/pqv.py verify 1 sweep.raw r-sweep.cbor
```
```
cardano-cli conway transaction sign --tx-body-file sweep.raw --signing-key-file payment.skey --testnet-magic 1 --out-file sweep.signed
```
```
cardano-cli conway transaction calculate-plutus-script-cost online --testnet-magic 1 --socket-path $SOCK --tx-file sweep.signed
```
```
cardano-cli conway transaction submit --testnet-magic 1 --socket-path $SOCK --tx-file sweep.signed
```
```
SW=$(cardano-cli conway transaction txid --tx-file sweep.signed --output-text)
```

## 3. Key 2 pays everything out

The input is `$SW#1`, worth `V=$(cardano-cli conway query utxo --testnet-magic 1 --socket-path $SOCK --tx-in $SW#1 --output-json | jq '.[].value.lovelace')`. Use one output, `--tx-out $PAY+$((V - FEE2))`, declared units `"(388500000,1002000)"`, and the same steps as above, signing with `pqv.py sign 2`.

## Re-wrap test

Does the signature pin the transaction id? It doesn't. Key 3 signed a spend (5 tADA out, the rest to key 4) that the owner built and signed but didn't submit: transaction id `ac8dcb39…`, with no TTL or metadata and the fee 5,000 lovelace over the minimum. An unrelated key took the 2,128-byte redeemer out of that signed transaction. It rebuilt the transaction with its own collateral, a TTL and the metadata `{"674":{"msg":["re-wrapped"]}}`, signed it with its own key, and submitted it.

| | Transaction | Result |
|---|---|---|
| Deposit: 30 tADA to key 3, 20 tADA to the unrelated key | [00f91638…](https://preprod.cardanoscan.io/transaction/00f91638a6f7b90f677ed679237ade38b7da0a79b6f2d849f975edb44dd3bce9) | confirmed |
| Re-wrapped spend: same intent and redeemer, other collateral, TTL, metadata | [cec2ce77…](https://preprod.cardanoscan.io/transaction/cec2ce77f17bba4efa4cede02566b796e5fe72733d8dfc6678d318b3dbf1c318) | confirmed; script valid |
| The owner's own spend, `ac8dcb39…` | never on chain | rejected: its input was already spent |

The funds went where key 3 signed, and neither collateral was taken. The fee limits what a re-wrapper can add, because the signed inputs and outputs fix it. The owner's 5,000-lovelace margin fit the TTL and a 10-character note; a 76-character note didn't fit. A collateral swap costs nothing extra and changes the id on its own. Hence operating rule 7: sign only from confirmed outputs, and never chain unconfirmed spends.
