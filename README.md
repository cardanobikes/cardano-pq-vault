# cardano-pq-vault

A post-quantum vault for Cardano that works today, with no new builtins: ADA locked under a hash-based one-time key (WOTS+C), spent with a 2,080-byte signature checked in Plutus V3, and moved to a new key on every spend. It's the Cardano counterpart of Solana's Winternitz Vault, using the [aiken-wots-c](https://github.com/cardanochest/aiken-wots-c) verifier.

**Cost:** 0.0860 ADA to execute per vault input (398M CPU and 0.99M memory, 4% and 6% of a transaction's limits; 1,564-byte script), measured with a full ScriptContext on improve.blue's `uplc-judge` and its pinned PV11 cost model. A whole spend should cost about 0.38 ADA in fees, roughly twice an ordinary payment, mostly because of the signature's size (estimate below).

Not audited. The keys in this repository are test keys.

## How it works

| | |
|---|---|
| Datum (inline) | `VaultDatum { pk }`: a 48-byte WOTS+C public key, `I ‖ K` |
| Redeemer | The WOTS+C signature, 2,080 bytes |
| Signed message | `blake2b_256("cardanochest/pq-vault/v1" ‖ cbor(input references) ‖ cbor(outputs))` |
| Rules | The signature must verify under the datum's key, and no output may lock funds to this script under the same key again |

**What gets signed.** The signature can't cover the transaction id: the body commits to the redeemer through `script_data_hash`, and the redeemer carries the signature. So the vault signs an intent that the script rebuilds from its own context: every input reference (unique and spent once, so a signature can't be replayed) and every output (so nobody can redirect the funds or add an output). The domain tag keeps a vault signature from being valid for anything else.

**One key, one signature.** WOTS+C is a one-time scheme: a second signature under the same key reveals enough of its hash chains to start forging. So every spend sends whatever stays in the vault to an output under a fresh key, and the validator refuses an output that relocks funds here under the key being spent. Several UTxOs under one key are swept together with a single signature, because each of their validators sees the same message.

## Operating rules for a wallet

1. **Never sign two different messages with one key.** If a submission fails, rebuild it with the same inputs and outputs and reuse the same signature. Only the redeemer's execution units, collateral and the witness set may change, and none of them are signed.
2. **Pay fees from the vault.** Keep the vault's UTxOs as the only inputs and take the fee from their value. Then no one else can invalidate the signed transaction by spending another of its inputs, which would force a second signature.
3. **Give out a fresh key for every deposit.** Anyone can send funds to the vault with any datum. Funds that land under a key that already signed can only be spent with a second signature, so derive keys from a seed and a counter, and never reuse one.
4. **Mind what's still classical.** The collateral input and its Ed25519 witness are classical, but collateral is only taken if the script fails. Give the vault address no stake credential, or a script one: a classical stake key could have its rewards withdrawn by a quantum attacker.
5. **Grinding:** at S = 640 the signer tries about 1.4 million counters on average to find a digest whose digits sum to S. That's a few seconds in plain Python and milliseconds in native code.

The off-chain side must compute the message from exactly the Data the ledger gives the script (Plutus V3 `TxInfo` inputs and outputs). The surest way is to evaluate the vault's `pq_vault.intent` on the transaction before signing. In this repository the test messages are traced from Aiken.

## Tests

`aiken check` runs 15 tests:

- **Accepted:** a payment that moves the rest to a new key; two deposits under one key swept with one signature.
- **Rejected:** a changed amount, a redirected payment, an extra output, an added input, a different UTxO, the wrong key, three tampered signatures, and key reuse with a valid signature.
- **Robustness:** a foreign inline datum at the vault address doesn't crash the reuse check. A missing datum or a missing own input fails.

`measure/` holds the compiled validator and two full ScriptContexts traced from the `show_context` test, one valid and one with a tampered signature, with the judge's output.

| Case | Result | CPU | Memory | Execution fee |
|---|---|---|---|---|
| Valid spend | Accepted | 398.0M | 992,579 | 85,970 lovelace |
| Tampered signature | Rejected | 396.1M | 980,379 | — |

The bare verifier costs 0.0780 ADA, so decoding the context, building the message and the reuse check add about 0.008 ADA.

## Fee estimate for a whole spend

Not measured on chain. With mainnet parameters (44 lovelace per byte plus 155,381; 15 lovelace per reference-script byte) and a transaction of about 2.7 KB (2.1 KB of it the signature), using the vault as a reference script:

| Part | Lovelace |
|---|---|
| Size: 155,381 + 44 × ~2,700 | ~274,000 |
| Execution (measured) | 85,970 |
| Reference script: 15 × 1,564 | 23,460 |
| **Total** | **~0.38 ADA** |

## Limits

- **Not yet run on a testnet.** The ScriptContext comes from Aiken's stdlib types, which mirror the ledger's encoding, but no ledger-built transaction has gone through it.
- **Not audited.** S = 640 follows the aiken-wots-c tuning; the verifier must be regenerated for another S.

## Reproduce

Aiken v1.1.21 (fetches stdlib v3.1.0 on first build):

```
aiken check
```
```
aiken build
```

Judge measurement, with `uplc-judge` from https://github.com/Ryun1/improve.blue (`challenges/plutus-slh-dsa/judge`):

```
uplc-judge import measure/vault_spend.json --out vault.flat.hex
```
```
uplc-judge eval --program vault.flat.hex --cases measure/cases.json
```

Regenerate the test vectors (Python 3; `aiken check -m show_intents` traces the messages):

```
python3 gen/vectors.py keys
```
```
aiken check -m show_intents > intents.txt
```
```
python3 gen/vectors.py sign intents.txt
```

## Layout

- `validators/vault.ak`: the validator and its tests.
- `lib/pq_vault.ak`: the datum type and the signed message.
- `lib/wotsc.ak`: the WOTS+C verifier from aiken-wots-c (S = 640).
- `lib/vault_vectors.ak`: generated test keys and signatures.
- `gen/`: test-vector generator and the Python WOTS+C reference.
- `measure/`: the judge inputs and results.

## Credits and sources

- **Solana Winternitz Vault** (Dean Little): the vault pattern of one-time hash-based keys rotated on every spend: https://decrypt.co/299511
- **WOTS+C:** Hülsing, Kudinov, Ronen and Yogev, "SPHINCS+C: Compressing SPHINCS+ With (Almost) No Cost", IEEE S&P 2023. **LM-OTS framing:** RFC 8554 (McGrew, Curcio, Fluhrer).
- **Signed intents and domain separation:** the Cardano Developer Portal's guidance on signature domain separation: https://developers.cardano.org/docs/developers/curriculum/smart-contracts/advanced/security/vulnerabilities/signature-domain-separation/
- **Aiken** and **aiken-lang/stdlib** (v3.1.0).
- **Ryun1 / improve.blue:** the `uplc-judge` and its pinned cost model.
- **This repository:** cardanochest (BIKES stake pool), author. Research, code and measurements were done with Claude (Anthropic) as an AI assistant.

## License

Apache-2.0.
