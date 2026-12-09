# cardano-pq-vault

A post-quantum vault for Cardano that works today, with no new builtins. ADA sits at an address tied to a hash-based one-time key (WOTS+C), is spent with a 2,080-byte signature checked in Plutus V3, and moves to a new key's address on every spend. It's the Cardano counterpart of Solana's Winternitz Vault, using the [aiken-wots-c](https://github.com/cardanochest/aiken-wots-c) verifier. For a reusable address, see [cardano-slh-dsa-wallet](https://github.com/cardanochest/cardano-slh-dsa-wallet) (FIPS 205) and [cardano-falcon-wallet](https://github.com/cardanochest/cardano-falcon-wallet).

**Cost:** 0.0868 ADA to execute a spend (404M CPU and 1.0M memory, 4% and 6% of a transaction's limits; 1,595-byte script), measured with a full ScriptContext on improve.blue's `uplc-judge` and its pinned PV11 cost model. Sweeping several deposits at one address checks the signature once: two cost 0.0903 ADA. A whole spend should cost about 0.39 ADA in fees, roughly twice an ordinary payment, mostly because of the signature's size (estimate below).

Not audited. The keys in this repository are test keys.

## Prior art

[HarmonicLabs/winternitz-vault](https://github.com/HarmonicLabs/winternitz-vault) did this first on Cardano. It's a Winternitz vault (blake2b-256, w = 16, 64 + 3 checksum chains, 2,144-byte signatures) that signs `blake2b_256(serialiseData(inputs) ++ serialiseData(outputs))` instead of the transaction id, accepts deposits with no datum, rotates its key on every spend, and has run end to end on a cardano-node 11.0 devnet. It keeps one stable address by holding the current key's hash in a key UTxO marked by an NFT.

This repository takes a different route:
- WOTS+C, with no checksum chains: the signer grinds a counter until the digits sum to S.
- LM-OTS framing, which tweaks every hash step with its position.
- The key's hash bound into each address, instead of a key UTxO and NFT.
- A domain-tagged message over input references.
- One signature check per address.

The per-step tweak defends against multi-target attacks across chain positions and keys, at a price. Measured with the same judge on the signature check alone, HarmonicLabs' check costs about 0.060 ADA. This repository's WOTS+C check costs 0.078, about a third of it for the tweak.

## How it works

| | |
|---|---|
| Address | Payment credential: this script. Stake credential: `blake2b_224(pk)`, where pk is the 48-byte WOTS+C public key `I ‖ K`. Each key has its own address (`pq_vault.vault_address`) |
| Datum | None needed. Deposits can carry any datum or none |
| Redeemer | `pk ‖ signature` (48 + 2,080 bytes) on the first input at an address; any redeemer, such as an empty one, on the others |
| Signed message | `blake2b_256("cardanochest/pq-vault/v3" ‖ cbor(input references) ‖ cbor(outputs))` |
| Rules | For the first input at an address: the redeemer is exactly 2,128 bytes; pk hashes to the address's stake credential; no output goes back to this key's address; the signature verifies. Later inputs at the same address pass |

**Why the key lives in the address.** In Plutus V3 a script UTxO can be spent without a datum, and an ordinary wallet sending ADA to an address attaches none. Binding the key to the address means every deposit is spendable, whatever the sender's wallet does.

**What gets signed.** The signature can't cover the transaction id: the body commits to the redeemer through `script_data_hash`, and the redeemer carries the signature. So the vault signs an intent that the script rebuilds from its own context: every input reference (unique and spent once, so a signature can't be replayed) and every output (so nobody can redirect the funds or add an output). The domain tag keeps a vault signature from being valid for anything else.

**One key, one signature.** WOTS+C is a one-time scheme: a second signature under the same key reveals enough of its hash chains to start forging. So every spend sends whatever stays in the vault to a new key's address, and the validator refuses an output back to the address being spent.

**One signature check per address.** Several deposits at one address are swept with a single signature, checked once. Only the first of them in the ledger's input order carries and checks the signature. The others pass because an earlier input at the same address exists: the ledger runs every input's script, so the transaction is only valid if that first one passes.

## Operating rules for a wallet

1. **Never sign two different messages with one key.** If a submission fails, rebuild it with the same inputs and outputs and reuse the same redeemer. Only the execution units, collateral and the witness set may change, and none of them are signed.
2. **Pay fees from the vault.** Keep the vault's UTxOs as the only inputs and take the fee from their value. Then no one else can invalidate the signed transaction by spending another of its inputs, which would force a second signature.
3. **Give out a fresh address for every receive,** as wallets already do. Funds that arrive at an address whose key has already signed can only be spent with a second signature, so derive keys from a seed and a counter, and never reuse one.
4. **Send only to the full vault address.** Funds sent to the bare script address, without the key hash, can never be spent.
5. **Staking:** the stake credential holds the key hash, so funds at a vault address can't be delegated. The collateral input and its Ed25519 witness are still classical, but collateral is only taken if the script fails.
6. **Grinding:** at S = 640 the signer tries about 1.4 million counters on average to find a digest whose digits sum to S. That's a few seconds in plain Python and milliseconds in native code.

The off-chain side must compute the message from exactly the Data the ledger gives the script (Plutus V3 `TxInfo` inputs and outputs). The surest way is to evaluate the vault's `pq_vault.intent` on the transaction before signing. In this repository the test messages are traced from Aiken. A Python implementation that reproduces them byte for byte is in [cardano-falcon-wallet](https://github.com/cardanochest/cardano-falcon-wallet) (`offchain/pdata.py`, with this repository's domain tag).

The address binds the key through a 224-bit hash. A quantum computer speeds up finding a second key with the same hash to about 2^112 work at best.

## Tests

`aiken check` runs 17 tests. Every vault deposit in them was made without a datum.

- **Accepted:** a payment that moves the rest to a new key; a deposit that carries an unrelated inline datum; two deposits under one key swept with one signature check, the second with an empty redeemer.
- **Rejected:** a changed amount, a redirected payment, an extra output, an added input, a different UTxO, a key that doesn't match the address, four tampered or resized redeemers, sending funds back to the same key with a valid signature, a first deposit without the signature, and deferring to an earlier deposit under a different key.
- **Fails:** funds at the bare script address (no key hash), and a missing own input.

`measure/` holds the compiled validator and full ScriptContexts traced from the `show_context` test, with the judge's output.

| Case | Result | CPU | Memory | Execution fee |
|---|---|---|---|---|
| Spend | Accepted | 404.3M | 998,910 | 86,784 lovelace |
| Spend with a tampered signature | Rejected | 401.3M | 980,410 | — |
| Sweep: first deposit | Accepted | 394.7M | 998,957 | 86,097 lovelace |
| Sweep: second deposit | Accepted | 20.9M | 46,977 | 4,218 lovelace |

The bare verifier costs 0.0780 ADA, so decoding the context, building the message and the address checks add about 0.009 ADA.

## Fee estimate for a whole spend

Not measured on chain. With mainnet parameters (44 lovelace per byte plus 155,381; 15 lovelace per reference-script byte) and a transaction of about 2.75 KB (2.1 KB of it the redeemer), using the vault as a reference script:

| Part | Lovelace |
|---|---|
| Size: 155,381 + 44 × ~2,750 | ~276,000 |
| Execution (measured) | 86,784 |
| Reference script: 15 × 1,595 | 23,925 |
| **Total** | **~0.39 ADA** |

## Limits

- **Not yet run on a testnet.** The ScriptContext comes from Aiken's stdlib types, which mirror the ledger's encoding, but no ledger-built transaction has gone through it.
- **Not audited.** S = 640 follows the aiken-wots-c tuning; the verifier must be regenerated for another S.

## Changes

- **v3 (current):** one signature check per address per transaction; later deposits at the address defer to the first. The domain tag is `cardanochest/pq-vault/v3`.
- **v2:** the key is bound to the address, so deposits need no datum. Each deposit in a sweep checked the signature again.
- **v1 (first commit), don't use:** the key was kept in an inline datum, so a deposit without a datum, which is what ordinary wallets send, could never be spent.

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
- `lib/pq_vault.ak`: each key's address and the signed message.
- `lib/wotsc.ak`: the WOTS+C verifier from aiken-wots-c (S = 640).
- `lib/vault_vectors.ak`: generated test keys and signatures.
- `gen/`: test-vector generator and the Python WOTS+C reference.
- `measure/`: the judge inputs and results.

## Credits and sources

- **HarmonicLabs/winternitz-vault:** the first Winternitz vault on Cardano and prior art for this repository (see Prior art above), including signing the serialised inputs and outputs instead of the transaction id: https://github.com/HarmonicLabs/winternitz-vault
- **Solana Winternitz Vault** (Dean Little): the vault pattern of one-time hash-based keys rotated on every spend: https://decrypt.co/299511
- **WOTS+C:** Hülsing, Kudinov, Ronen and Yogev, "SPHINCS+C: Compressing SPHINCS+ With (Almost) No Cost", IEEE S&P 2023. **LM-OTS framing:** RFC 8554 (McGrew, Curcio, Fluhrer).
- **Signed intents and domain separation:** the Cardano Developer Portal's guidance on signature domain separation: https://developers.cardano.org/docs/developers/curriculum/smart-contracts/advanced/security/vulnerabilities/signature-domain-separation/
- **Aiken** and **aiken-lang/stdlib** (v3.1.0).
- **Ryun1 / improve.blue:** the `uplc-judge` and its pinned cost model.
- **This repository:** cardanochest (BIKES stake pool), author. Research, code and measurements were done with Claude (Anthropic) as an AI assistant.

## License

Apache-2.0.
