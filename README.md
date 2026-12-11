# cardano-pq-vault

**Current version: v4, the BIKES vault** (domain tag `BIKES/pq-vault/v4`), run on preprod on 10 December 2026 ([On preprod](#on-preprod)). **v5** adds a classical path that the [BIKES quantum canary](https://github.com/cardanobikes/cardano-quantum-canary) closes ([v5](#v5-the-canary-gated-vault)); it ran on preprod on 11 December 2026.

A post-quantum vault for Cardano that works today, with no new builtins. ADA sits at an address tied to a hash-based one-time key (WOTS+C), is spent with a 2,080-byte signature checked in Plutus V3, and moves to a new key's address on every spend. It's the Cardano counterpart of Solana's Winternitz Vault, using the [aiken-wots-c](https://github.com/cardanobikes/aiken-wots-c) verifier. For a reusable address, see [cardano-slh-dsa-wallet](https://github.com/cardanobikes/cardano-slh-dsa-wallet) (FIPS 205) and [cardano-falcon-wallet](https://github.com/cardanobikes/cardano-falcon-wallet).

**Cost:** 0.0868 ADA to execute a spend (404M CPU and 1.0M memory, 4% and 6% of a transaction's limits; 1,595-byte script), measured with a full ScriptContext on improve.blue's `uplc-judge` and its pinned PV11 cost model. Sweeping several deposits at one address checks the signature once: two cost 0.0903 ADA. On Cardano's preprod testnet a whole spend cost 0.38–0.39 ADA in fees, roughly twice an ordinary payment, mostly because of the signature's size (below).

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
| Signed message | `blake2b_256("BIKES/pq-vault/v4" ‖ cbor(input references) ‖ cbor(outputs))` |
| Rules | For the first input at an address: the redeemer is exactly 2,128 bytes; pk hashes to the address's stake credential; no output goes back to this key's address; the signature verifies. Later inputs at the same address pass |

**Why the key lives in the address.** In Plutus V3 a script UTxO can be spent without a datum, and an ordinary wallet sending ADA to an address attaches none. Binding the key to the address means every deposit is spendable, whatever the sender's wallet does.

**What gets signed.** The signature can't cover the transaction id: the body commits to the redeemer through `script_data_hash`, and the redeemer carries the signature. So the vault signs an intent that the script rebuilds from its own context: every input reference (unique and spent once, so a signature can't be replayed) and every output (so nobody can redirect the funds or add an output). The domain tag keeps a vault signature from being valid for anything else. The validity interval, collateral and metadata aren't signed, so the transaction id isn't fixed until it's confirmed (rule 7 below).

**One key, one signature.** WOTS+C is a one-time scheme: a second signature under the same key reveals enough of its hash chains to start forging. So every spend sends whatever stays in the vault to a new key's address, and the validator refuses an output back to the address being spent.

**One signature check per address.** Several deposits at one address are swept with a single signature, checked once. Only the first of them in the ledger's input order carries and checks the signature. The others pass because an earlier input at the same address exists: the ledger runs every input's script, so the transaction is only valid if that first one passes.

## Operating rules for a wallet

1. **Never sign two different messages with one key.** If a submission fails, rebuild it with the same inputs and outputs and reuse the same redeemer. Only the execution units, collateral and the witness set may change, and none of them are signed.
2. **Pay fees from the vault.** Keep the vault's UTxOs as the only inputs and take the fee from their value. Then no one else can invalidate the signed transaction by spending another of its inputs, which would force a second signature.
3. **Give out a fresh address for every receive,** as wallets already do. Funds that arrive at an address whose key has already signed can only be spent with a second signature, so derive keys from a seed and a counter, and never reuse one.
4. **Send only to the full vault address.** Funds sent to the bare script address, without the key hash, can never be spent.
5. **Staking:** the stake credential holds the key hash, so funds at a vault address can't be delegated. The collateral input and its Ed25519 witness are still classical, but collateral is only taken if the script fails.
6. **Grinding:** at S = 640 the signer tries about 1.4 million counters on average to find a digest whose digits sum to S. That's a few seconds in plain Python and milliseconds in native code.
7. **Sign only when the inputs are confirmed, and don't chain unconfirmed spends.** The signature covers the inputs and outputs, not the transaction id. So anyone who sees a pending spend can resubmit it under a different id, with their own collateral, a validity interval or metadata, as long as the fee still covers it (the signed inputs and outputs fix the fee). The funds still go where the owner signed. But anything signed against the expected id fails, and for a vault that burns the next one-time key. So sign the next key's spend only after the parent is confirmed deep. A signed spend also doesn't expire while its inputs are unspent, and metadata isn't covered. Tested on preprod: an unrelated key re-wrapped a pending spend from key 3 with its own collateral, a TTL and metadata, and it was confirmed as [cec2ce77…](https://preprod.cardanoscan.io/transaction/cec2ce77f17bba4efa4cede02566b796e5fe72733d8dfc6678d318b3dbf1c318). The owner's own transaction was then rejected because its input was spent ([preprod/](preprod/README.md#re-wrap-test)).

The off-chain side must compute the message from exactly the Data the ledger gives the script (Plutus V3 `TxInfo` inputs and outputs). `offchain/pqv.py` does this from a cardano-cli transaction file: it puts the inputs in ledger order and turns the outputs into the Data the script sees. It then signs with a key derived from a seed and a counter, and refuses to sign a second message with any key. On preprod its messages matched the ledger's byte for byte; any difference would have failed the signature check. Its Plutus Data encoder is [cardano-falcon-wallet](https://github.com/cardanobikes/cardano-falcon-wallet)'s `offchain/pdata.py`, and `pqv.py selftest` checks it against the test vectors here, whose messages are traced from Aiken.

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

## On preprod

**v4, the BIKES vault, on 10 December 2026:** the same three steps with the domain tag `BIKES/pq-vault/v4` and new keys. [Koios](https://preprod.koios.rest) reports every script as valid.

| Step | Transaction | Fee | Execution used |
|---|---|---|---|
| Deposit 100 and 50 tADA to key 1 and publish the v4 vault as a reference script | [da116501…](https://preprod.cardanoscan.io/transaction/da116501888847309bcfc9c18fae2a14e169586bdf7fb5248497a46855908302) | 246,373 | none |
| Sweep both deposits with one signature: 5 tADA out, the rest to key 2 | [b87410af…](https://preprod.cardanoscan.io/transaction/b87410afa61bc1e03a6d98df880979466f92cf1ee91a48d0373a1835eb957f52) | 397,674 | 87,163 (408.6M CPU, 1,000,075 memory), plus 4,219 for the deposit that defers |
| Key 2 pays everything out to a classical address | [03501328…](https://preprod.cardanoscan.io/transaction/03501328c06656e1056e14aa67cf4bb87d42d5ccdb8aadd7aa3891caf0fef653) | 387,349 | 85,324 (386.2M CPU, 996,150 memory) |

The fees are about 9,000 lovelace above v3's because this run declared a roomier budget (450M CPU, 1.1M memory for the run that checks). v4 script: `b80c5a08d415dcf8869491bfa27888a50b3dd299a5ba2c3877788ca5` (1,591 bytes). A first v4 deposit, [6223404f…](https://preprod.cardanoscan.io/transaction/6223404fa8a137e38917abb51c96cfb7870344451f3df62eb450c4e92972d6c5), went to addresses under the v3 script because `pqv.py` still carried the v3 hash; its sweep was refused by the evaluator before anything was submitted, and `pqv.py` now has the v4 hash.

**v3, on 9 December 2026:**

The vault made real spends on Cardano's preprod testnet on 9 December 2026. Two ordinary deposits with no datum were swept with one signature check to the next key, which then paid everything out. Each spend was built with cardano-cli. `offchain/pqv.py` read its intent back from the transaction body and signed it, and the finished transaction went through the ledger's own script evaluator before it was submitted. [Koios](https://preprod.koios.rest) reports every script as valid.

| Step | Transaction | Fee | Execution used |
|---|---|---|---|
| Deposit 100 and 50 tADA to key 1 (an ordinary payment, no datum) and publish the vault as a reference script | [6bd7c73b…](https://preprod.cardanoscan.io/transaction/6bd7c73bd1ac89451261b513b967fb44304841d1099168dc2aafa1de62135f28) | 246,857 | none |
| Sweep both deposits with one signature: 5 tADA out, the rest to key 2 | [4384f096…](https://preprod.cardanoscan.io/transaction/4384f0964c10f27198df220b88ebe0cec34f0d17a5ce65c3babc600c823bbf43) | 389,028 | 87,010 (408.1M CPU, 998,071 memory), plus 4,219 for the deposit that defers |
| Key 2 pays everything out to a classical address | [50987982…](https://preprod.cardanoscan.io/transaction/509879825d15e9c9e54abc8815f146ae5abf67cee844bce738c82e4162654c9a) | 377,366 | 85,205 (385.8M CPU, 994,646 memory) |

Amounts in lovelace. Each key signed once, and nothing went back to a key's own address.

Where the sweep's fee went:

| Part | Lovelace |
|---|---|
| Size: 155,381 + 44 × 2,639 bytes | 271,497 |
| Execution, at the declared budget (1.3% over what it used) | 92,429 |
| Reference script: 15 × 1,598 bytes | 23,970 |
| Margin over the minimum | 1,132 |
| **Total** | **389,028** |

The ledger's ScriptContext costs a little more than the Aiken-traced one in `measure/`. Across 22 dry runs through the ledger's evaluator, the sweep's signed input used 407–410M CPU, against 394.7M on the judge. The cost hardly depends on the signature: WOTS+C fixes the digit sum, so every signature walks the same number of hash steps. That matters here because a key signs once, so the fee, the outputs and the budget must all be fixed before the signature exists.

The v3 vault script was `f317a62e9e56d56271ce08b78a5aee44bfbe58c6382429231dbeec3a`; `plutus.json` now holds v4, `b80c5a08d415dcf8869491bfa27888a50b3dd299a5ba2c3877788ca5`, rebuilt identically with Aiken v1.1.21. [preprod/](preprod/) has the commands and a record of the run.

## v5: the canary-gated vault

`validators/vault_v5.ak` is v4 with a second way to spend. It's applied to two parameters: the policy of the canary's token and an owner's Ed25519 key hash. The redeemer of the first input at an address picks the path:

- **Bytes** (pk || signature): the WOTS+C path, exactly as in v4 but under the domain tag `BIKES/pq-vault/v5`.
- **`Classic`** (constructor 0): the owner signs the transaction (its key hash is a required signer) and a reference input holds the canary's token (empty name, quantity 1). Claiming the canary burns the token, so this path closes for good once someone publicly breaks the canary's secp256k1 key. From then on only the WOTS+C path is left.

While the canary stands, a spend costs about what an ordinary payment costs and doesn't use up a one-time key; funds may even stay at the same address. `Classic` doesn't need the key in the address, so it also reaches funds sent by mistake to the bare script address. The limit is the canary's own: someone who breaks Ed25519 quietly, without claiming the canary, can use the `Classic` path.

v4's script and its bytes are unchanged (`b80c5a08…`). v5 is 1,900 bytes unapplied; `aiken check` runs 37 tests, 20 of them v5's: the WOTS+C path under the v5 tag (a v4 signature is refused), and `Classic` with and without the owner, the canary, a fake canary (other policy, other name, quantity 2) or the canary spent instead of referenced.

**On preprod, 11 December 2026** (record `preprod/2026-12-11-v5.json`, harness `preprod/v5run.py`). Script `0784a0b5c3521021b05e37f5aa1f61a8db7a5d0650c3238fb5f7bc27` (1,970 bytes applied), canary v2 policy `742cfbac…` (the real canary, unclaimed, shown as reference input `1b057c27…#0`).

| Step | Tx | Fee | Script (CPU / memory) |
|---|---|---|---|
| Publish the script, deposit 100 tADA to key 1 and to key 2 | `0e0cdbbb…` | | |
| `Classic`: 10 tADA out, change back to key 1's address | `eea1cf4a…` | **0.222875** | 18.4M / 62K (4,900 lovelace) |
| WOTS+C: key 2's deposit paid out | `d9768f60…` | **0.396640** | 387.2M / 1.00M (85,718 lovelace) |
| `Classic` without the canary / without the owner | refused by the node's evaluator (a control with both built) | | |

## Limits

- **Not audited.** It has run on preprod (above), not on mainnet. S = 640 follows the aiken-wots-c tuning; the verifier must be regenerated for another S.

## Changes

- **v5:** v4 plus the canary-gated `Classic` path (above); `pqv.py` takes `PQV_DOMAIN` and `PQV_VAULT_HASH` for it and writes the `Classic` redeemer.
- **v4 (current), the BIKES vault:** v3 with the domain tag `BIKES/pq-vault/v4`; `pqv.py` derives keys under `BIKES/pq-vault/key`. Same logic and costs as v3.
- **v3:** one signature check per address per transaction; later deposits at the address defer to the first. The domain tag was `cardanochest/pq-vault/v3`.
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

Check the off-chain encoder and signer against the test vectors (Python 3, no packages):

```
python3 offchain/pqv.py selftest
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
- `validators/vault_v5.ak`, `lib/pq_vault_v5.ak`, `lib/vault_vectors_v5.ak`, `gen/vectors_v5.py`: v5.
- `lib/pq_vault.ak`: each key's address and the signed message.
- `lib/wotsc.ak`: the WOTS+C verifier from aiken-wots-c (S = 640).
- `lib/vault_vectors.ak`: generated test keys and signatures.
- `gen/`: test-vector generator and the Python WOTS+C reference.
- `measure/`: the judge inputs and results.
- `offchain/pqv.py`: keys, addresses, the message from a cardano-cli transaction, and a signer that refuses to sign twice.
- `preprod/`: the preprod run's commands and record.

## Credits and sources

- **HarmonicLabs/winternitz-vault:** the first Winternitz vault on Cardano and prior art for this repository (see Prior art above), including signing the serialised inputs and outputs instead of the transaction id: https://github.com/HarmonicLabs/winternitz-vault
- **Solana Winternitz Vault** (Dean Little): the vault pattern of one-time hash-based keys rotated on every spend: https://decrypt.co/299511
- **WOTS+C:** Hülsing, Kudinov, Ronen and Yogev, "SPHINCS+C: Compressing SPHINCS+ With (Almost) No Cost", IEEE S&P 2023. **LM-OTS framing:** RFC 8554 (McGrew, Curcio, Fluhrer).
- **Signed intents and domain separation:** the Cardano Developer Portal's guidance on signature domain separation: https://developers.cardano.org/docs/developers/curriculum/smart-contracts/advanced/security/vulnerabilities/signature-domain-separation/
- **BIKES quantum canary** (cardanobikes/cardano-quantum-canary), which v5's `Classic` path checks.
- **Aiken** and **aiken-lang/stdlib** (v3.1.0).
- **IntersectMBO** cardano-node and cardano-cli, **IOG**'s Mithril (which bootstrapped the preprod node) and **Koios** (an independent check that the preprod transactions landed with valid scripts).
- **Ryun1 / improve.blue:** the `uplc-judge` and its pinned cost model.
- **This repository:** cardanobikes (BIKES stake pool), author. Research, code and measurements were done with Claude (Anthropic) as an AI assistant.

## License

Apache-2.0.
