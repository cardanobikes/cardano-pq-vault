//// A post-quantum vault for Cardano, in the spirit of Solana's Winternitz Vault.
////
//// Each one-time WOTS+C key has its own address: this script as payment credential and
//// blake2b_224(pk) as stake credential (see `pq_vault.vault_address`). Deposits need no datum.
//// To spend, the owner signs `pq_vault.intent(input references, outputs)` and puts
//// pk (48 bytes) || signature (2,080 bytes) in the redeemer of the first input at that address.
//// Other inputs at the same address take any redeemer: the ledger runs every input's script, so
//// they defer to the first, and a sweep checks the signature once. Funds that stay in the vault
//// must move to the address of a new key.

use aiken/builtin
use aiken/collection/list
use aiken/crypto.{blake2b_224}
use cardano/address.{Inline, Script}
use cardano/transaction.{OutputReference, Transaction}
use pq_vault.{intent}
use wotsc
use aiken/cbor
use aiken/primitive/bytearray
use cardano/address.{from_script, from_verification_key}
use cardano/assets.{from_lovelace}
use cardano/script_context.{ScriptContext, Spending}
use cardano/transaction.{InlineDatum, Input, NoDatum, Output, Spend} as tx
use pq_vault.{vault_address}
use vault_vectors.{pk_a, pk_a_next, pk_b, pk_c, pk_c_next, sig_pay, sig_reuse, sig_sweep}

validator vault {
  spend(
    _datum: Option<Data>,
    redeemer: ByteArray,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(own_input) = transaction.find_input(self.inputs, own_ref)
    let own_address = own_input.output.address
    // The key is bound to the address, not to a datum, so any deposit is spendable.
    expect Some(Inline(Script(key_hash))) = own_address.stake_credential
    expect Some(first) =
      list.find(self.inputs, fn(i) { i.output.address == own_address })
    if first.output_reference == own_ref {
      let pk = builtin.slice_bytearray(0, 48, redeemer)
      let sig = builtin.slice_bytearray(48, 2080, redeemer)
      let spent = list.map(self.inputs, fn(i) { i.output_reference })
      and {
        builtin.length_of_bytearray(redeemer) == 2128,
        blake2b_224(pk) == key_hash,
        // A one-time key signs once: nothing may be sent back to this key's address, or a
        // second signature would leak enough of the hash chains to forge.
        !list.any(self.outputs, fn(o) { o.address == own_address }),
        wotsc.verify(pk, intent(spent, self.outputs), sig),
      }
    } else {
      // An earlier input at this address carries the signature, and its script must pass too.
      True
    }
  }

  else(_) {
    fail
  }
}

// ## Tests
//
// The keys and signatures in `vault_vectors` are deterministic TEST values from gen/vectors.py:
// `show_intents` traces the messages, the generator signs them, and the other tests check them.
// Every vault input below was deposited WITHOUT a datum, as an ordinary wallet would send it.

const vault_hash = #"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

const payee_key = #"cccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

const thief_key = #"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

fn ref_of(n: Int) -> OutputReference {
  OutputReference {
    transaction_id: #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    output_index: n,
  }
}

fn vault_output(pk: ByteArray, lovelace: Int) -> Output {
  Output {
    address: vault_address(vault_hash, pk),
    value: from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

fn key_output(key: ByteArray, lovelace: Int) -> Output {
  Output {
    address: from_verification_key(key),
    value: from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

fn vault_input(n: Int, pk: ByteArray) -> Input {
  Input { output_reference: ref_of(n), output: vault_output(pk, 100_000_000) }
}

fn tx_with(inputs: List<Input>, outputs: List<Output>) -> Transaction {
  Transaction {
    ..tx.placeholder,
    inputs: inputs,
    outputs: outputs,
    fee: 400_000,
    id: #"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
  }
}

/// Vault A holds 100 ADA, pays 5 ADA and moves the rest, less the fee, to a new key's address.
fn pay_outputs() -> List<Output> {
  [key_output(payee_key, 5_000_000), vault_output(pk_a_next, 94_600_000)]
}

fn pay_tx() -> Transaction {
  tx_with([vault_input(0, pk_a)], pay_outputs())
}

/// Vault B sends its funds back to its own address, which must be refused.
fn reuse_outputs() -> List<Output> {
  [vault_output(pk_b, 99_600_000)]
}

fn reuse_tx() -> Transaction {
  tx_with([vault_input(1, pk_b)], reuse_outputs())
}

/// Two deposits under key C, swept to a new key with one signature.
fn sweep_outputs() -> List<Output> {
  [vault_output(pk_c_next, 199_600_000)]
}

fn sweep_tx() -> Transaction {
  tx_with([vault_input(2, pk_c), vault_input(3, pk_c)], sweep_outputs())
}

fn flip(bytes: ByteArray, i: Int) -> ByteArray {
  bytearray.concat(
    bytearray.take(bytes, i),
    builtin.cons_bytearray(255 - builtin.index_bytearray(bytes, i), bytearray.drop(bytes, i + 1)),
  )
}

test show_intents() {
  trace @"intent_pay": intent([ref_of(0)], pay_outputs())
  trace @"intent_reuse": intent([ref_of(1)], reuse_outputs())
  trace @"intent_sweep": intent([ref_of(2), ref_of(3)], sweep_outputs())
  True
}

test show_context() {
  let redeemer = bytearray.concat(pk_a, sig_pay)
  let ctx =
    ScriptContext {
      transaction: Transaction {
        ..pay_tx(),
        redeemers: [Pair(Spend(ref_of(0)), as_data(redeemer))],
      },
      redeemer: as_data(redeemer),
      info: Spending { output: ref_of(0), datum: None },
    }
  trace @"ctx_pay": cbor.serialise(ctx)
  let sweep_redeemer = bytearray.concat(pk_c, sig_sweep)
  let sweep_redeemers =
    [Pair(Spend(ref_of(2)), as_data(sweep_redeemer)), Pair(Spend(ref_of(3)), as_data(#""))]
  trace @"ctx_sweep_first": cbor.serialise(
    ScriptContext {
      transaction: Transaction { ..sweep_tx(), redeemers: sweep_redeemers },
      redeemer: as_data(sweep_redeemer),
      info: Spending { output: ref_of(2), datum: None },
    },
  )
  trace @"ctx_sweep_other": cbor.serialise(
    ScriptContext {
      transaction: Transaction { ..sweep_tx(), redeemers: sweep_redeemers },
      redeemer: as_data(#""),
      info: Spending { output: ref_of(3), datum: None },
    },
  )
  True
}

test spend_pays_and_rotates() {
  vault.spend(None, bytearray.concat(pk_a, sig_pay), ref_of(0), pay_tx())
}

test spends_deposit_that_has_a_datum() {
  // A deposit made with some unrelated inline datum is spendable all the same.
  let input =
    Input {
      output_reference: ref_of(0),
      output: Output { ..vault_output(pk_a, 100_000_000), datum: InlineDatum(42) },
    }
  vault.spend(Some(as_data(42)), bytearray.concat(pk_a, sig_pay), ref_of(0), tx_with([input], pay_outputs()))
}

test sweeps_two_deposits_with_one_signature_check() {
  and {
    vault.spend(None, bytearray.concat(pk_c, sig_sweep), ref_of(2), sweep_tx()),
    // The second deposit defers to the first, so its redeemer can be empty.
    vault.spend(None, #"", ref_of(3), sweep_tx()),
  }
}

test first_deposit_at_an_address_must_carry_the_signature() {
  !vault.spend(None, #"", ref_of(2), sweep_tx())
}

test deferring_needs_an_earlier_input_with_the_same_key() {
  // B's deposit comes first, but it's a different key: A's deposit must still be signed.
  !vault.spend(None, #"", ref_of(1), tx_with([vault_input(0, pk_b), vault_input(1, pk_a)], pay_outputs()))
}

test rejects_changed_amount() {
  let outputs = [key_output(payee_key, 6_000_000), vault_output(pk_a_next, 93_600_000)]
  !vault.spend(None, bytearray.concat(pk_a, sig_pay), ref_of(0), tx_with([vault_input(0, pk_a)], outputs))
}

test rejects_redirected_payment() {
  let outputs = [key_output(thief_key, 5_000_000), vault_output(pk_a_next, 94_600_000)]
  !vault.spend(None, bytearray.concat(pk_a, sig_pay), ref_of(0), tx_with([vault_input(0, pk_a)], outputs))
}

test rejects_extra_output() {
  let outputs = list.concat(pay_outputs(), [key_output(thief_key, 1_000_000)])
  !vault.spend(None, bytearray.concat(pk_a, sig_pay), ref_of(0), tx_with([vault_input(0, pk_a)], outputs))
}

test rejects_added_input() {
  // Adding any input changes the message, so the signed transaction can't be extended.
  let inputs =
    [vault_input(0, pk_a), Input { output_reference: ref_of(9), output: key_output(thief_key, 2_000_000) }]
  !vault.spend(None, bytearray.concat(pk_a, sig_pay), ref_of(0), tx_with(inputs, pay_outputs()))
}

test rejects_other_vault_utxo() {
  // Same key and outputs, but a different UTxO: the signature only covers ref_of(0).
  !vault.spend(None, bytearray.concat(pk_a, sig_pay), ref_of(7), tx_with([vault_input(7, pk_a)], pay_outputs()))
}

test rejects_key_that_does_not_match_the_address() {
  // B's key can't spend from A's address, even with the right message signed.
  !vault.spend(None, bytearray.concat(pk_b, sig_pay), ref_of(0), pay_tx())
}

test rejects_tampered_or_resized_redeemer() {
  let redeemer = bytearray.concat(pk_a, sig_pay)
  and {
    !vault.spend(None, flip(redeemer, 48 + 5), ref_of(0), pay_tx()),
    !vault.spend(None, flip(redeemer, 48 + 1000), ref_of(0), pay_tx()),
    !vault.spend(None, bytearray.drop(redeemer, 1), ref_of(0), pay_tx()),
    !vault.spend(None, bytearray.concat(redeemer, #"00"), ref_of(0), pay_tx()),
  }
}

test rejects_sending_back_to_the_same_key_even_with_valid_signature() {
  and {
    // The signature itself is valid for this message...
    wotsc.verify(pk_b, intent([ref_of(1)], reuse_outputs()), sig_reuse),
    // ...but the vault refuses to send funds back to the key being spent.
    !vault.spend(None, bytearray.concat(pk_b, sig_reuse), ref_of(1), reuse_tx()),
  }
}

test fails_for_address_without_key_hash() fail {
  // Funds sent to the bare script address (no stake part) carry no key.
  let input =
    Input {
      output_reference: ref_of(0),
      output: Output { ..vault_output(pk_a, 100_000_000), address: from_script(vault_hash) },
    }
  vault.spend(None, bytearray.concat(pk_a, sig_pay), ref_of(0), tx_with([input], pay_outputs()))
}

test fails_when_own_input_missing() fail {
  vault.spend(None, bytearray.concat(pk_a, sig_pay), ref_of(0), tx_with([], pay_outputs()))
}
