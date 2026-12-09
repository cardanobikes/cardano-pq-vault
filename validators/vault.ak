//// A post-quantum vault for Cardano, in the spirit of Solana's Winternitz Vault.
////
//// Funds sit at this script under a one-time WOTS+C key held in an inline datum. To spend, the
//// owner signs `pq_vault.intent(input references, outputs)` and puts the 2,080-byte signature
//// in the redeemer. Any funds that stay in the vault must move to an output locked to a new key.

use aiken/collection/list
use aiken/builtin
use aiken/cbor
use aiken/primitive/bytearray
use cardano/address.{from_script, from_verification_key}
use cardano/assets.{from_lovelace}
use cardano/script_context.{ScriptContext, Spending}
use cardano/transaction.{Input, NoDatum, Output, Spend} as tx
use vault_vectors.{pk_a, pk_a_next, pk_b, pk_c, pk_c_next, sig_pay, sig_reuse, sig_sweep}
use cardano/transaction.{InlineDatum, OutputReference, Transaction}
use pq_vault.{VaultDatum, intent}
use wotsc

validator vault {
  spend(
    datum: Option<VaultDatum>,
    sig: ByteArray,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(VaultDatum { pk }) = datum
    expect Some(own_input) = transaction.find_input(self.inputs, own_ref)
    let own_credential = own_input.output.address.payment_credential
    // A one-time key must never be locked to this vault again, or its second signature would
    // leak enough of the hash chains to forge.
    let reuses_key =
      list.any(
        self.outputs,
        fn(o) {
          o.address.payment_credential == own_credential && when o.datum is {
            InlineDatum(d) ->
              if d is VaultDatum {
                d.pk == pk
              } else {
                False
              }
            _ -> False
          }
        },
      )
    let spent = list.map(self.inputs, fn(i) { i.output_reference })
    !reuses_key && wotsc.verify(pk, intent(spent, self.outputs), sig)
  }

  else(_) {
    fail
  }
}

// ## Tests
//
// The keys and signatures in `vault_vectors` are deterministic TEST values from gen/vectors.py:
// `show_intents` traces the messages, the generator signs them, and the other tests check them.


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
    address: from_script(vault_hash),
    value: from_lovelace(lovelace),
    datum: InlineDatum(VaultDatum { pk }),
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

/// Vault A holds 100 ADA, pays 5 ADA and moves the rest, less the fee, to a new key.
fn pay_outputs() -> List<Output> {
  [key_output(payee_key, 5_000_000), vault_output(pk_a_next, 94_600_000)]
}

fn pay_tx() -> Transaction {
  tx_with([vault_input(0, pk_a)], pay_outputs())
}

/// Vault B moves its funds back to the same key, which must be refused.
fn reuse_outputs() -> List<Output> {
  [vault_output(pk_b, 99_600_000)]
}

fn reuse_tx() -> Transaction {
  tx_with([vault_input(1, pk_b)], reuse_outputs())
}

fn flip(sig: ByteArray, i: Int) -> ByteArray {
  bytearray.concat(
    bytearray.take(sig, i),
    builtin.cons_bytearray(255 - builtin.index_bytearray(sig, i), bytearray.drop(sig, i + 1)),
  )
}

/// Two deposits under key C, swept to a new key with one signature.
fn sweep_outputs() -> List<Output> {
  [vault_output(pk_c_next, 199_600_000)]
}

fn sweep_tx() -> Transaction {
  tx_with([vault_input(2, pk_c), vault_input(3, pk_c)], sweep_outputs())
}

test show_intents() {
  trace @"intent_pay": intent([ref_of(0)], pay_outputs())
  trace @"intent_reuse": intent([ref_of(1)], reuse_outputs())
  trace @"intent_sweep": intent([ref_of(2), ref_of(3)], sweep_outputs())
  True
}

test show_context() {
  let ctx =
    ScriptContext {
      transaction: Transaction {
        ..pay_tx(),
        redeemers: [Pair(Spend(ref_of(0)), as_data(sig_pay))],
      },
      redeemer: as_data(sig_pay),
      info: Spending { output: ref_of(0), datum: Some(as_data(VaultDatum { pk: pk_a })) },
    }
  trace @"ctx_pay": cbor.serialise(ctx)
  True
}

test spend_pays_and_rotates() {
  vault.spend(Some(VaultDatum { pk: pk_a }), sig_pay, ref_of(0), pay_tx())
}

test rejects_changed_amount() {
  let outputs = [key_output(payee_key, 6_000_000), vault_output(pk_a_next, 93_600_000)]
  !vault.spend(Some(VaultDatum { pk: pk_a }), sig_pay, ref_of(0), tx_with([vault_input(0, pk_a)], outputs))
}

test rejects_redirected_payment() {
  let outputs = [key_output(thief_key, 5_000_000), vault_output(pk_a_next, 94_600_000)]
  !vault.spend(Some(VaultDatum { pk: pk_a }), sig_pay, ref_of(0), tx_with([vault_input(0, pk_a)], outputs))
}

test rejects_extra_output() {
  let outputs = list.concat(pay_outputs(), [key_output(thief_key, 1_000_000)])
  !vault.spend(Some(VaultDatum { pk: pk_a }), sig_pay, ref_of(0), tx_with([vault_input(0, pk_a)], outputs))
}

test sweeps_two_deposits_with_one_signature() {
  and {
    vault.spend(Some(VaultDatum { pk: pk_c }), sig_sweep, ref_of(2), sweep_tx()),
    vault.spend(Some(VaultDatum { pk: pk_c }), sig_sweep, ref_of(3), sweep_tx()),
  }
}

test rejects_added_input() {
  // Adding any input changes the message, so the signed transaction can't be extended.
  let inputs = [vault_input(0, pk_a), Input { output_reference: ref_of(9), output: key_output(thief_key, 2_000_000) }]
  !vault.spend(Some(VaultDatum { pk: pk_a }), sig_pay, ref_of(0), tx_with(inputs, pay_outputs()))
}

test rejects_other_vault_utxo() {
  // Same key and outputs, but a different UTxO: the signature only covers ref_of(0).
  !vault.spend(Some(VaultDatum { pk: pk_a }), sig_pay, ref_of(7), tx_with([vault_input(7, pk_a)], pay_outputs()))
}

test rejects_wrong_key() {
  !vault.spend(Some(VaultDatum { pk: pk_b }), sig_pay, ref_of(0), tx_with([vault_input(0, pk_b)], pay_outputs()))
}

test rejects_tampered_signature() {
  and {
    !vault.spend(Some(VaultDatum { pk: pk_a }), flip(sig_pay, 5), ref_of(0), pay_tx()),
    !vault.spend(Some(VaultDatum { pk: pk_a }), flip(sig_pay, 1000), ref_of(0), pay_tx()),
    !vault.spend(Some(VaultDatum { pk: pk_a }), bytearray.drop(sig_pay, 1), ref_of(0), pay_tx()),
  }
}

test rejects_key_reuse_even_with_valid_signature() {
  and {
    // The signature itself is valid for this intent...
    wotsc.verify(pk_b, intent([ref_of(1)], reuse_outputs()), sig_reuse),
    // ...but the vault refuses to lock funds to the same one-time key again.
    !vault.spend(Some(VaultDatum { pk: pk_b }), sig_reuse, ref_of(1), reuse_tx()),
  }
}

test ignores_foreign_datum_at_vault_address() {
  // An inline datum that isn't a VaultDatum must not crash the reuse check.
  let odd = Output { ..vault_output(pk_a_next, 1_000_000), datum: InlineDatum(42) }
  !vault.spend(Some(VaultDatum { pk: pk_a }), sig_pay, ref_of(0), tx_with([vault_input(0, pk_a)], [odd, ..pay_outputs()]))
}

test fails_without_datum() fail {
  vault.spend(None, sig_pay, ref_of(0), pay_tx())
}

test fails_when_own_input_missing() fail {
  vault.spend(Some(VaultDatum { pk: pk_a }), sig_pay, ref_of(0), tx_with([], pay_outputs()))
}