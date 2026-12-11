//// Vault v5: v4 (one-time WOTS+C keys, one address per key, no datum) with a second, classical
//// path that the BIKES quantum canary closes.
////
//// Parameters: `canary`, the policy of the canary's token, and `owner`, an Ed25519 key hash.
//// The redeemer of the first input at an address picks the path:
//// - bytes: pk (48) || WOTS+C signature (2,080) over `pq_vault_v5.intent`, exactly as in v4
////   (domain tag BIKES/pq-vault/v5). Other inputs at the same address defer to the first one.
//// - Classic (constructor 0): `owner` signs the transaction (its key hash is in the required
////   signers) and a reference input holds the canary's token (policy `canary`, empty name,
////   quantity 1). Claiming the canary burns that token, so this path closes for good once someone
////   publicly breaks the canary's secp256k1 key, and only the WOTS+C path is left.
////
//// While the canary stands, a spend costs about what an Ed25519 spend costs, not a WOTS+C check,
//// and the one-time key isn't used up. The limit is the canary's: someone who breaks Ed25519
//// without claiming the canary can use the Classic path.

use aiken/builtin
use aiken/collection/list
use aiken/crypto.{VerificationKeyHash, blake2b_224}
use cardano/address.{Inline, Script}
use cardano/assets.{PolicyId}
use cardano/transaction.{OutputReference, Transaction}
use pq_vault_v5.{intent}
use wotsc
use aiken/primitive/bytearray
use cardano/address.{from_script, from_verification_key}
use cardano/assets.{from_asset, from_lovelace, merge}
use cardano/transaction.{Input, NoDatum, Output} as tx
use pq_vault.{vault_address}
use vault_vectors_v5.{pk_a, pk_a_next, pk_b, pk_c, pk_c_next, sig_pay, sig_reuse, sig_sweep}
use vault_vectors

/// The non-signature redeemer: the canary-gated Ed25519 path.
pub type Action {
  Classic
}

validator vault_v5(canary: PolicyId, owner: VerificationKeyHash) {
  spend(
    _datum: Option<Data>,
    redeemer: Data,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    if builtin.choose_data(redeemer, False, False, False, False, True) {
      expect Some(own_input) = transaction.find_input(self.inputs, own_ref)
      let own_address = own_input.output.address
      // The key is bound to the address, not to a datum, so any deposit is spendable.
      expect Some(Inline(Script(key_hash))) = own_address.stake_credential
      expect Some(first) =
        list.find(self.inputs, fn(i) { i.output.address == own_address })
      if first.output_reference == own_ref {
        let r = builtin.un_b_data(redeemer)
        let pk = builtin.slice_bytearray(0, 48, r)
        let sig = builtin.slice_bytearray(48, 2080, r)
        let spent = list.map(self.inputs, fn(i) { i.output_reference })
        and {
          builtin.length_of_bytearray(r) == 2128,
          blake2b_224(pk) == key_hash,
          !list.any(self.outputs, fn(o) { o.address == own_address }),
          wotsc.verify(pk, intent(spent, self.outputs), sig),
        }
      } else {
        // An earlier input at this address carries the authorization, and its script must pass.
        True
      }
    } else {
      // Classic doesn't need the key in the address, so it also reaches funds sent by mistake
      // to the bare script address.
      expect Classic: Action = redeemer
      classic(self, canary, owner)
    }
  }

  else(_) {
    fail
  }
}

/// The Ed25519 path: the owner signs and the canary's token is shown, so it is still unclaimed.
pub fn classic(
  self: Transaction,
  canary: PolicyId,
  owner: VerificationKeyHash,
) -> Bool {
  and {
    list.has(self.extra_signatories, owner),
    list.any(
      self.reference_inputs,
      fn(i) { assets.quantity_of(i.output.value, canary, "") == 1 },
    ),
  }
}

// ## Tests
//
// Keys and signatures come from `vault_vectors_v5` (gen/vectors_v5.py signs the intents that
// `show_v5_intents` traces). Every vault input is deposited without a datum.


const vault_hash = #"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

const payee_key = #"cccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

const thief_key = #"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

const canary_policy = #"74747474747474747474747474747474747474747474747474747474"

const owner_key = #"d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2"

fn spend(redeemer: Data, n: Int, t: Transaction) -> Bool {
  vault_v5.spend(canary_policy, owner_key, None, redeemer, ref_of(n), t)
}

fn wots(pk: ByteArray, sig: ByteArray) -> Data {
  as_data(bytearray.concat(pk, sig))
}

fn classic_data() -> Data {
  as_data(Classic)
}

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

/// The canary UTxO, shown as a reference input: 10 ADA and the token (or `qty` of a token).
fn canary_ref(policy: ByteArray, name: ByteArray, qty: Int) -> Input {
  Input {
    output_reference: ref_of(50),
    output: Output {
      address: from_script(policy),
      value: merge(from_lovelace(10_000_000), from_asset(policy, name, qty)),
      datum: NoDatum,
      reference_script: None,
    },
  }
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

fn classic_tx(
  inputs: List<Input>,
  refs: List<Input>,
  signers: List<ByteArray>,
) -> Transaction {
  Transaction {
    ..tx_with(inputs, [key_output(payee_key, 99_600_000)]),
    reference_inputs: refs,
    extra_signatories: signers,
  }
}

fn pay_outputs() -> List<Output> {
  [key_output(payee_key, 5_000_000), vault_output(pk_a_next, 94_600_000)]
}

fn pay_tx() -> Transaction {
  tx_with([vault_input(0, pk_a)], pay_outputs())
}

fn reuse_outputs() -> List<Output> {
  [vault_output(pk_b, 99_600_000)]
}

fn sweep_outputs() -> List<Output> {
  [vault_output(pk_c_next, 199_600_000)]
}

fn sweep_tx() -> Transaction {
  tx_with([vault_input(2, pk_c), vault_input(3, pk_c)], sweep_outputs())
}

fn flip(bytes: ByteArray, i: Int) -> ByteArray {
  bytearray.concat(
    bytearray.take(bytes, i),
    builtin.cons_bytearray(
      255 - builtin.index_bytearray(bytes, i),
      bytearray.drop(bytes, i + 1),
    ),
  )
}

test show_v5_intents() {
  trace @"v5_pay_intent": intent([ref_of(0)], pay_outputs())
  trace @"v5_reuse_intent": intent([ref_of(1)], reuse_outputs())
  trace @"v5_sweep_intent": intent([ref_of(2), ref_of(3)], sweep_outputs())
  True
}

// WOTS+C path: v4's behaviour under the v5 tag.

test v5_spend_pays_and_rotates() {
  spend(wots(pk_a, sig_pay), 0, pay_tx())
}

test v5_sweeps_two_deposits_with_one_signature_check() {
  and {
    spend(wots(pk_c, sig_sweep), 2, sweep_tx()),
    spend(as_data(#""), 3, sweep_tx()),
  }
}

test v5_first_deposit_must_carry_the_signature() {
  !spend(as_data(#""), 2, sweep_tx())
}

test v5_rejects_redirected_payment() {
  let outputs =
    [key_output(thief_key, 5_000_000), vault_output(pk_a_next, 94_600_000)]
  !spend(wots(pk_a, sig_pay), 0, tx_with([vault_input(0, pk_a)], outputs))
}

test v5_rejects_tampered_signature() {
  let r = bytearray.concat(pk_a, sig_pay)
  and {
    !spend(as_data(flip(r, 48 + 5)), 0, pay_tx()),
    !spend(as_data(flip(r, 48 + 1000)), 0, pay_tx()),
    !spend(as_data(bytearray.drop(r, 1)), 0, pay_tx()),
  }
}

test v5_rejects_wrong_key_for_address() {
  !spend(wots(pk_b, sig_pay), 0, pay_tx())
}

test v5_rejects_sending_back_to_the_same_key() {
  and {
    wotsc.verify(pk_b, intent([ref_of(1)], reuse_outputs()), sig_reuse),
    !spend(
      wots(pk_b, sig_reuse),
      1,
      tx_with([vault_input(1, pk_b)], reuse_outputs()),
    ),
  }
}

test v5_rejects_v4_domain_signature() {
  // The same key and transaction, signed under v4's tag, is refused.
  !spend(wots(vault_vectors.pk_a, vault_vectors.sig_pay), 0, pay_tx())
}

test v5_wots_path_ignores_the_canary() {
  // A spend with the WOTS+C signature works whether or not the canary is shown or claimed.
  spend(
    wots(pk_a, sig_pay),
    0,
    Transaction { ..pay_tx(), reference_inputs: [], extra_signatories: [] },
  )
}

// Classic path.

test classic_pays_with_owner_and_canary() {
  spend(
    classic_data(),
    0,
    classic_tx(
      [vault_input(0, pk_a)],
      [canary_ref(canary_policy, "", 1)],
      [owner_key],
    ),
  )
}

test classic_can_send_back_to_the_same_address() {
  // The one-time key isn't used, so nothing stops funds staying at its address.
  let t =
    Transaction {
      ..classic_tx(
        [vault_input(0, pk_a)],
        [canary_ref(canary_policy, "", 1)],
        [owner_key],
      ),
      outputs: [vault_output(pk_a, 99_600_000)],
    }
  spend(classic_data(), 0, t)
}

test classic_covers_every_input_at_the_address() {
  let t =
    classic_tx(
      [vault_input(2, pk_c), vault_input(3, pk_c)],
      [canary_ref(canary_policy, "", 1)],
      [owner_key],
    )
  and {
    spend(classic_data(), 2, t),
    spend(classic_data(), 3, t),
    // A later input may also defer to a Classic first input.
    spend(as_data(#""), 3, t),
  }
}

test classic_reaches_the_bare_script_address() {
  let input =
    Input {
      output_reference: ref_of(0),
      output: Output {
        ..vault_output(pk_a, 100_000_000),
        address: from_script(vault_hash),
      },
    }
  spend(
    classic_data(),
    0,
    classic_tx([input], [canary_ref(canary_policy, "", 1)], [owner_key]),
  )
}

test classic_refused_without_canary() {
  !spend(
    classic_data(),
    0,
    classic_tx([vault_input(0, pk_a)], [], [owner_key]),
  )
}

test classic_refused_with_canary_as_spent_input_only() {
  // The canary has to be a reference input; holding it among the inputs doesn't count.
  !spend(
    classic_data(),
    0,
    classic_tx(
      [vault_input(0, pk_a), canary_ref(canary_policy, "", 1)],
      [],
      [owner_key],
    ),
  )
}

test classic_refused_without_owner() {
  and {
    !spend(
      classic_data(),
      0,
      classic_tx(
        [vault_input(0, pk_a)],
        [canary_ref(canary_policy, "", 1)],
        [],
      ),
    ),
    !spend(
      classic_data(),
      0,
      classic_tx(
        [vault_input(0, pk_a)],
        [canary_ref(canary_policy, "", 1)],
        [thief_key],
      ),
    ),
  }
}

test classic_refused_with_fake_canary() {
  and {
    // another policy
    !spend(
      classic_data(),
      0,
      classic_tx(
        [vault_input(0, pk_a)],
        [canary_ref(thief_key, "", 1)],
        [owner_key],
      ),
    ),
    // right policy, another name
    !spend(
      classic_data(),
      0,
      classic_tx(
        [vault_input(0, pk_a)],
        [canary_ref(canary_policy, "x", 1)],
        [owner_key],
      ),
    ),
    // a quantity the canary never has
    !spend(
      classic_data(),
      0,
      classic_tx(
        [vault_input(0, pk_a)],
        [canary_ref(canary_policy, "", 2)],
        [owner_key],
      ),
    ),
  }
}

test unknown_redeemer_shapes_fail() fail {
  spend(as_data(42), 0, pay_tx())
}

test other_constructor_fails() fail {
  spend(as_data(Some(1)), 0, pay_tx())
}
