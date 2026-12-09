//// Shared pieces of the post-quantum vault: each key's address and the message a spend must sign.

use aiken/cbor
use aiken/crypto.{blake2b_224, blake2b_256}
use aiken/primitive/bytearray
use cardano/address.{Address, from_script, with_delegation_script}
use cardano/transaction.{Output, OutputReference}

/// Domain tag, so a vault signature can't be reused as a signature for anything else.
pub const domain = "cardanochest/pq-vault/v2"

/// The vault address for one WOTS+C public key (48 bytes, I || K): the vault script as payment
/// credential and blake2b_224(pk) in the stake credential. The key lives in the address, so a
/// deposit needs no datum and any wallet can send to it. The stake part is a hash, not a real
/// script, so funds at a vault address can't be delegated.
pub fn vault_address(vault_hash: ByteArray, pk: ByteArray) -> Address {
  with_delegation_script(from_script(vault_hash), blake2b_224(pk))
}

/// The message a spend signs: every input the transaction spends and every output it creates.
/// Input references are unique and consumed once, so a signature can't be replayed, and binding
/// the outputs means nobody can redirect the funds. Several UTxOs under one key are swept with a
/// single signature, since each of their validators sees the same message.
/// It can't be the transaction id: the body commits to the redeemer through script_data_hash,
/// and the redeemer carries the signature.
pub fn intent(inputs: List<OutputReference>, outputs: List<Output>) -> ByteArray {
  blake2b_256(
    bytearray.concat(
      domain,
      bytearray.concat(cbor.serialise(inputs), cbor.serialise(outputs)),
    ),
  )
}
