//// Shared pieces of the post-quantum vault: the datum and the message a spend must sign.

use aiken/cbor
use aiken/crypto.{blake2b_256}
use aiken/primitive/bytearray
use cardano/transaction.{Output, OutputReference}

/// Locks a UTxO to one WOTS+C public key (48 bytes: I || K). Each key signs exactly once.
pub type VaultDatum {
  pk: ByteArray,
}

/// Domain tag, so a vault signature can't be reused as a signature for anything else.
pub const domain = "cardanochest/pq-vault/v1"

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
