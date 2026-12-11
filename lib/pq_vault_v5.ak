//// v5 of the vault is v4 with the domain tag BIKES/pq-vault/v5 and a canary-gated Ed25519 path
//// (see validators/vault_v5.ak). Addresses are built the same way as v4's.

use aiken/cbor
use aiken/crypto.{blake2b_256}
use aiken/primitive/bytearray
use cardano/transaction.{Output, OutputReference}

/// Domain tag of v5 signatures, so a v4 signature (or any other wallet's) can't be replayed here.
pub const domain = "BIKES/pq-vault/v5"

/// The message the WOTS+C path signs, as in v4 but under the v5 tag: every input reference the
/// transaction spends and every output it creates.
pub fn intent(inputs: List<OutputReference>, outputs: List<Output>) -> ByteArray {
  blake2b_256(
    bytearray.concat(
      domain,
      bytearray.concat(cbor.serialise(inputs), cbor.serialise(outputs)),
    ),
  )
}
