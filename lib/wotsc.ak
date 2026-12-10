//// WOTS+C verifier from github.com/cardanobikes/aiken-wots-c (v10), generated for S = 640.
//// LM-OTS framing, SHA-256, w = 16, 64 chains, no checksum: the 64 digits of the message digest must sum to S.
//// Digits are tested with byte comparisons on suffixes of d and d << 4, and hash steps are unrolled
//// with constant step bytes, sharing tails across a dispatch tree weighted for S.

use aiken/builtin.{
  and_bytearray, append_bytearray, cons_bytearray, count_set_bits, length_of_bytearray,
  less_than_equals_bytearray, sha2_256, shift_bytearray, slice_bytearray,
}

fn chain(pfx: ByteArray, dg: ByteArray, x: ByteArray) -> ByteArray {
  if less_than_equals_bytearray(#"c0", dg) {
 if less_than_equals_bytearray(#"e0", dg) {
 if less_than_equals_bytearray(#"f0", dg) {
 x
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"0e", x)))
 }
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"0e", sha2_256(append_bytearray(pfx, append_bytearray(#"0d", if less_than_equals_bytearray(#"d0", dg) {
 x
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"0c", x)))
 }))))))
 }
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"0e", sha2_256(append_bytearray(pfx, append_bytearray(#"0d", sha2_256(append_bytearray(pfx, append_bytearray(#"0c", sha2_256(append_bytearray(pfx, append_bytearray(#"0b", if less_than_equals_bytearray(#"80", dg) {
 if less_than_equals_bytearray(#"a0", dg) {
 if less_than_equals_bytearray(#"b0", dg) {
 x
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"0a", x)))
 }
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"0a", sha2_256(append_bytearray(pfx, append_bytearray(#"09", if less_than_equals_bytearray(#"90", dg) {
 x
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"08", x)))
 }))))))
 }
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"0a", sha2_256(append_bytearray(pfx, append_bytearray(#"09", sha2_256(append_bytearray(pfx, append_bytearray(#"08", sha2_256(append_bytearray(pfx, append_bytearray(#"07", if less_than_equals_bytearray(#"50", dg) {
 if less_than_equals_bytearray(#"70", dg) {
 x
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"06", if less_than_equals_bytearray(#"60", dg) {
 x
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"05", x)))
 })))
 }
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"06", sha2_256(append_bytearray(pfx, append_bytearray(#"05", sha2_256(append_bytearray(pfx, append_bytearray(#"04", if less_than_equals_bytearray(#"30", dg) {
 if less_than_equals_bytearray(#"40", dg) {
 x
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"03", x)))
 }
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"03", sha2_256(append_bytearray(pfx, append_bytearray(#"02", if less_than_equals_bytearray(#"20", dg) {
 x
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"01", if less_than_equals_bytearray(#"10", dg) {
 x
 } else {
 sha2_256(append_bytearray(pfx, append_bytearray(#"00", x)))
 })))
 }))))))
 })))))))))
 }))))))))))))
 }))))))))))))
 }
}

fn all_chains(pre0: ByteArray, dh: ByteArray, dl: ByteArray, xs: ByteArray, i: Int) -> ByteArray {
  if i == 64 {
    #""
  } else {
    let y0 = chain(append_bytearray(pre0, cons_bytearray(i, #"")), dh, slice_bytearray(0, 32, xs))
    let y1 = chain(append_bytearray(pre0, cons_bytearray(i + 1, #"")), dl, slice_bytearray(32, 32, xs))
    append_bytearray(
      y0,
      append_bytearray(
        y1,
        all_chains(pre0, slice_bytearray(1, 32, dh), slice_bytearray(1, 32, dl), slice_bytearray(64, 2048, xs), i + 2),
      ),
    )
  }
}

/// WOTS+C check of `sig` over the 32-byte message `msg` under the 48-byte key `pk` (= I || K).
pub fn verify(pk: ByteArray, msg: ByteArray, sig: ByteArray) -> Bool {
  let txid = msg
  if length_of_bytearray(pk) == 48 && length_of_bytearray(txid) == 32 && length_of_bytearray(sig) == 2080 {
    let pre = append_bytearray(slice_bytearray(0, 16, pk), #"00000000")
    let d =
      sha2_256(append_bytearray(pre, append_bytearray(#"8181", append_bytearray(slice_bytearray(0, 32, sig), txid))))
    let s =
      count_set_bits(and_bytearray(False, d, #"1111111111111111111111111111111111111111111111111111111111111111")) + 2 * count_set_bits(
        and_bytearray(False, d, #"2222222222222222222222222222222222222222222222222222222222222222"),
      ) + 4 * count_set_bits(and_bytearray(False, d, #"4444444444444444444444444444444444444444444444444444444444444444")) + 8 * count_set_bits(
        and_bytearray(False, d, #"8888888888888888888888888888888888888888888888888888888888888888"),
      )
    if s == 640 {
      let ys = all_chains(append_bytearray(pre, #"00"), d, shift_bytearray(d, 4), slice_bytearray(32, 2048, sig), 0)
      sha2_256(append_bytearray(pre, append_bytearray(#"8080", ys))) == slice_bytearray(16, 32, pk)
    } else {
      False
    }
  } else {
    False
  }
}
