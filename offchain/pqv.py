#!/usr/bin/env python3
"""pqv.py: off-chain helper for cardano-pq-vault v4 (github.com/cardanobikes/cardano-pq-vault).

Python 3.8+, standard library only. Works with cardano-cli transaction files.

  pqv.py init                    create keys/master.seed (32 random bytes, mode 600)
  pqv.py script BLUEPRINT OUT [TITLE]  the vault as a cardano-cli script file, from plutus.json
  pqv.py addr N [--mainnet]      vault address of key N (preprod by default)
  pqv.py pk N                    key N's WOTS+C public key, I || K (48 bytes, hex)
  pqv.py placeholder OUT         stand-in redeemer of the real size (2,128 bytes), for drafts
  pqv.py empty OUT               empty redeemer, for later inputs at the same vault address
  pqv.py classic OUT             v5's Classic redeemer (constructor 0): owner signs, canary shown
  pqv.py intent TX               the message a spend of TX signs, rebuilt from the tx file
  pqv.py sign N TX OUT           sign TX's intent with key N, write pk || sig as redeemer CBOR
  pqv.py verify N TX REDEEMER    check a redeemer against TX's intent and key N
  pqv.py selftest                check the encoder and signer against the repository's vectors

Keys live in ./keys, or in the folder named by $PQV_KEYS. Key N is derived from the master seed
and the counter N. A WOTS+C key must sign one message only: `sign` records each key's intent in
keys/used-N and refuses a different one. Asking again for the same intent returns the same
signature, which is what a resubmission needs. If a signed transaction never left this machine,
`sign N TX OUT --discard-unsubmitted` replaces the record.

The intent is blake2b_256("BIKES/pq-vault/v4" || serialiseData(input references) ||
serialiseData(outputs)), with inputs in the ledger's order and outputs as Plutus V3 TxInfo sees
them. The Plutus Data encoder is from cardanobikes/cardano-falcon-wallet (offchain/pdata.py).
Outputs carrying native tokens are refused rather than guessed at.

Sign only when the inputs are confirmed, and never chain unconfirmed spends: a pending spend can be
resubmitted by anyone under a different transaction id (other collateral, TTL or metadata), so a
spend signed against the expected id would die and burn its one-time key (README, rule 7).
"""
import hashlib, json, os, sys

# v4 by default. For v5 (validators/vault_v5.ak, applied to a canary policy and an owner), set
# PQV_DOMAIN=BIKES/pq-vault/v5 and PQV_VAULT_HASH to the applied script's hash.
DOMAIN = os.environ.get("PQV_DOMAIN", "BIKES/pq-vault/v4").encode()
VAULT_HASH = bytes.fromhex(os.environ.get("PQV_VAULT_HASH", "b80c5a08d415dcf8869491bfa27888a50b3dd299a5ba2c3877788ca5"))
S = 640                     # required digit sum of the message digest (aiken-wots-c v10)
REDEEMER_LEN = 48 + 2080    # pk || signature
KEYDIR = os.environ.get("PQV_KEYS", "keys")

# ---------------------------------------------------------------- WOTS+C (LM-OTS framing, RFC 8554)
D_PBLC, D_MESG, Q = b"\x80\x80", b"\x81\x81", b"\x00\x00\x00\x00"
NIBBLE_SUM = bytes((b >> 4) + (b & 15) for b in range(256))

def H(b):
    return hashlib.sha256(b).digest()

def digits(d):
    return [x for b in d for x in (b >> 4, b & 15)]

def chain(I, i, x, start, end):
    for j in range(start, end):
        x = H(I + Q + i.to_bytes(2, "big") + bytes([j]) + x)
    return x

def public_key(I, xs):
    ys = [chain(I, i, xs[i], 0, 15) for i in range(64)]
    return I + H(I + Q + D_PBLC + b"".join(ys))

def wots_sign(I, xs, msg):
    """Deterministic: the first counter whose digest digits sum to S (about 1.4M tries)."""
    pre = I + Q + D_MESG
    k = 0
    while True:
        C = k.to_bytes(32, "big")
        d = H(pre + C + msg)
        if sum(d.translate(NIBBLE_SUM)) == S:
            a = digits(d)
            return C + b"".join(chain(I, i, xs[i], 0, a[i]) for i in range(64))
        k += 1

def wots_verify(pk, msg, sig):
    if len(pk) != 48 or len(msg) != 32 or len(sig) != 2080:
        return False
    I, K = pk[:16], pk[16:]
    a = digits(H(I + Q + D_MESG + sig[:32] + msg))
    if sum(a) != S:
        return False
    ys = [chain(I, i, sig[32 + 32 * i:64 + 32 * i], a[i], 15) for i in range(64)]
    return H(I + Q + D_PBLC + b"".join(ys)) == K

# ---------------------------------------------------------------- Plutus Data, serialiseData encoding
class Constr:
    def __init__(self, tag, fields): self.tag, self.fields = tag, list(fields)
    def __eq__(self, o): return isinstance(o, Constr) and (self.tag, self.fields) == (o.tag, o.fields)

class Map:
    def __init__(self, pairs): self.pairs = list(pairs)
    def __eq__(self, o): return isinstance(o, Map) and self.pairs == o.pairs

def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError("too large")

def _bytes(b):
    if len(b) <= 64:
        return _head(2, len(b)) + b
    return b"\x5f" + b"".join(_head(2, len(b[i:i + 64])) + b[i:i + 64] for i in range(0, len(b), 64)) + b"\xff"

def _list(xs):
    return b"\x80" if not xs else b"\x9f" + b"".join(encode(x) for x in xs) + b"\xff"

def encode(d):
    if isinstance(d, Constr):
        t = d.tag
        if 0 <= t < 7: return _head(6, 121 + t) + _list(d.fields)
        if 7 <= t < 128: return _head(6, 1280 + t - 7) + _list(d.fields)
        return _head(6, 102) + b"\x82" + encode(t) + _list(d.fields)
    if isinstance(d, Map):
        return _head(5, len(d.pairs)) + b"".join(encode(k) + encode(v) for k, v in d.pairs)
    if isinstance(d, list):
        return _list(d)
    if isinstance(d, bool):
        raise TypeError("bool is not Data")
    if isinstance(d, int):
        if 0 <= d < 1 << 64: return _head(0, d)
        if -(1 << 64) <= d < 0: return _head(1, -1 - d)
        m = d if d >= 0 else -1 - d
        return _head(6, 2 if d >= 0 else 3) + _bytes(m.to_bytes((m.bit_length() + 7) // 8, "big"))
    if isinstance(d, (bytes, bytearray)):
        return _bytes(bytes(d))
    raise TypeError(type(d))

# ---------------------------------------------------------------- generic CBOR decoder (transactions)
class Tag:
    def __init__(self, tag, value): self.tag, self.value = tag, value

class CMap:
    def __init__(self, pairs): self.pairs = pairs
    def get(self, key, default=None):
        for k, v in self.pairs:
            if k == key:
                return v
        return default

def cbor_decode(b):
    v, i = _cdec(b, 0)
    if i != len(b):
        raise ValueError("trailing bytes after CBOR item")
    return v

def _cdec(b, i):
    major, ai = b[i] >> 5, b[i] & 31
    i += 1
    if ai < 24:
        n = ai
    elif ai <= 27:
        size = 1 << (ai - 24)
        n = int.from_bytes(b[i:i + size], "big")
        i += size
    elif ai == 31:
        n = None
    else:
        raise ValueError("malformed CBOR")
    if major == 0: return n, i
    if major == 1: return -1 - n, i
    if major in (2, 3):
        if n is None:
            parts = []
            while b[i] != 0xff:
                part, i = _cdec(b, i)
                parts.append(part)
            return (b"".join(parts) if major == 2 else "".join(parts)), i + 1
        raw = bytes(b[i:i + n])
        return (raw if major == 2 else raw.decode()), i + n
    if major == 4:
        xs = []
        while (b[i] != 0xff) if n is None else (len(xs) < n):
            x, i = _cdec(b, i)
            xs.append(x)
        return xs, (i + 1 if n is None else i)
    if major == 5:
        pairs = []
        while (b[i] != 0xff) if n is None else (len(pairs) < n):
            k, i = _cdec(b, i)
            v, i = _cdec(b, i)
            pairs.append((k, v))
        return CMap(pairs), (i + 1 if n is None else i)
    if major == 6:
        v, i = _cdec(b, i)
        return Tag(n, v), i
    if ai in (20, 21, 22):
        return {20: False, 21: True, 22: None}[ai], i
    raise ValueError("unsupported CBOR simple value")

def to_data(v):
    """A decoded CBOR item (an inline datum) as Plutus Data."""
    if isinstance(v, Tag):
        t = v.tag
        if 121 <= t <= 127: return Constr(t - 121, [to_data(x) for x in v.value])
        if 1280 <= t <= 1400: return Constr(t - 1280 + 7, [to_data(x) for x in v.value])
        if t == 102: return Constr(v.value[0], [to_data(x) for x in v.value[1]])
        if t == 2: return int.from_bytes(v.value, "big")
        if t == 3: return -1 - int.from_bytes(v.value, "big")
        raise ValueError("CBOR tag %d is not Plutus Data" % t)
    if isinstance(v, CMap): return Map([(to_data(a), to_data(b)) for a, b in v.pairs])
    if isinstance(v, list): return [to_data(x) for x in v]
    if isinstance(v, bool) or v is None or isinstance(v, str): raise ValueError("not Plutus Data")
    return v

# ---------------------------------------------------------------- ledger values as Plutus V3 TxInfo sees them
NONE, NO_DATUM = Constr(1, []), Constr(0, [])

def some(x):
    return Constr(0, [x])

def _nat(b, i):
    n = 0
    while True:
        x = b[i]
        i += 1
        n = (n << 7) | (x & 0x7f)
        if not x & 0x80:
            return n, i

def address_data(a):
    t = a[0] >> 4
    if t <= 3:          # base: bit 0 payment is a script, bit 1 stake is a script
        if len(a) != 57: raise ValueError("bad base address")
        return Constr(0, [Constr(t & 1, [a[1:29]]), some(Constr(0, [Constr((t >> 1) & 1, [a[29:57]])]))])
    if t in (4, 5):     # pointer
        slot, i = _nat(a, 29)
        txix, i = _nat(a, i)
        cert, i = _nat(a, i)
        return Constr(0, [Constr(t & 1, [a[1:29]]), some(Constr(1, [slot, txix, cert]))])
    if t in (6, 7):     # enterprise
        if len(a) != 29: raise ValueError("bad enterprise address")
        return Constr(0, [Constr(t & 1, [a[1:29]]), NONE])
    raise ValueError("Byron or reward address in an output: Plutus V3 scripts can't be run on it")

def value_data(v):
    coin, assets = (v, None) if isinstance(v, int) else (v[0], v[1])
    if assets is not None and assets.pairs:
        raise SystemExit("an output carries native tokens: not supported by this helper")
    return Map([(b"", Map([(b"", coin)]))])

def datum_data(d):
    if d is None: return NO_DATUM
    if d[0] == 0: return Constr(1, [d[1]])
    return Constr(2, [to_data(cbor_decode(d[1].value))])

def script_ref_data(s):
    if s is None: return NONE
    payload = s.value
    lang = cbor_decode(payload)[0]
    if lang == 0:       # native script: hash its own bytes, after the 2-element array head and the tag
        assert payload[:2] == b"\x82\x00"
        raw = payload[2:]
    else:
        raw = cbor_decode(payload)[1]
    return some(hashlib.blake2b(bytes([lang]) + raw, digest_size=28).digest())

def output_data(o):
    if isinstance(o, list):     # pre-Babbage shape: [address, value, datum hash?]
        return Constr(0, [address_data(o[0]), value_data(o[1]),
                          Constr(1, [o[2]]) if len(o) > 2 else NO_DATUM, NONE])
    return Constr(0, [address_data(o.get(0)), value_data(o.get(1)), datum_data(o.get(2)),
                      script_ref_data(o.get(3))])

def read_tx(path):
    env = json.load(open(path))
    tx = cbor_decode(bytes.fromhex(env["cborHex"]))
    body = tx[0] if isinstance(tx, list) else tx
    ins = body.get(0)
    ins = ins.value if isinstance(ins, Tag) else ins
    refs = sorted((bytes(t), ix) for t, ix in ins)   # the ledger's input order
    return refs, body.get(1)

def intent_of(refs, outs, domain=None):
    """The other cardanobikes wallets sign the same shape with their own domain tag."""
    ref_data = [Constr(0, [t, ix]) for t, ix in refs]
    return hashlib.blake2b((DOMAIN if domain is None else domain) + encode(ref_data)
                           + encode([output_data(o) for o in outs]), digest_size=32).digest()

# ---------------------------------------------------------------- addresses
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def _polymod(values):
    gen = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk

def bech32(hrp, data):
    acc = bits = 0
    d = []
    for x in data:
        acc, bits = (acc << 8) | x, bits + 8
        while bits >= 5:
            bits -= 5
            d.append((acc >> bits) & 31)
    if bits:
        d.append((acc << (5 - bits)) & 31)
    hx = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(hx + d + [0] * 6) ^ 1
    return hrp + "1" + "".join(CHARSET[x] for x in d + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])

def show_address(a):
    return bech32("addr" if a[0] & 15 else "addr_test", a)

def vault_address(pk, mainnet=False):
    return bytes([0x30 | (1 if mainnet else 0)]) + VAULT_HASH + hashlib.blake2b(pk, digest_size=28).digest()

# ---------------------------------------------------------------- keys
def master_seed():
    path = os.path.join(KEYDIR, "master.seed")
    if not os.path.exists(path):
        raise SystemExit("no %s: run `pqv.py init` first" % path)
    m = open(path, "rb").read()
    if len(m) != 32:
        raise SystemExit("%s must hold 32 bytes" % path)
    return m

def secret_key(n):
    seed = H(master_seed() + b"BIKES/pq-vault/key" + n.to_bytes(4, "big"))
    return H(seed + b"I")[:16], [H(seed + bytes([i])) for i in range(64)]

def describe(refs, outs):
    lines = ["inputs (ledger order):"] + ["  %s#%d" % (t.hex(), ix) for t, ix in refs] + ["outputs:"]
    for o in outs:
        a = o[0] if isinstance(o, list) else o.get(0)
        v = o[1] if isinstance(o, list) else o.get(1)
        coin = v if isinstance(v, int) else v[0]
        extra = ""
        if isinstance(o, list):
            extra += " +datum hash" if len(o) > 2 else ""
        else:
            d = o.get(2)
            extra += "" if d is None else (" +datum hash" if d[0] == 0 else " +inline datum")
            extra += " +script" if o.get(3) is not None else ""
        lines.append("  %s  %d lovelace%s" % (show_address(a), coin, extra))
    return "\n".join(lines)

def write_redeemer(path, raw):
    open(path, "wb").write(encode(raw))

def read_redeemer(path):
    blob = open(path, "rb").read()
    v = cbor_decode(blob)
    if not isinstance(v, bytes):
        raise SystemExit("%s is not a byte-string redeemer" % path)
    return v

# ---------------------------------------------------------------- commands
def cmd_init():
    os.makedirs(KEYDIR, mode=0o700, exist_ok=True)
    path = os.path.join(KEYDIR, "master.seed")
    if os.path.exists(path):
        raise SystemExit("%s exists; not overwriting it" % path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, os.urandom(32))
    os.close(fd)
    print("wrote", path)

def cmd_sign(n, txpath, out, discard):
    refs, outs = read_tx(txpath)
    msg = intent_of(refs, outs)
    I, xs = secret_key(n)
    pk = public_key(I, xs)
    own = address_data(vault_address(pk))
    if any(address_data(o[0] if isinstance(o, list) else o.get(0)) == own for o in outs):
        raise SystemExit("an output goes back to key %d's own address: the vault refuses that" % n)
    used = os.path.join(KEYDIR, "used-%d" % n)
    if os.path.exists(used):
        prev = open(used).read().split()[0]
        if prev != msg.hex():
            if not discard:
                raise SystemExit(
                    "key %d already signed a different intent (%s).\n"
                    "A second signature would let anyone forge with this key. If the transaction\n"
                    "you signed never left this machine, rerun with --discard-unsubmitted." % (n, prev))
            with open(used + ".discarded", "a") as f:
                f.write(prev + "\n")
    with open(used, "w") as f:      # recorded before the signature exists
        f.write(msg.hex() + "\n")
    sig = wots_sign(I, xs, msg)
    assert wots_verify(pk, msg, sig)
    write_redeemer(out, pk + sig)
    print(describe(refs, outs), file=sys.stderr)
    print("key %d signed intent %s -> %s" % (n, msg.hex(), out), file=sys.stderr)

def cmd_script(blueprint, out, title=None):
    """Write the vault's spend validator from an Aiken blueprint as a cardano-cli script file
    (v4's, or the validator named `title`, e.g. vault_v5.vault_v5.spend once applied)."""
    v = next(v for v in json.load(open(blueprint))["validators"]
             if (v["title"] == title if title else v["title"].endswith(".spend")))
    cc = bytes.fromhex(v["compiledCode"])
    h = hashlib.blake2b(b"\x03" + cc, digest_size=28).digest()
    if h != VAULT_HASH:
        print("warning: this script's hash %s isn't the one pqv.py builds addresses for (%s)"
              % (h.hex(), VAULT_HASH.hex()), file=sys.stderr)
    json.dump({"type": "PlutusScriptV3", "description": "cardano-pq-vault " + v["title"],
               "cborHex": (_head(2, len(cc)) + cc).hex()}, open(out, "w"), indent=4)
    print("wrote %s: %d bytes, hash %s" % (out, len(cc), h.hex()))

def cmd_verify(n, txpath, rpath):
    refs, outs = read_tx(txpath)
    msg = intent_of(refs, outs)
    r = read_redeemer(rpath)
    pk = public_key(*secret_key(n))
    ok = len(r) == REDEEMER_LEN and r[:48] == pk and wots_verify(pk, msg, r[48:])
    print("OK" if ok else "BAD", msg.hex())
    sys.exit(0 if ok else 1)

def selftest():
    """Repo test vectors (cardano-pq-vault v4, lib/vault_vectors.ak): key a, the `pay` intent
    traced by `aiken check -m show_intents`, and the signature hash."""
    def test_key(label):
        seed = hashlib.sha256(b"pq-vault test key " + label).digest()
        return hashlib.sha256(seed + b"I").digest()[:16], [hashlib.sha256(seed + bytes([i])).digest() for i in range(64)]
    ka, kn = test_key(b"a"), test_key(b"a_next")
    pk_a, pk_next = public_key(*ka), public_key(*kn)
    assert pk_a.hex() == ("568f92d8d922b5ae1e09e728832b067676c6cdcefb907ddc399cd3a3"
                          "96e21ee6042b154517edee8f562815b4a3783664"), "key derivation"
    # the `pay` test as a ledger transaction body: one input, a payment to an enterprise key
    # address and the rest to the next key's vault address (test vault hash bb..)
    def cb(x):
        if isinstance(x, int): return _head(0, x)
        if isinstance(x, bytes): return _head(2, len(x)) + x
        if isinstance(x, list): return _head(4, len(x)) + b"".join(cb(y) for y in x)
        if isinstance(x, dict): return _head(5, len(x)) + b"".join(cb(k) + cb(v) for k, v in x.items())
        if isinstance(x, Tag): return _head(6, x.tag) + cb(x.value)
    test_vault = b"\xbb" * 28
    payee = bytes([0x60]) + b"\xcc" * 28
    nxt = bytes([0x30]) + test_vault + hashlib.blake2b(pk_next, digest_size=28).digest()
    body = {0: Tag(258, [[b"\xaa" * 32, 0]]), 1: [{0: payee, 1: 5_000_000}, [nxt, 94_600_000]], 2: 400_000}
    refs = sorted((bytes(t), ix) for t, ix in cbor_decode(cb(body)).get(0).value)
    msg = intent_of(refs, cbor_decode(cb(body)).get(1))
    assert msg.hex() == "29215cf8157e435983a3c631370016ed394a8d4e8c2e706e0476d5d7c56c6950", "intent"
    sig = wots_sign(*ka, msg)
    assert hashlib.sha256(sig).hexdigest() == "a8d4b4f1380e8802b3f8802a15ccaa9999ee26408aed4ad98b8e3f9c40b5b2b4", "signature"
    assert wots_verify(pk_a, msg, sig) and not wots_verify(pk_a, bytes(32), sig)
    print("selftest OK: key derivation, intent from a ledger tx body, signature all match the repo vectors")

def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return
    cmd, args = argv[0], argv[1:]
    mainnet = "--mainnet" in args
    discard = "--discard-unsubmitted" in args
    args = [a for a in args if not a.startswith("--")]
    if cmd == "init":
        cmd_init()
    elif cmd == "script":
        cmd_script(args[0], args[1], args[2] if len(args) > 2 else None)
    elif cmd == "addr":
        print(show_address(vault_address(public_key(*secret_key(int(args[0]))), mainnet)))
    elif cmd == "pk":
        print(public_key(*secret_key(int(args[0]))).hex())
    elif cmd == "placeholder":
        write_redeemer(args[0], bytes(REDEEMER_LEN))
    elif cmd == "empty":
        write_redeemer(args[0], b"")
    elif cmd == "classic":
        open(args[0], "wb").write(bytes.fromhex("d87980"))
    elif cmd == "intent":
        refs, outs = read_tx(args[0])
        print(describe(refs, outs), file=sys.stderr)
        print(intent_of(refs, outs).hex())
    elif cmd == "sign":
        cmd_sign(int(args[0]), args[1], args[2], discard)
    elif cmd == "verify":
        cmd_verify(int(args[0]), args[1], args[2])
    elif cmd == "selftest":
        selftest()
    else:
        raise SystemExit("unknown command %r; see pqv.py --help" % cmd)

if __name__ == "__main__":
    main(sys.argv[1:])
