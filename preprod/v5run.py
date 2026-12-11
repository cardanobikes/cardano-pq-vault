#!/usr/bin/env python3
"""Vault v5 on Cardano preprod: the WOTS+C path plus the canary-gated Ed25519 (Classic) path.

cardano-pq-vault's vault_v5, applied to the BIKES quantum canary v2's token policy (742cfbac...,
the real canary, unclaimed) and an owner key hash (the funding key in ~/preprod/pqv).

  v5run.py setup      publish the script as a reference script; deposit 100 tADA to key 1's
                          address and 100 tADA to key 2's (no datum)
  v5run.py classic    key 1's deposit on the Classic path: owner signs, canary as reference
                          input; 10 tADA out, change back to the same address (allowed on Classic)
  v5run.py refusals   Classic on that change without the canary, and without the owner
                          (plus a control with both, which must build)
  v5run.py wots       key 2's deposit on the WOTS+C path, everything out to the funding address
"""
import json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
MAGIC = ["--testnet-magic", "1"]
FUND = os.path.expanduser("~/preprod/pqv/payment")
FUND_ADDR = open(FUND + ".addr").read().strip()
SCRIPT = os.path.join(HERE, "vault5.plutus")
STATE = os.path.join(HERE, "vault5-state.json")
W = lambda n: os.path.join(HERE, "work", n)
COLLATERAL = "4384f0964c10f27198df220b88ebe0cec34f0d17a5ce65c3babc600c823bbf43#0"
CANARY = "1b057c2797508ae6794f9b7b1924f09b79d0c96694f4cabbc09ef185bacfb46c#0"
OWNER = "d2c23449bd554abfdbac85147a8538894c18b19ca2bbbeb2c5ccda9a"
HASH = "0784a0b5c3521021b05e37f5aa1f61a8db7a5d0650c3238fb5f7bc27"
ENV = dict(os.environ, PQV_KEYS=os.path.join(HERE, "keys5"), PQV_DOMAIN="BIKES/pq-vault/v5",
           PQV_VAULT_HASH=HASH, CARDANO_NODE_SOCKET_PATH=os.path.expanduser("~/preprod/node.socket"))
SIG_EX = (460_000_000, 1_150_000)

def run(args, ok=(0,)):
    r = subprocess.run(args, capture_output=True, text=True, env=ENV)
    if r.returncode not in ok:
        sys.exit("%s failed:\n%s" % (" ".join(args[:4]), r.stderr[-3000:]))
    return r
def cli(*a, ok=(0,)): return run(["cardano-cli", "conway", *a], ok)
def pqv(*a): return run([sys.executable, os.path.join(HERE, "pqv.py"), *a]).stdout.strip()
def load(): return json.load(open(STATE)) if os.path.exists(STATE) else {}
def save(s): json.dump(s, open(STATE, "w"), indent=1)
def txid(tx): return json.loads(cli("transaction", "txid", "--tx-file", tx).stdout)["txhash"]
def tip(): return json.loads(cli("query", "tip", *MAGIC).stdout)["slot"]
def size(tx): return len(json.load(open(tx))["cborHex"]) // 2

def fund_utxo(min_lovelace):
    u = json.loads(cli("query", "utxo", *MAGIC, "--address", FUND_ADDR, "--output-json").stdout)
    plain = [(k, v["value"]["lovelace"]) for k, v in u.items()
             if len(v["value"]) == 1 and not v.get("referenceScript") and k != COLLATERAL]
    k, val = max(plain, key=lambda kv: kv[1]); assert val >= min_lovelace; return k

def sign_submit(raw, name):
    signed = W(name + ".signed")
    cli("transaction", "sign", "--tx-file", raw, "--signing-key-file", FUND + ".skey", *MAGIC, "--out-file", signed)
    cli("transaction", "submit", "--tx-file", signed, *MAGIC)
    t = txid(signed); print(name, t); return t

def cost(tx):
    r = run(["cardano-cli", "conway", "transaction", "calculate-plutus-script-cost", "online", *MAGIC, "--tx-file", tx], ok=(0, 1))
    return r.returncode, r.stdout, r.stderr

def setup():
    s = load(); assert "setup" not in s
    os.makedirs(W(""), exist_ok=True)
    if not os.path.exists(os.path.join(ENV["PQV_KEYS"], "master.seed")): pqv("init")
    a1, a2 = pqv("addr", "1"), pqv("addr", "2")
    h = run(["cardano-cli", "hash", "script", "--script-file", SCRIPT]).stdout.strip(); assert h == HASH, h
    raw = W("v5-setup.raw")
    cli("transaction", "build", *MAGIC, "--tx-in", fund_utxo(260_000_000),
        "--tx-out", f"{FUND_ADDR}+25000000", "--tx-out-reference-script-file", SCRIPT,
        "--tx-out", f"{a1}+100000000", "--tx-out", f"{a2}+100000000",
        "--change-address", FUND_ADDR, "--out-file", raw)
    t = sign_submit(raw, "v5-setup")
    save(dict(script=h, a1=a1, a2=a2, ref=f"{t}#0", d1=f"{t}#1", d2=f"{t}#2", setup=dict(txid=t)))

def classic_tx(name, utxo, change, with_canary=True, with_owner=True):
    s = load(); red = W("v5-classic.cbor"); pqv("classic", red); raw = W(name + ".raw")
    args = ["transaction", "build", *MAGIC, "--tx-in", utxo, "--spending-tx-in-reference", s["ref"],
            "--spending-plutus-script-v3", "--spending-reference-tx-in-redeemer-cbor-file", red,
            "--tx-out", f"{FUND_ADDR}+10000000", "--tx-in-collateral", COLLATERAL,
            "--change-address", change, "--invalid-hereafter", str(tip() + 7200), "--out-file", raw]
    if with_canary: args += ["--read-only-tx-in-reference", CANARY]
    if with_owner: args += ["--required-signer-hash", OWNER]
    return run(["cardano-cli", "conway", *args], ok=(0, 1)), raw

def classic():
    s = load(); assert "classic" not in s
    r, raw = classic_tx("v5-classic", s["d1"], s["a1"]); assert r.returncode == 0, r.stderr[-2000:]
    code, out, err = cost(raw); assert code == 0, err[-2000:]
    t = sign_submit(raw, "v5-classic")
    s["classic"] = dict(txid=t, costs=json.loads(out), size=size(raw)); s["change"] = f"{t}#1"; save(s)

def refusals():
    s = load(); res = {}
    for n, kw in [("control-both", {}), ("no-canary", dict(with_canary=False)), ("no-owner", dict(with_owner=False))]:
        r, _ = classic_tx("v5-refuse-" + n, s["change"], s["a1"], **kw)
        e = re.sub(r"\s+", " ", r.stderr); i = e.find("CallStack")
        res[n] = dict(built=r.returncode == 0, error=e[:i if i > 0 else 600][:600])
        print(n, "built" if r.returncode == 0 else "refused", res[n]["error"][:160])
    s["refusals"] = res; s["refusals_input"] = s["change"]; save(s)

def wots():
    s = load(); assert "wots" not in s
    rss = len(bytes.fromhex(json.load(open(SCRIPT))["cborHex"])) - 3  # 3-byte CBOR head (1,970 bytes)
    val = json.loads(cli("query", "utxo", *MAGIC, "--tx-in", s["d2"], "--output-json").stdout)[s["d2"]]["value"]["lovelace"]
    pp = W("pparams.json"); cli("query", "protocol-parameters", *MAGIC, "--out-file", pp)
    def build(out, red, fee):
        cli("transaction", "build-raw", "--tx-in", s["d2"], "--spending-tx-in-reference", s["ref"],
            "--spending-plutus-script-v3", "--spending-reference-tx-in-redeemer-cbor-file", red,
            "--spending-reference-tx-in-execution-units", "(%d,%d)" % SIG_EX,
            "--tx-in-collateral", COLLATERAL, "--tx-out", f"{FUND_ADDR}+{val - fee}",
            "--fee", str(fee), "--protocol-params-file", pp, "--out-file", out)
    draft, red0 = W("v5-wots.draft"), W("v5-placeholder.cbor"); pqv("placeholder", red0)
    build(draft, red0, 400_000)
    fee = json.loads(cli("transaction", "calculate-min-fee", "--tx-body-file", draft, "--protocol-params-file", pp,
                         "--witness-count", "1", "--reference-script-size", str(rss)).stdout)["fee"] + 1000
    build(draft, red0, fee)
    red = W("v5-wots.cbor"); pqv("sign", "2", draft, red)
    raw = W("v5-wots.raw"); build(raw, red, fee)
    assert pqv("verify", "2", raw, red).startswith("OK")
    signed = W("v5-wots.signed")
    cli("transaction", "sign", "--tx-body-file", raw, "--signing-key-file", FUND + ".skey", *MAGIC, "--out-file", signed)
    code, out, err = cost(signed); assert code == 0, err[-2000:]
    cli("transaction", "submit", "--tx-file", signed, *MAGIC)
    t = txid(signed); print("v5-wots", t)
    s["wots"] = dict(txid=t, fee=fee, costs=json.loads(out), size=size(signed), intent=open(os.path.join(ENV["PQV_KEYS"], "used-2")).read().split()[0]); save(s)

if __name__ == "__main__":
    dict(setup=setup, classic=classic, refusals=refusals, wots=wots)[sys.argv[1]]()
