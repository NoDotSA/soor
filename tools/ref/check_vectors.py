# Independent check of testvectors/v1.json: pure Python, no Rust crates.
#   python tools/ref/check_vectors.py [testvectors/v1.json]
# CDC: FastCDC 2020 ("rolling two bytes each time", normalized chunking level 1),
# GEAR/MASKS data tables only, gear seeded by XOR (seed, and seed<<1 for the
# left-shifted table). BLAKE3 + sealing from soor_ref.py.
import json, math, os, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from soor_ref import blake3, blake3_keyed, blake3_derive_key, seal_chunk
from gear_tables import GEAR, MASKS

U64 = (1 << 64) - 1
MIN, AVG, MAX = 262144, 1048576, 4194304
FIXED = 1048576
MIB = 1 << 20


def splitmix64(n):
    st, out = 0, bytearray()
    while len(out) < n:
        st = (st + 0x9E3779B97F4A7C15) & U64
        z = st
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & U64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & U64
        out += ((z ^ (z >> 31)) & U64).to_bytes(8, "little")
    return bytes(out[:n])


def cdc_cuts(data, seed, mn=MIN, avg=AVG, mx=MAX, level=1):
    bits = round(math.log2(avg))
    mask_s, mask_l = MASKS[bits + level], MASKS[bits - level]
    mask_s_ls, mask_l_ls = (mask_s << 1) & U64, (mask_l << 1) & U64
    gear = [g ^ seed for g in GEAR] if seed else GEAR
    gear_ls = [((g << 1) & U64) ^ ((seed << 1) & U64) for g in GEAR] if seed else [
        (g << 1) & U64 for g in GEAR]

    def cut(start, remaining):
        # returns chunk length starting at `start`
        if remaining <= mn:
            return remaining
        center = avg
        if remaining > mx:
            remaining = mx
        elif remaining < center:
            center = remaining
        h, i = 0, mn // 2
        for limit, m, m_ls in ((center // 2, mask_s, mask_s_ls), (remaining // 2, mask_l, mask_l_ls)):
            while i < limit:
                a = start + 2 * i
                h = ((h << 2) + gear_ls[data[a]]) & U64
                if h & m_ls == 0:
                    return 2 * i
                h = (h + gear[data[a + 1]]) & U64
                if h & m == 0:
                    return 2 * i + 1
                i += 1
        return remaining

    cuts, off = [], 0
    while off < len(data):
        n = cut(off, len(data) - off)
        cuts.append([off, n])
        off += n
    return cuts


def fixed_cuts(n):
    return [[o, min(FIXED, n - o)] for o in range(0, n, FIXED)]


fails = 0


def check(name, got, want):
    global fails
    ok = got == want
    fails += not ok
    print(("ok   " if ok else "FAIL ") + name)
    if not ok:
        print("   got ", str(got)[:300], "\n   want", str(want)[:300])


path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "..", "testvectors", "v1.json")
v = json.load(open(path))
master = bytes.fromhex(v["master_key"])
id_key = blake3_derive_key("soor v1 chunk-id", master)
enc_key = blake3_derive_key("soor v1 chunk-enc", master)
seed = int.from_bytes(blake3_derive_key("soor v1 cdc-seed", master)[:8], "little") or 1
ids = lambda d, cuts: [blake3_keyed(id_key, d[o:o + n]).hex() for o, n in cuts]
t0 = time.time()

check("keys.id_key", id_key.hex(), v["keys"]["id_key"])
check("keys.enc_key", enc_key.hex(), v["keys"]["enc_key"])
check("keys.cdc_seed", "0x%016x" % seed, v["keys"]["cdc_seed"])

seal_inputs = {"empty": b"", "abc": b"abc", "zeros_1MiB": bytes(MIB),
               "pattern251_1MiB": bytes(i % 251 for i in range(MIB))}
for s in v["seal"]:
    cid, ck, nonce, framed, sh = seal_chunk(master, seal_inputs[s["name"]])
    got = {"name": s["name"], "chunk_id": cid.hex(), "chunk_key": ck.hex(), "nonce": nonce.hex(),
           "framed_len": len(framed), "storage_hash": sh.hex()}
    if "framed" in s:
        got["framed"] = framed.hex()
    check("seal." + s["name"], got, s)

r8 = splitmix64(8 * MIB)
check("generator.first16", r8[:16].hex(), "afcd1d7b39a820e2f465b9a16a9e786e")

c = v["cdc"]
check("cdc.unseeded", cdc_cuts(r8, 0), c["unseeded"])
seeded = cdc_cuts(r8, seed)
check("cdc.seeded", seeded, c["seeded"])
check("cdc.seeded_chunk_ids", ids(r8, seeded), c["seeded_chunk_ids"])
shifted = b"\xff" * 10 + r8
shift = cdc_cuts(shifted, seed)
check("cdc.shift", shift, c["shift"])
check("cdc.shift_chunk_ids", ids(shifted, shift), c["shift_chunk_ids"])
differ = len(set(c["shift_chunk_ids"]) - set(c["seeded_chunk_ids"]))
check("cdc.shift differs <= 3 (%d)" % differ, differ <= 3, True)
edge = {"empty": b"", "one_byte_r8": r8[:1], "min_size_r8": r8[:MIN], "max_size_zeros": bytes(MAX)}
for k, d in edge.items():
    check("cdc.edge." + k, cdc_cuts(d, seed), c["edge"][k])

fixed_in = splitmix64(8 * MIB + 123)
fc = fixed_cuts(len(fixed_in))
check("fixed.cuts", fc, v["fixed"]["cuts"])
check("fixed.chunk_ids", ids(fixed_in, fc), v["fixed"]["chunk_ids"])

cy, cn = v["compression"]["yes"], v["compression"]["no"]
check("compression.yes.flag", cy["flag"], 1)
check("compression.yes.chunk_id", blake3_keyed(id_key, bytes(MIB)).hex(), cy["chunk_id"])
cid, _, _, framed, sh = seal_chunk(master, r8[:MIB])  # flag 0 => identical to plain sealing
check("compression.no", [0, cid.hex(), len(framed), sh.hex()],
      [cn["flag"], cn["chunk_id"], cn["framed_len"], cn["storage_hash"]])
rule = lambda p, c: p > 0 and c * 100 <= p * 97
check("compression.boundary", [[p, q, rule(p, q)] for p, q, _ in v["compression"]["boundary"]],
      v["compression"]["boundary"])

print("\n%s, %d failure(s), %.0fs" % ("PASS" if not fails else "FAIL", fails, time.time() - t0))
sys.exit(1 if fails else 0)
