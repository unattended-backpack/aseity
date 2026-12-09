"""Where a settlement's gas goes: the counts of one root's verification (`portgen committed` writes
`<name>.counts.json`), priced at the measured cost of each primitive as the contracts have it.

python3 -I scripts/settle_breakdown.py artifacts/settle/first.counts.factored.json [measured_total_gas] [calldata_bytes]

The contracts hold the Keccak reduction's weights in factored form, as the vendored verifier does with its feature
`factored`: `<name>.counts.factored.json` is the count of what they compute, `<name>.counts.json` the plain
verifier's (`cargo build --release -p portgen --features verifier/factored`, then `portgen committed`).

The unit prices are measured (reth receipts for the E product; `forge test`, one operation between two readings
of the gas, for the K product, E times K and the two squares, which are a spread and a reduction and no product)
or the gas schedule's (a transcript step is one `KECCAK256` of at most 100 bytes: 30 gas and 6 a word); the products of
counts and prices are derived. What is left of a measured total is everything the primitives are not: loops,
memory, the state decoded and encoded each transaction, storage.

Until 2026-12-08 the transcript was a duplex over Keccak-f, computed in bytecode at 268,548 gas a permutation
(reth receipts): pass `duplex` as a last argument to price a count that way, for the comparison. The E product and
E times K were Karatsuba over three limb products until the same day, at 1,925 and 1,344 gas: pass `karatsuba`
to price them so. The packed product's two prices are `test_GasOfTheFieldRoutines`'s (1,610 and 962). The K
product's and the squares' are the earlier readings, of routines that did not change; that test reads them at
1,124, 584 and 341, and the first of those would leave a measured total less than nothing for everything else. A
price read off one call moves with the code around it, so this split is a guide. The measured split, by stage and
from receipts, is `scripts/settle_stages.py`'s.
"""
import json
import sys

flags = {a for a in sys.argv[1:] if a in ("duplex", "karatsuba")}
EE, KK, EK, ESQ, KSQ = (1925, 715, 1344, 494, 326) if "karatsuba" in flags else (1610, 715, 962, 494, 326)
PERM = 268_548 if "duplex" in flags else 30 + 6 * 4
args = [a for a in sys.argv[1:] if a not in flags]
data = json.load(open(args[0]))
measured = int(args[1]) if len(args) > 1 else None
calldata = int(args[2]) if len(args) > 2 else None


def price(c):
    field = EE * (c["ee_mul"] + c["scaled_mul"]) + ESQ * c["e_square"] + EK * c["ek_mul"] + KK * c["kk_mul"] + KSQ * c["k_square"]
    sponge = PERM * c["sponge_perms"]
    hashing = 30 * c["hash_calls"] + 6 * -(-c["hash_bytes"] // 32)
    return field, sponge, hashing


total = {key: sum(stage[key] for stage in data["stages"]) for key in data["stages"][0] if key != "stage"}
field, sponge, hashing = price(total)
print(f"proof {data['proof_bytes']:,} bytes")
print(
    f"counts: {total['sponge_perms']:,} transcript steps, {total['ee_mul'] + total['scaled_mul']:,} E products, "
    f"{total['ek_mul']:,} E times K, {total['kk_mul']:,} K products, {total['e_square']:,} E squares, {total['k_square']:,} K squares, "
    f"{total['hash_calls']:,} native hashes over {total['hash_bytes']:,} bytes"
)
print(f"transcript steps:             {sponge / 1e6:7.2f}M gas")
print(f"field products and squares:   {field / 1e6:7.1f}M gas")
print(f"native hashing:               {hashing / 1e6:7.2f}M gas")
if measured:
    rest = measured - sponge - field - hashing
    if calldata:
        # Sixteen gas a byte is the most calldata costs under the standard price; state words are mostly not zero.
        print(f"calldata, at most:            {16 * calldata / 1e6:7.1f}M gas ({calldata:,} bytes)")
        rest -= 16 * calldata
    print(f"everything else:              {rest / 1e6:7.1f}M gas")
    print(f"measured total:               {measured / 1e6:7.1f}M gas")
print()
print("by stage, in millions of gas (transcript, field):")
for stage in data["stages"]:
    f, s, h = price(stage)
    if f + s + h > 500_000:
        print(f"  {stage['stage']:<34} transcript {s / 1e6:6.2f}  field {f / 1e6:6.1f}  steps {stage['sponge_perms']:>4}")
