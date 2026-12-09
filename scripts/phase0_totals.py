"""Totals per guest and rate from artifacts/phase0/counts.json. Run with: python3 -I scripts/phase0_totals.py <counts.json>"""
import json
import sys

rows = json.load(open(sys.argv[1]))
print(f"{'guest':<18} {'rate':<5} {'proof B':>8} {'clmul64':>8} {'E^2':>5} {'K^2':>6} {'sponge':>6} {'hashes':>6} {'hash B':>7} {'front B':>7} {'back B':>7} {'other perms':>11}")
for r in rows:
    t = r["total"]
    # 64x64 carry-less products: three per E*E (a table product stands for one), two per E*K, one per K*K.
    clmul = 3 * (t["ee_mul"] + t["scaled_mul"]) + 2 * t["ek_mul"] + t["kk_mul"]
    other = t["perms"] - t["sponge_perms"] - t["hash_perms"]
    rate = f"1/{2 ** r['log_inv_rate']}"
    print(f"{r['guest']:<18} {rate:<5} {r['proof_bytes']:>8} {clmul:>8} {t['e_square']:>5} {t['k_square']:>6} {t['sponge_perms']:>6} {t['hash_calls']:>6} {t['hash_bytes']:>7} {t['front_bytes']:>7} {t['back_bytes']:>7} {other:>11}")

# Gas of the primitives as written in contracts/src, unoptimized. Sources: receipts from the reth dev node for the
# E product and the permutation (contracts/src/Bench.sol), `forge test` for the K product, opcode prices for the rest.
EE, KK, PERM = 1925, 715, 268_548
EE_LOOP, KK_LOOP = 16_366, 5310
CAP = 16_777_216
POOL_LIMIT = 131_072  # reth's transaction pool: "oversized data ... limit 131072"


def gas(t, ee, kk):
    field = ee * (t["ee_mul"] + t["scaled_mul"] + t["e_square"]) + kk * (2 * t["ek_mul"] + t["kk_mul"] + t["k_square"])
    sponge = PERM * t["sponge_perms"]
    hashing = 30 * t["hash_calls"] + 6 * -(-t["hash_bytes"] // 32)
    return field, sponge, hashing


print()
print("Gas of the primitives alone (no loops, memory, storage or calldata), in millions; squarings priced as products.")
print(f"{'guest':<18} {'rate':<5} {'field':>7} {'sponge':>7} {'hashes':>7} {'total':>7} {'txs':>4} | {'field, bit loop':>15} {'total':>7} {'txs':>4} | {'calldata floor':>14} {'pool pieces':>11}")
for r in rows:
    t = r["total"]
    rate = f"1/{2 ** r['log_inv_rate']}"
    f, s, h = gas(t, EE, KK)
    fl, _, _ = gas(t, EE_LOOP, KK_LOOP)
    total, total_loop = f + s + h, fl + s + h
    print(f"{r['guest']:<18} {rate:<5} {f / 1e6:>7.1f} {s / 1e6:>7.1f} {h / 1e6:>7.2f} {total / 1e6:>7.1f} {-(-total // CAP):>4} | {fl / 1e6:>15.1f} {total_loop / 1e6:>7.1f} {-(-total_loop // CAP):>4} | {40 * r['proof_bytes'] / 1e6:>14.1f} {-(-r['proof_bytes'] // POOL_LIMIT):>11}")

print()
for first in [r for r in rows if r["log_inv_rate"] == 1]:
    print()
    print(f"By stage, guest `{first['guest']}` at rate 1/2, in millions of gas (integer-multiplication product):")
    for stage in first["stages"]:
        f, s, h = gas(stage["counts"], EE, KK)
        if f + s + h:
            print(f"  {stage['stage']:<30} field {f / 1e6:>6.1f}  sponge {s / 1e6:>6.1f}  total {(f + s + h) / 1e6:>6.1f}  = {(f + s + h) / CAP:>5.2f} transactions")
