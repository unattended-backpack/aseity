"""Totals of a `Settle.s.sol` run on a chain, from the broadcast file forge writes.

python3 -I scripts/settle_totals.py artifacts/settle/reth/run-latest.json
"""
import json
import sys

run = json.load(open(sys.argv[1]))
receipts = {r["transactionHash"]: r for r in run["receipts"]}
rows = []
for tx in run["transactions"]:
    receipt = receipts[tx["hash"]]
    data = tx["transaction"].get("input") or tx["transaction"].get("data") or "0x"
    name = tx.get("function") or ("deploy " + (tx.get("contractName") or "?"))
    rows.append(
        {
            "name": name.split("(")[0],
            "gas": int(receipt["gasUsed"], 16),
            "bytes": (len(data) - 2) // 2,
            # EIP-7623: ten gas a zero byte of calldata and forty any other, over the transaction's 21,000.
            "floor": 21_000 + sum(10 if data[i : i + 2] == "00" else 40 for i in range(2, len(data), 2)),
            "ok": int(receipt["status"], 16) == 1,
            "block": int(receipt["blockNumber"], 16),
        }
    )

assert all(row["ok"] for row in rows), "a transaction failed"
print(f"{len(rows)} transactions, all succeeded, blocks {rows[0]['block']} to {rows[-1]['block']}")


def total(label, part):
    if not part:
        return
    gas = sum(row["gas"] for row in part)
    most = max(part, key=lambda row: row["gas"])
    widest = max(part, key=lambda row: row["bytes"])
    print(
        f"{label}: {len(part)} transactions, {gas:,} gas, {sum(row['bytes'] for row in part):,} bytes of calldata; "
        f"largest {most['gas']:,} gas ({most['name']}), widest {widest['bytes']:,} bytes"
    )


total("deployments", [row for row in rows if row["name"].startswith("deploy")])
for row in rows:
    if row["name"] == "post":
        floor = "" if "floor" not in row else f" (the calldata floor is {row['floor']:,})"
        print(f"post: {row['gas']:,} gas, {row['bytes']:,} bytes of calldata{floor}")

# A settlement: an openCommitted, its advances, then a settle.
step, steps = [], []
for row in rows:
    if row["name"] in ("openCommitted", "advance", "settle"):
        step.append(row)
        if row["name"] == "settle":
            steps.append(step)
            step = []
for index, part in enumerate(steps):
    total(f"settlement {index + 1}", part)
    for kind in ("openCommitted", "advance", "settle"):
        total(f"  {kind}", [row for row in part if row["name"] == kind])
total("everything", rows)

# What the Solidity tests hold their posting model to.
out = sys.argv[1].rsplit("/", 1)[0] + "/totals.json"
json.dump(
    {
        "posts": [row["gas"] for row in rows if row["name"] == "post"],
        "settlements": [
            {"transactions": len(part), "gas": sum(row["gas"] for row in part), "calldata": sum(row["bytes"] for row in part)}
            for part in steps
        ],
    },
    open(out, "w"),
    indent=1,
)
print("->", out)
