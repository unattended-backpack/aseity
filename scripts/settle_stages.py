"""A settlement's gas by verifier stage, from receipts: each `advance` transaction runs units of one stage, the one
its state stands at, and the receipt says what it cost on the chain.

python3 -I scripts/settle_stages.py artifacts/settle/reth/run-latest.json [more runs]

For a run of `script/Settle.s.sol` or of the operator's lander (forge's broadcast file). Receipt gas is the whole
transaction's: the units, the calldata, the session's storage. The program opening begins inside a transaction
of the terminal checks (its head is two units of the same stage contract), so that transaction's gas is counted
with the checks; the opening's own WHIR and its last checks are told apart by coming after them.
"""
import gzip
import json
import sys

# Phases, as `contracts/src/verifier/S.sol` numbers them.
BUS, TABLES, KECCAK, RING = range(0, 4), range(4, 6), range(6, 13), range(13, 16)
WHIR, TERMINAL, PROGRAM = range(16, 20), range(20, 25), (27, 28)
LABELS = [
    "open the session",
    "announce and bus GKR",
    "tables",
    "Keccak GKR",
    "ring switch and batching",
    "execution opening: WHIR",
    "its terminal checks, and the program opening's head",
    "program opening: WHIR",
    "program opening: last checks",
    "settle",
]


def stages(run):
    """Per settlement: gas, transactions and units by label."""
    out, current, checked, opening = [], None, False, False
    for tx, receipt in zip(run["transactions"], run["receipts"]):
        name, gas = (tx.get("function") or "").split("(")[0], int(receipt["gasUsed"], 16)
        if name == "openCommitted":
            current, checked, opening = {label: [0, 0, 0] for label in LABELS}, False, False
            out.append(current)
            label, units = "open the session", 0
        elif name == "advance" and current is not None:
            state = bytes.fromhex(tx["arguments"][1][2:])
            phase, units = int.from_bytes(state[32:64], "big"), int(tx["arguments"][5])
            # The second run of WHIR units, after the first terminal checks, is the program opening's.
            checked = checked or phase in TERMINAL or phase in PROGRAM
            opening = opening or (checked and phase in WHIR)
            if phase in BUS:
                label = "announce and bus GKR"
            elif phase in TABLES:
                label = "tables"
            elif phase in KECCAK:
                label = "Keccak GKR"
            elif phase in RING:
                label = "ring switch and batching"
            elif phase in WHIR:
                label = "program opening: WHIR" if opening else "execution opening: WHIR"
            elif phase in TERMINAL or phase in PROGRAM:
                label = "program opening: last checks" if opening else "its terminal checks, and the program opening's head"
            else:
                raise SystemExit(f"a transaction starts at phase {phase}, which no stage here names")
        elif name == "settle" and current is not None:
            label, units = "settle", 0
        else:
            continue
        current[label][0] += gas
        current[label][1] += 1
        current[label][2] += units
    return out


for path in sys.argv[1:]:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt") as file:
        run = json.load(file)
    print(path)
    for index, settlement in enumerate(stages(run), 1):
        total = sum(v[0] for v in settlement.values())
        count = sum(v[1] for v in settlement.values())
        print(f"  settlement {index}: {total:,} gas in {count} transactions")
        for label in LABELS:
            gas, txs, units = settlement[label]
            if txs:
                print(f"    {label:52} {gas:>12,} gas  {100 * gas / total:5.1f}%  {txs:>2} transactions  {units:>3} units")
