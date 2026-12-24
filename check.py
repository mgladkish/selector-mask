"""Compile the original and the masked sources with the same settings and explain every difference.

    python check.py SRC MASKED --key key.json

Exit code 0 means: same selectors, and every changed constant is one the renaming accounts for.
"""
import argparse
import difflib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

from mask import MaskError, abi_signature, compile_sources, keccak256, literal_bytes, read_sources, selector

JUMPDEST, SHL, PUSH1, PUSH32 = 0x5B, 0x1B, 0x60, 0x7F
# The source hash in the CBOR metadata, for solc 0.4 to 0.8, also inside embedded contracts.
METADATA_HASH = re.compile(rb"(ipfsX\x22\x12\x20|bzzr[01]X\x20).{32}", re.S)
LIBRARY_PLACEHOLDER = re.compile(r"__.{36}__|__\$.{34}\$__")


def to_bytes(code):
    code = bytes.fromhex(LIBRARY_PLACEHOLDER.sub("0" * 40, code))
    return METADATA_HASH.sub(lambda match: match.group(1) + bytes(32), code)


def split_code(contract):
    """Returns (init code, runtime code)."""
    creation = to_bytes(contract["evm"]["bytecode"]["object"])
    runtime = to_bytes(contract["evm"]["deployedBytecode"]["object"])
    at = creation.find(runtime) if runtime else -1
    return (creation[:at] if at >= 0 else creation), runtime


def disassemble(code):
    """List of (position, opcode, pushed value or None)."""
    out, at = [], 0
    while at < len(code):
        op = code[at]
        width = op - PUSH1 + 1 if PUSH1 <= op <= PUSH32 else 0
        out.append((at, op, int.from_bytes(code[at + 1 : at + 1 + width], "big") if width else None))
        at += 1 + width
    return out


def fold_shifts(ops):
    """solc writes a constant with trailing zero bits as PUSH, PUSH1, SHL. Join them again."""
    out = []
    for at, op, value in ops:
        if op == SHL and len(out) > 1 and out[-1][1] == PUSH1 and out[-2][2] is not None:
            shift = out.pop()[2]
            start, _, base = out.pop()
            out.append((start, PUSH32, (base << shift) % 2**256))
        else:
            out.append((at, op, value))
    return out


def expected_changes(old, new, key):
    """[(old value, new value, reason)] for constants that must change because of the renaming."""
    pairs = []
    rename = key["identifiers"]
    for contract in old.values():
        for entry in contract["abi"]:
            if entry["type"] == "event" and entry["name"] in rename:
                before = abi_signature(entry)
                after = rename[entry["name"]] + before[len(entry["name"]):]
                topics = [int.from_bytes(keccak256(s.encode()), "big") for s in (before, after)]
                pairs.append((*topics, f"topic of event {before}, now {after}"))
    for before, after in key["strings"].items():
        reason = f'string "{before}", now "{after}"'
        a, b = literal_bytes(before), literal_bytes(after)
        for at in range(0, len(a), 32):
            x, y = [int.from_bytes(text[at : at + 32].ljust(32, b"\0"), "big") for text in (a, b)]
            pairs.append((x, y, reason))
            if len(a) < 32:  # short strings are stored together with twice their length
                pairs.append((x | 2 * len(a), y | 2 * len(b), reason))
    return [pair for pair in dict.fromkeys(pairs) if pair[0] != pair[1]]


def compare_code(old, new, changes):
    """Returns (same opcodes?, {reason: positions}, [unexplained differences])."""
    ops = [disassemble(old), disassemble(new)]
    same = [op for _, op, _ in ops[0]] == [op for _, op, _ in ops[1]]
    reasons = [defaultdict(set), defaultdict(set)]
    for *values, reason in changes:
        for side in (0, 1):
            reasons[side][values[side]].add(reason)

    sides = []
    for side in (0, 1):
        targets = {at: n for n, at in enumerate(at for at, op, _ in ops[side] if op == JUMPDEST)}
        row = []
        for at, op, value in fold_shifts(ops[side]):
            if value is None:
                row.append((at, ("op", op), set()))
            elif value in targets and len(old) != len(new):
                row.append((at, ("jump target", targets[value]), set()))
            else:
                row.append((at, ("push", value), reasons[side][value]))
        sides.append(row)

    explained, unexplained = defaultdict(list), []

    def compare(a, b):
        if a[1] != b[1]:
            common = a[2] & b[2]
            if common:
                explained[min(common)].append(a[0])
            else:
                unexplained.append(f"0x{a[0]:04x}: {show(a)} became {show(b)}")

    if len(sides[0]) == len(sides[1]):
        for a, b in zip(*sides):
            compare(a, b)
    else:
        rows = [[min(x[2]) if x[2] else x[1] for x in side] for side in sides]
        for tag, a1, a2, b1, b2 in difflib.SequenceMatcher(None, *rows, autojunk=False).get_opcodes():
            if a2 - a1 == b2 - b1:
                for a, b in zip(sides[0][a1:a2], sides[1][b1:b2]):
                    compare(a, b)
            else:
                a, b = [" ".join(map(show, part[:6])) for part in (sides[0][a1:a2], sides[1][b1:b2])]
                at = sides[0][min(a1, len(sides[0]) - 1)][0]
                unexplained.append(f"0x{at:04x}: [{a}] became [{b}]")
    return same, explained, unexplained


def show(item):
    kind, value = item[1]
    return f"{kind} 0x{value:x}"


def check(original, masked, key):
    """Returns (passed, report lines)."""
    for before, after in key["strings"].items():
        if len(literal_bytes(before)) != len(literal_bytes(after)):
            return False, [f'"{before}" and "{after}" differ in length, which could hide another changed constant']
    old = compile_sources(original, key["solc"], key["settings"]["original"])
    new = compile_sources(masked, key["solc"], key["settings"]["masked"])
    rename = lambda name: key["identifiers"].get(name, name)
    changes = expected_changes(old, new, key)
    lines, passed = [], True
    if len(old) != len(new):
        return False, [f"contract count differs: {len(old)} and {len(new)}"]
    for (path, name), before in old.items():
        after = new.get((key["files"][path], rename(name)))
        if after is None:
            return False, [f"{name} has no counterpart in the masked sources"]
        lines.append(f"{name} -> {rename(name)}")

        def signatures(contract):
            errors = [abi_signature(entry) for entry in contract["abi"] if entry["type"] == "error"]
            return {**contract["evm"]["methodIdentifiers"], **{s: selector(s) for s in errors}}

        a, b = signatures(before), signatures(after)
        moved = [s for s, value in a.items() if value not in b.values()] + [s for s in b if b[s] not in a.values()]
        wrong = [s for s, value in a.items() if b.get(key["mined"].get(s, s)) != value]
        verdict = f"DIFFERENT: {moved + wrong}" if moved + wrong else "equal"
        lines.append(f"  selectors  {len(a)} compared, {verdict}")
        passed &= not moved + wrong

        codes = split_code(before), split_code(after)
        for label, x, y in zip(("init code", "runtime"), *codes):
            if not x and not y:
                continue
            same, explained, unexplained = compare_code(x, y, changes)
            size = f"{len(x)} bytes" if len(x) == len(y) else f"{len(x)} and {len(y)} bytes"
            count = sum(map(len, explained.values()))
            lines.append(
                f"  {label:<10} {size}, opcodes {'equal' if same else 'NOT equal'}, "
                f"{count} explained and {len(unexplained)} unexplained differences"
            )
            for reason, places in explained.items():
                lines.append(f"    {', '.join(f'0x{at:04x}' for at in places)}: {reason}")
            lines += [f"    UNEXPLAINED {text}" for text in unexplained[:20]]
            passed &= not unexplained
    lines.append("PASS" if passed else "FAIL")
    return passed, lines


def main():
    parser = argparse.ArgumentParser(description="Compare the original and the masked build.")
    parser.add_argument("source")
    parser.add_argument("masked")
    parser.add_argument("--key", required=True, help="key file written by mask.py")
    args = parser.parse_args()
    try:
        key = json.loads(Path(args.key).read_text(encoding="utf-8"))
        passed, lines = check(read_sources(args.source), read_sources(args.masked), key)
    except MaskError as error:
        sys.exit(f"error: {error}")
    print("\n".join(lines))
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
