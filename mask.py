"""Rename a Solidity project without changing its 4-byte selectors.

    python mask.py SRC --rename rename.json --out DIR --key key.json --solc 0.8.28

SRC is one .sol file or a folder. The output folder gets the masked sources. The key file gets
the old and new names, so keep it away from whoever audits the masked copy.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

from Crypto.Hash import keccak

HERE = Path(__file__).resolve().parent
DEFAULT_SETTINGS = {"optimizer": {"enabled": True, "runs": 200}}

IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")
TOKEN = re.compile(
    r"""(?P<line_comment>//[^\n]*)
      | (?P<block_comment>/\*.*?\*/)
      | (?P<hex_string>hex(?:"[^"\n]*"|'[^'\n]*'))
      | (?P<string>(?:unicode)?(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'))
      | (?P<number>0[xX][0-9a-fA-F_]+|\d[\w.]*)
      | (?P<identifier>[A-Za-z_$][\w$]*)
      | (?P<other>\s+|.)""",
    re.S | re.X,
)
LITERALS = r"""((?:"[^"\\\n]*"\s*|'[^'\\\n]*'\s*)+)"""
HASHED_LITERAL = re.compile(
    rf"keccak256\(\s*(?:{LITERALS}|(?:bytes|abi\.encodePacked)\(\s*{LITERALS}\)\s*)\)"
)
SIGNATURE_LITERAL = re.compile(rf"abi\.encodeWithSignature\(\s*{LITERALS}")


class MaskError(Exception):
    pass


def keccak256(data):
    return keccak.new(digest_bits=256, data=data).digest()


def selector(signature):
    return keccak256(signature.encode()).hex()[:8]


def tokens(text):
    return [(match.lastgroup, match.group()) for match in TOKEN.finditer(text)]


class Names:
    """The rename map, plus the mined names once they are known."""

    def __init__(self, rename):
        unknown = set(rename) - {"identifiers", "substrings", "strings"}
        if unknown:
            raise MaskError(f"unknown rename map entries: {sorted(unknown)}")
        self.exact = rename.get("identifiers", {})
        self.substrings = rename.get("substrings", {})
        self.literals = rename.get("strings", {})
        self.mined = {}  # old name: new name
        self.signatures = {}  # old signature: new signature

    def _replace(self, text):
        for old, new in self.substrings.items():
            text = text.replace(old, new)
        return text

    def plain(self, name):
        """New name before mining."""
        return self.exact[name] if name in self.exact else self._replace(name)

    def identifier(self, name):
        return self.mined.get(name) or self.plain(name)

    def words(self, text):
        """Renames every identifier inside a path, a remapping or a type list."""
        return IDENTIFIER.sub(lambda match: self.plain(match.group()), text)

    def string(self, text):
        if text in self.signatures:
            return self.signatures[text]
        return self.literals[text] if text in self.literals else self._replace(text)

    def touches(self, text):
        return self.words(text) != text or self.string(text) != text

    def leaks(self, text):
        found = [old for old in self.substrings if old.lower() in text.lower()]
        found += [old for old in self.literals if f'"{old}"' in text or f"'{old}'" in text]
        found += [old for old in self.exact if re.search(rf"(?<![\w$]){re.escape(old)}(?![\w$])", text)]
        return found


def strip_comments(text):
    out = []
    for kind, value in tokens(text):
        if kind not in ("line_comment", "block_comment"):
            out.append(value)
        elif "@solidity memory-safe-assembly" in value:
            out.append("/// @solidity memory-safe-assembly")  # this one changes code generation
            out.append("\n" if kind == "block_comment" else "")
        elif kind == "block_comment":
            out.append(" ")
    text = re.sub(r"[ \t]+\n", "\n", "".join(out))
    return re.sub(r"\n{3,}", "\n\n", text).lstrip("\n")


def literal_bytes(text):
    """The bytes that a string literal stands for."""
    return text.encode().decode("unicode_escape").encode("latin-1", "replace") if "\\" in text else text.encode()


def join_literals(text):
    return "".join(value[1:-1] for kind, value in tokens(text) if kind == "string")


def freeze_hashes(text, names):
    """Writes the hash of a literal as a constant when renaming the literal would change it."""

    def frozen(match):
        value = join_literals(match.group(match.lastindex))
        # A hex string compiles to the bare constant. A number would add a shift without the optimizer.
        return f"bytes32(hex'{keccak256(value.encode()).hex()}')" if names.touches(value) else match.group()

    return HASHED_LITERAL.sub(frozen, text)


def rename_source(text, names):
    """Returns the renamed text and the string literals that changed."""
    out, changed, in_import = [], {}, False
    for kind, value in tokens(text):
        if kind == "identifier":
            in_import = in_import or value == "import"
            value = names.identifier(value)
        elif kind == "string":
            start = value.index(value[-1]) + 1
            old = value[start:-1]
            new = names.words(old) if in_import else names.string(old)
            if new != old and not in_import and old not in names.signatures:
                changed[old] = new
            value = value[:start] + new + value[-1]
        elif value == ";":
            in_import = False
        out.append(value)
    return "".join(out), changed


def check_one_to_one(texts, names):
    """Two old identifiers must never become the same new one."""
    sources = defaultdict(set)
    for text in texts:
        for kind, value in tokens(text):
            if kind == "identifier":
                sources[names.identifier(value)].add(value)
    clashes = {new: sorted(old) for new, old in sources.items() if len(old) > 1}
    if clashes:
        raise MaskError(f"different names would become the same name: {clashes}")


def check_lengths(texts, names, mined):
    """A replaced string keeps its length. A length is a small number, so check.py could not tell a
    changed length from any other changed constant."""
    for text in texts:
        for old, new in rename_source(freeze_hashes(text, names), names)[1].items():
            if old not in mined and len(literal_bytes(old)) != len(literal_bytes(new)):
                raise MaskError(f'"{old}" and "{new}" differ in length')


def read_sources(path):
    path = Path(path)
    files = [path] if path.is_file() else sorted(path.rglob("*.sol"))
    root = path.parent if path.is_file() else path
    if not files:
        raise MaskError(f"no .sol files in {path}")
    return {file.relative_to(root).as_posix(): file.read_text(encoding="utf-8") for file in files}


def find_solc(solc):
    """Accepts a path, a command on PATH, or a version installed by svm or Foundry."""
    if shutil.which(solc):
        return shutil.which(solc)
    homes = [os.environ.get("APPDATA"), os.environ.get("XDG_DATA_HOME"), Path.home() / ".local/share"]
    for folder in [Path(home) / "svm" for home in homes if home] + [Path.home() / ".svm"]:
        for file in (folder / solc / f"solc-{solc}", folder / solc / f"solc-{solc}.exe"):
            if file.is_file():
                return str(file)
    raise MaskError(f"solc not found: {solc}")


def compile_sources(sources, solc, settings):
    """Returns {(path, contract name): compiler output}."""
    outputs = ["abi", "evm.methodIdentifiers", "evm.bytecode.object", "evm.deployedBytecode.object"]
    request = {
        "language": "Solidity",
        "sources": {path: {"content": text} for path, text in sources.items()},
        "settings": {**settings, "outputSelection": {"*": {"*": outputs}}},
    }
    run = subprocess.run([find_solc(solc), "--standard-json"], input=json.dumps(request).encode(), capture_output=True)
    if run.returncode:
        raise MaskError(f"solc failed: {run.stderr.decode(errors='replace')}")
    result = json.loads(run.stdout)
    errors = [e.get("formattedMessage", e["message"]) for e in result.get("errors", []) if e["severity"] == "error"]
    if errors:
        raise MaskError("does not compile:\n" + "\n".join(errors[:3]))
    return {(path, name): c for path, cs in result.get("contracts", {}).items() for name, c in cs.items()}


def abi_signature(entry):
    def canonical(item):
        if item["type"].startswith("tuple"):
            return "(" + ",".join(map(canonical, item["components"])) + ")" + item["type"][5:]
        return item["type"]

    return entry["name"] + "(" + ",".join(map(canonical, entry["inputs"])) + ")"


def selectors_to_keep(contracts, texts, names):
    """{old signature: (name, new argument types)} for functions and errors that need mining."""
    signatures = {join_literals(match.group(1)) for text in texts for match in SIGNATURE_LITERAL.finditer(text)}
    for contract in contracts.values():
        signatures |= set(contract["evm"]["methodIdentifiers"])
        signatures |= {abi_signature(entry) for entry in contract["abi"] if entry["type"] == "error"}
    by_name = defaultdict(list)
    for signature in sorted(signatures):
        by_name[signature.split("(")[0]].append(signature)
    needed = {}
    for name, group in by_name.items():
        # Library signatures can contain struct and enum names, so types are renamed as well.
        types = {signature: names.words(signature[len(name):]) for signature in group}
        if any(names.plain(name) + types[s] != s for s in group):
            if len(group) > 1:
                raise MaskError(f"overloaded name, one new name cannot keep all selectors: {group}")
            needed[group[0]] = (name, types[group[0]])
    return needed


def find_miner():
    target = Path(os.environ.get("CARGO_TARGET_DIR", HERE / "miner" / "target"))
    for name in ("selmine", "selmine.exe"):
        if (target / "release" / name).is_file():
            return str(target / "release" / name)
    raise MaskError("miner not built, run: cargo build --release --manifest-path miner/Cargo.toml")


def mine(wanted, prefix, types, miner, threads):
    command = [miner or find_miner(), "mine", "--selector", wanted, "--types", types, "--prefix", prefix]
    if threads:
        command += ["--threads", str(threads)]
    run = subprocess.run(command, stdout=subprocess.PIPE, text=True)
    if run.returncode:
        raise MaskError(f"miner failed for {prefix}{types}")
    return run.stdout.split(maxsplit=1)[1].strip()


def mask(sources, rename, solc, settings, known=None, miner=None, threads=None):
    """Returns the masked sources and the key. `known` holds mined names from an earlier key."""
    names = Names(rename)
    contracts = compile_sources(sources, solc, settings)
    stripped = {path: strip_comments(text) for path, text in sources.items()}
    check_one_to_one(stripped.values(), names)  # before mining, which is slow
    needed = selectors_to_keep(contracts, stripped.values(), names)
    check_lengths(stripped.values(), names, needed)
    mined = names.signatures
    for old, (name, types) in needed.items():
        prefix, wanted = names.plain(name), selector(old)
        new = (known or {}).get(old, "")
        if not (new.startswith(prefix) and new.endswith(types) and selector(new) == wanted):
            print(f"mining 0x{wanted} as {prefix}_????????{types}", file=sys.stderr, flush=True)
            new = mine(wanted, prefix, types, miner, threads)
            if selector(new) != wanted:  # second Keccak implementation, independent of the miner
                raise MaskError(f"miner returned a wrong name: {new}")
        mined[old] = new
        names.mined[name] = new.split("(")[0]

    stripped = {path: freeze_hashes(text, names) for path, text in stripped.items()}
    masked, strings = {}, {}
    for path, text in stripped.items():
        new_path = names.words(path)
        if new_path in masked:
            raise MaskError(f"two files would become {new_path}")
        masked[new_path], changed = rename_source(text, names)
        strings.update(changed)
    leaks = {path: found for path, text in masked.items() if (found := names.leaks(path + "\n" + text))}
    if leaks:
        raise MaskError(f"old names survive: {leaks}")

    used = {value for text in stripped.values() for kind, value in tokens(text) if kind == "identifier"}
    new_settings = dict(settings)
    if "remappings" in settings:
        new_settings["remappings"] = [names.words(line) for line in settings["remappings"]]
    key = {
        "solc": solc,
        "settings": {"original": settings, "masked": new_settings},
        "files": {path: names.words(path) for path in sources},
        "identifiers": {name: names.identifier(name) for name in sorted(used) if names.identifier(name) != name},
        "strings": strings,
        "mined": mined,
    }
    return masked, key


def write_output(masked, key, out, key_path):
    out, key_path = Path(out).resolve(), Path(key_path).resolve()
    if key_path.is_relative_to(out):
        raise MaskError("the key must not be inside the output folder")
    stale = {file.relative_to(out).as_posix() for file in out.rglob("*") if file.is_file()} - set(masked)
    if stale:
        raise MaskError(f"output folder holds other files: {sorted(stale)[:5]}")
    for path, text in masked.items():
        (out / path).parent.mkdir(parents=True, exist_ok=True)
        (out / path).write_text(text, encoding="utf-8", newline="\n")
    key_path.write_text(json.dumps(key, indent=2) + "\n", encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description="Rename a Solidity project and keep its 4-byte selectors.")
    parser.add_argument("source", help="a .sol file or a folder")
    parser.add_argument("--rename", required=True, help="rename map (JSON)")
    parser.add_argument("--out", required=True, help="folder for the masked sources")
    parser.add_argument("--key", required=True, help="where to write the key; mined names in it are reused")
    parser.add_argument("--solc", required=True, help="solc path or installed version")
    parser.add_argument("--settings", help="standard JSON settings file (default: optimizer on, 200 runs)")
    parser.add_argument("--miner", help="path to selmine")
    parser.add_argument("--threads", type=int)
    args = parser.parse_args()
    try:
        rename = json.loads(Path(args.rename).read_text(encoding="utf-8"))
        settings = json.loads(Path(args.settings).read_text(encoding="utf-8")) if args.settings else DEFAULT_SETTINGS
        known = json.loads(Path(args.key).read_text(encoding="utf-8"))["mined"] if Path(args.key).exists() else {}
        masked, key = mask(read_sources(args.source), rename, args.solc, settings, known, args.miner, args.threads)
        write_output(masked, key, args.out, args.key)
    except MaskError as error:
        sys.exit(f"error: {error}")
    for old, new in key["mined"].items():
        print(f"0x{selector(old)}  {old} -> {new}")
    for old, new in key["strings"].items():
        if len(old.encode()) != len(new.encode()):
            print(f"note: string length changes, so the opcodes may too: {old!r} -> {new!r}")
    print(f"{len(masked)} files written to {args.out}")


if __name__ == "__main__":
    main()
