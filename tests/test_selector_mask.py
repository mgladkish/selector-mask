"""python -m unittest discover tests   (the build tests need solc 0.8.28)"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import check  # noqa: E402
import mask  # noqa: E402

SOLC = "0.8.28"
DEMO = ROOT / "demo"
BRAND = {"substrings": {"Acme": "Core", "acme": "core"}}

try:
    mask.find_solc(SOLC)
    HAVE_SOLC = True
except mask.MaskError:
    HAVE_SOLC = False


def rename(text, rename_map=BRAND):
    names = mask.Names(rename_map)
    return mask.rename_source(mask.freeze_hashes(mask.strip_comments(text), names), names)[0]


class Text(unittest.TestCase):
    def test_comments_go_but_strings_stay(self):
        source = 'string a = "http://x /* y */"; // Acme\n/* Acme */ uint b;'
        self.assertEqual(mask.strip_comments(source), 'string a = "http://x /* y */";\n  uint b;')

    def test_memory_safe_marker_stays(self):
        source = "/// @solidity memory-safe-assembly\nassembly {}"
        self.assertEqual(mask.strip_comments(source), source)

    def test_hex_literals_are_not_renamed(self):
        source = 'bytes a = hex"beef"; address b = 0xbeef; uint c = 1e18; beef();'
        out = rename(source, {"substrings": {"beef": "lamb", "e18": "zzz"}})
        self.assertEqual(out, 'bytes a = hex"beef"; address b = 0xbeef; uint c = 1e18; lamb();')

    def test_import_paths_use_identifier_rules(self):
        out = rename('import {Shelf} from "./Shelf.sol"; string s = "Shelf";', {"identifiers": {"Shelf": "Box"}})
        self.assertEqual(out, 'import {Box} from "./Box.sol"; string s = "Shelf";')

    def test_hashes_of_renamed_literals_are_frozen(self):
        old = mask.keccak256(b"ACME(uint256 a,uint256 b)").hex()
        rules = {"substrings": {"ACME": "CORE"}}
        for source in ('keccak256("ACME(uint256 a," "uint256 b)")', 'keccak256(bytes("ACME(uint256 a,uint256 b)"))'):
            self.assertEqual(rename(source, rules), f"bytes32(hex'{old}')")
        self.assertEqual(rename('keccak256("OTHER")', rules), 'keccak256("OTHER")')

    def test_two_names_must_not_merge(self):
        with self.assertRaisesRegex(mask.MaskError, "same name"):
            mask.check_one_to_one(["contract AcmeBank {} contract CoreBank {}"], mask.Names(BRAND))

    def test_leaks_are_found_in_any_case(self):
        self.assertEqual(mask.Names({"substrings": {"Acme": "Core"}}).leaks("uint myACMEfee;"), ["Acme"])


@unittest.skipUnless(HAVE_SOLC, f"solc {SOLC} not installed")
class Build(unittest.TestCase):
    def compile_pair(self, before, after, key=None):
        settings = mask.DEFAULT_SETTINGS
        key = {
            "solc": SOLC, "settings": {"original": settings, "masked": settings},
            "files": {"a.sol": "a.sol"}, "identifiers": {}, "strings": {}, "mined": {}, **(key or {}),
        }
        return check.check({"a.sol": before}, {"a.sol": after}, key)

    def test_overloads_are_refused(self):
        source = "contract C { function acme(uint) external {} function acme(int) external {} }"
        with self.assertRaisesRegex(mask.MaskError, "overloaded"):
            mask.mask({"a.sol": source}, BRAND, SOLC, mask.DEFAULT_SETTINGS)

    def test_changed_constant_is_unexplained(self):
        source = "contract C { function f(uint a) external pure returns (uint) { return a * 1000; } }"
        passed, lines = self.compile_pair(source, source.replace("1000", "1001"))
        self.assertFalse(passed)
        self.assertIn("opcodes equal", " ".join(lines))
        self.assertIn("UNEXPLAINED", " ".join(lines))

    def test_changed_operator_is_unexplained(self):
        source = "contract C { uint t; function f(uint a) external { if (a > t) t = a; } }"
        passed, lines = self.compile_pair(source, source.replace(">", ">="))
        self.assertFalse(passed)
        self.assertIn("opcodes NOT equal", " ".join(lines))

    def test_changed_selector_is_reported(self):
        passed, lines = self.compile_pair(
            "contract C { function f() external {} }", "contract C { function g() external {} }"
        )
        self.assertFalse(passed)
        self.assertIn("DIFFERENT", " ".join(lines))

    def test_a_string_must_keep_its_length(self):
        source = 'contract C { string public name = "Acme"; }'
        with self.assertRaisesRegex(mask.MaskError, "differ in length"):
            mask.mask({"a.sol": source}, {"strings": {"Acme": "Longer"}}, SOLC, mask.DEFAULT_SETTINGS)

    def test_a_length_change_cannot_hide_a_changed_constant(self):
        source = """contract C {
            function f() external pure returns (string memory) { return "%s"; }
            function g(uint a) external pure returns (uint) { return a * %d; }
        }"""
        passed, lines = self.compile_pair(source % ("Acme", 4), source % ("Longer", 6), {"strings": {"Acme": "Longer"}})
        self.assertFalse(passed, lines)

    def test_library_types_are_renamed_inside_the_signature(self):
        source = "library L { struct AcmeData { uint a; } function f(AcmeData storage d) external { d.a = 1; } }"
        contracts = mask.compile_sources({"a.sol": source}, SOLC, mask.DEFAULT_SETTINGS)
        needed = mask.selectors_to_keep(contracts, [], mask.Names(BRAND))
        self.assertEqual(needed, {"f(L.AcmeData storage)": ("f", "(L.CoreData storage)")})

    def test_signature_literals_are_mined_too(self):
        source = 'contract C { function f(address a) external { a.call(abi.encodeWithSignature("acmePing()")); } }'
        contracts = mask.compile_sources({"a.sol": source}, SOLC, mask.DEFAULT_SETTINGS)
        names = mask.Names(BRAND)
        self.assertEqual(mask.selectors_to_keep(contracts, [source], names), {"acmePing()": ("acmePing", "()")})
        names.signatures["acmePing()"] = "corePing_x()"
        self.assertIn('encodeWithSignature("corePing_x()")', mask.rename_source(source, names)[0])

    def test_demo(self):
        key = json.loads((DEMO / "key.json").read_text(encoding="utf-8"))
        rules = json.loads((DEMO / "rename.json").read_text(encoding="utf-8"))
        source = mask.read_sources(DEMO / "src")
        for extra in ({}, {"viaIR": True}):
            settings = {**mask.DEFAULT_SETTINGS, **extra}
            masked, new_key = mask.mask(source, rules, SOLC, settings, key["mined"], miner="must not run")
            self.assertEqual(masked, mask.read_sources(DEMO / "masked"))
            passed, lines = check.check(source, masked, new_key)
            self.assertTrue(passed, "\n".join(lines))


if __name__ == "__main__":
    unittest.main()
