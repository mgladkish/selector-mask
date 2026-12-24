# selector-mask

An LLM auditor may already know a famous contract, so a good answer can be memory instead of analysis. To test it on real code you have to hide which project it is reading. Renaming alone breaks the contract's interface, because the first four bytes of a function's hashed signature are how every caller finds it.

This tool renames a Solidity project and keeps those four bytes. For each public name that has to go, a Rust miner searches for a neutral name with the same Keccak-256 selector. A second command compiles both versions and explains every constant that changed.

## Example

`demo/src` holds a toy book club contract with an invented brand, Zephyrine. The rename map is `demo/rename.json`. Before:

```solidity
/// @dev Only a Zephyrine librarian can add members.
function addZephyrineMember(address account) external {
    if (!hasRole[LIBRARIAN][msg.sender]) revert NotAllowed();
    isMember[account] = true;
    emit ZephyrineMemberJoined(account);
}
```

After, from `demo/masked`:

```solidity
function addReferenceMember_6hx48tba(address account) external {
    if (!hasRole[LIBRARIAN][msg.sender]) revert NotAllowed();
    isMember[account] = true;
    emit ReferenceMemberJoined(account);
}
```

`mask.py` prints what it mined:

```
0xf8e8ec0c  ZephyrineLoanLimitReached(address,uint256) -> ReferenceLoanLimitReached_02ht9pca(address,uint256)
0x237196d4  addZephyrineMember(address) -> addReferenceMember_6hx48tba(address)
2 files written to demo/masked
```

`check.py` compiles both folders and compares them:

```
ZephyrineBookClub -> ReferenceBookClub
  selectors  13 compared, equal
  init code  194 bytes, opcodes equal, 0 explained and 0 unexplained differences
  runtime    1780 bytes, opcodes equal, 3 explained and 0 unexplained differences
    0x00c0: string "Zephyrine Book Club", now "Reference Book Club"
    0x0387: topic of event ZephyrineMemberJoined(address), now ReferenceMemberJoined(address)
    0x04f4: string "Zephyrine: no copy left", now "Reference: no copy left"
IZephyrineCatalog -> IReferenceCatalog
  selectors  1 compared, equal
PASS
```

Metadata hashes are blanked before the comparison. The positions are byte offsets in the original code.

## How the miner works

A selector is only 4 bytes, so any random name matches a given one with probability 1 in 2^32. The miner tries names of the form `prefix_xxxxxxxx`, with eight characters from a-z and 0-9. That gives 36^8, about 2.8 trillion candidates per prefix, or roughly 650 matches. The number of attempts is geometric: 4.3 billion on average, 3.0 billion at the median, and 1 search in 20 needs more than 12.9 billion.

Keccak-f is written once over a small trait. With `u64` it is the scalar version. With `__m256i` it hashes four names at once. The program checks the CPU for AVX2 at run time and falls back to scalar. Threads claim blocks of 46,656 names in order and the lowest match wins, so the same input gives the same name for any thread count or engine.

`selmine bench` on the development machine:

```
AMD Ryzen 5 1600X Six-Core Processor, 6 threads
scalar     5.7 MH/s   average time per name    753 s
scalar     5.1 MH/s   average time per name    835 s
scalar     4.8 MH/s   average time per name    890 s
avx2       8.3 MH/s   average time per name    515 s
avx2       9.9 MH/s   average time per name    432 s
avx2      11.5 MH/s   average time per name    374 s
```

The machine was fully busy with other work during these runs, so read them as a floor. This CPU also splits each 256-bit instruction in two. The two demo names took 5.3 and 3.4 billion hashes, 18 minutes together.

## What the check proves

- Every function and custom error has the same selector as before, matched name by name.
- The two builds are the same instructions with the same constants, except for constants the renaming accounts for: event topics and string text. A PUSH that changed for any other reason is printed as UNEXPLAINED and the command exits with 1.

It does not prove that your original source is what runs on chain. Verify that separately. It compares bytecode under one compiler version and one group of settings, those stored in the key. It also says nothing about how well the project is hidden.

## Limits

- It works on tokens, not on a syntax tree. One identifier gets one new name everywhere, in every scope. If two names would become the same name, it stops.
- Overloaded functions are refused if they need a new name, because one new name cannot keep two selectors.
- A known design can still be recognised without its name. Structure, constants, storage layout and outside addresses are left as they are.
- A selector is a public fingerprint. Anyone who can search a selector database finds the original name, and anyone who guesses the name can confirm it with one hash. If only the brand word is replaced, the rest of the name is a template, and a word list can recover the brand offline. Mapping the whole name in `identifiers` makes that harder. The tested model must have no network access.
- The eight random characters show that a name was mined.
- Events are renamed but their 32-byte topics are not kept. Matching 32 bytes is not feasible. The check lists each topic that moved.
- Error selectors are 4 bytes and are mined like functions.
- `keccak256("...")` of a renamed string is written as the original hash, so role ids and type hashes stay valid. The same guess-and-confirm applies to them. This covers literals written directly in the call. The hash of a string constant or of a `unicode"..."` literal is not frozen, and the check fails on it.
- A replaced string must keep its length, and anything else is refused. A length is a small number, so the check could not tell a changed length from any other changed constant.
- With `viaIR` on and the optimizer off, a frozen hash compiles to different code and the check fails. The demo passes with solc 0.8.20, 0.8.28 and 0.8.36, with the optimizer on or off, and with `viaIR` plus the optimizer.
- Solidity only.

## What the tests check

- Miner: Keccak-256 against known selectors and digests around the 136-byte block boundary. Scalar and AVX2 each find a planted name for 150 prefix lengths, which covers every byte alignment and names that cross a block. One and three threads return the same name.
- Text handling: comments go and strings stay, hex literals and numbers are untouched, import paths follow file names, hashed strings are frozen, colliding names and surviving names are caught.
- Builds: the demo passes the check with and without `viaIR`. A changed constant, a changed operator and a changed selector each fail it, and a string of another length is refused.

The demo test reuses the names in `demo/key.json` after hashing them again. The build tests are skipped if solc 0.8.28 is not installed. No test mines a full 4-byte match, because that takes minutes.

## Run it

Needs Rust 1.88 or later, Python 3.10 or later, `pip install pycryptodome`, and solc. `--solc` takes a path or a version that svm or Foundry has installed.

```
cargo build --release --manifest-path miner/Cargo.toml
python mask.py demo/src --rename demo/rename.json --out demo/masked --key demo/key.json --solc 0.8.28
python check.py demo/src demo/masked --key demo/key.json

cargo test --manifest-path miner/Cargo.toml
python -m unittest discover tests
```

This one really mines. Expect several minutes at full load and no output until it finds a name; `--timeout 60` gives up after a minute.

```
miner/target/release/selmine mine --target "deposit(uint256)" --prefix enter,addFunds
```

`key.json` maps the old names to the new ones, so never give it to the model. Mined names in an existing key are checked and reused. Delete the demo key to mine again.

The rename map has three parts. `identifiers` replaces whole names, `substrings` replaces text inside names, paths and strings, and `strings` replaces whole string literals. The command fails if an old name survives anywhere in the output.

MIT license.
