# nim-biscuit

[Biscuit](https://www.biscuitsec.org) authorization tokens for Nim. A
Biscuit is a bearer token that anyone holding it can **attenuate** offline,
by appending a block of checks, and that anyone knowing the issuer's public
key can verify. What a token allows is written in a small Datalog: facts,
rules, checks and the authorizer's policies.

**Documentation:** the [Biscuit specification](https://github.com/eclipse-biscuit/biscuit/blob/main/SPECIFICATIONS.md)
(what this library implements) · [AGENTS.md](./AGENTS.md) and
[docs/contributors/](./docs/contributors/) (how it is built and tested)

It implements format version 3 (Datalog 3.0 to 3.3), and passes the upstream
sample tokens of that version (`just test-samples`):

- serialization, with a strict protobuf reader;
- Ed25519 and ECDSA secp256r1 signatures, through OpenSSL's libcrypto;
- verifying a token's signature chain, minting an authority block,
  appending blocks, third-party blocks, sealing, revocation identifiers;
- the Datalog evaluator: facts, rules, `check if`, `check all`,
  `reject if`, `allow if` / `deny if`, every expression operation of
  Datalog 3.3 (integers, strings, dates, bytes, booleans, null, sets, arrays,
  maps, closures, `try_or`, external functions), scopes (`trusting` the
  authority block, `previous` blocks or a public key), and evaluation limits;
- a parser and a printer for the Datalog text.

It refuses what it cannot evaluate rather than accepting it: an invalid
regular expression is an error, not a non-match; integer overflow is an
error; a block using a construct its declared version does not have is
refused.

## Installation

Add it to a nimble project, pinned to a release tag:

```nim
requires "https://github.com/metacraft-labs/nim-biscuit#v0.1.0"
```

or to a Nix flake as an input (`github:metacraft-labs/nim-biscuit/v0.1.0`),
whose package installs the sources under `share/nim-biscuit/`.

It needs OpenSSL 3.2 or later (libcrypto is linked) and two Nim libraries,
[nim-regex](https://github.com/nitely/nim-regex) and
[nim-unicodedb](https://github.com/nitely/nim-unicodedb).

## Usage

```nim
import std/options
import biscuit

# The issuer mints a token.
let root = generatePrivateKey()
let token = mint(root, parseBlockSource("""
  right("file1", "read");
  right("file1", "write");
  check if resource($r), operation($op), right($r, $op);
"""))

# Its holder attenuates it, without contacting the issuer.
let readOnly = token.append(parseBlockSource("""check if operation("read");"""))
let bytes = readOnly.toBytes

# A service verifies it with the issuer's public key and authorizes a request.
let verified = fromBytes(bytes, root.publicKey)
var authorizer = newAuthorizer("""
  resource("file1");
  operation("write");
  allow if true;
""")
let decision = authorizer.authorize(verified)
assert decision.kind == akUnauthorized # the holder's check refuses a write
echo decision.failedChecks[0].rule # check if operation("read")
```

`authorize` never raises: its result says whether the request is allowed,
and if not, why: which checks failed, which policy matched, or which
expression error or evaluation limit stopped it. `fromBytes` raises a
`FormatError` naming the reason for a token it refuses.

The default evaluation limits are 1000 facts, 100 iterations and 250 ms;
pass `RunLimits` to `newAuthorizer` to change them.

## Dependencies

| Dependency           | Why                                                                                                                                       |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| OpenSSL libcrypto    | Ed25519 and ECDSA signatures and key handling; nothing cryptographic is implemented here                                                  |
| nim-regex 0.27.0     | `.matches()`: it runs in time linear in the input and follows the syntax of Rust's `regex` crate, which the reference implementation uses |
| nim-unicodedb 0.14.1 | required by nim-regex                                                                                                                     |

## Licence

Apache License 2.0 ([LICENSE](./LICENSE)); third-party material is listed in
[NOTICE](./NOTICE).
