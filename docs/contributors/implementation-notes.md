# Implementation notes

Where the [Biscuit specification](https://github.com/eclipse-biscuit/biscuit/blob/main/SPECIFICATIONS.md)
leaves a choice open, or where this library deliberately differs from the
reference implementation ([biscuit-rust](https://github.com/eclipse-biscuit/biscuit-rust)),
this file says what it does and why. Each entry names the code and the test
that holds it.

## Values, symbols and order

- **Values are not interned.** A string term holds its text; symbol tables
  exist only in the serialized form (`format.nim`). Third-party blocks, whose
  symbols are numbered independently of the token's, need no translation.
- **Set and map order** is by value: integers numerically, strings and bytes
  bytewise (`datalog.cmp`). The reference orders strings by symbol number;
  the two agree whenever symbols were added in sorted order, as in every
  upstream sample. Order changes only how a set is printed and encoded,
  never what it means.
- **Sets** may hold any value except a variable or another set, all of one
  kind (specification, "Terminology"); arrays and maps included.

## Text

- **The printer escapes strings** (`\\`, `\"`, `\n`), so a string cannot
  close its quotes and become Datalog. The reference printer does not
  escape. `tests/test_printer_parser.nim`, "strings".
- **The printer adds the parentheses precedence needs.** A token can carry
  an expression with no `Parens` operation that no text writes without
  them; printed naively, it would reparse to a different expression. The
  property test "random expressions round-trip through text" checks this.
- **The eager `And` and `Or`** of Datalog 3.0 to 3.2 print as `&&` and `||`,
  which 3.3 parses as the short-circuiting operators. The two differ only
  when the right operand fails to evaluate.
- **Names** (predicates, variables, closure parameters, external functions)
  must be ones the text can write (letters, ASCII digits, `_`, `:`); a token
  with any other name is refused, as is an expression the printer cannot
  write. Every check of an accepted token can therefore be printed.
- **Variables**: the parser refuses a rule whose head uses a variable its
  body does not bind, and an expression variable that nothing binds. A
  decoded token's unsafe rule is refused by the authorizer
  (`akInvalidBlockRule`); an unbound expression variable is an evaluation
  error.
- **Dates** print as RFC 3339 to the second; a year past 9999 prints with
  as many digits as it needs, and the parser reads it back.

## Evaluation

- **Invalid regular expressions are errors** (`eeInvalidRegex`), not
  non-matches: a `reject if` whose pattern does not compile must not let a
  request through. The reference treats them as non-matches. Patterns are
  compiled by [nim-regex](https://github.com/nitely/nim-regex), which runs
  in linear time; a pattern longer than 4096 bytes, or whose counted
  repetitions multiply past 1000, is refused before compiling.
- **`&&` and `||` require a boolean right operand**, as the specification
  defines them; the reference passes any value through.
- **`low(int64) / -1` is an `Overflow`**; the reference reports it as a
  division by zero.
- **Shadowing** (a closure parameter naming a bound variable) is refused
  when the closure is applied, as an execution error, which is what the
  upstream sample `test032_laziness_closures` expects.
- **Versions**: a block must declare a Datalog version that has every
  construct it uses. Besides the reference's checks, arrays, maps, `.get()`
  and `.try_or()` require 3.3 (`datalog.requiredVersion`).
- **Limits** (`defaultRunLimits`): 1000 facts, 100 iterations, 250 ms. The
  time limit is checked inside rule matching and inside a long expression
  too, not only between iterations, so one expensive join or expression
  cannot run unbounded. The fact limit is checked for each fact a rule
  produces, inside the join: a round stops as soon as it reaches the limit,
  so the memory it holds is bounded by the limit rather than by the size of
  the join. A test expecting a refusal names the limit or the check that
  refuses (`tests/test_datalog.nim`, "limits").
- **`InvalidBlockRule`** reports the index of the block holding the rule.
  The reference implementation reports the constant 0: biscuit-rust builds
  this error in one place, `load_and_translate_block` in
  `biscuit-auth/src/token/builder/authorizer.rs` (line 485 at
  `biscuit-auth-6.0.0`, line 491 at `7.0.0-alpha.4`), as
  `InvalidBlockRule(0, ...)` although the block's index is in scope. The
  upstream sample `test018_unbound_variables_in_rule` therefore records 0
  for a rule in block 1. The sample runner compares the rule's text exactly
  and the index as the reference's constant, and separately checks the
  library's index against the block that holds the rule
  (`invalidRuleProblems`); `tests/test_token.nim` asserts block 1 for that
  sample's token.

## Format and signatures

- **The protobuf reader is strict**: unknown fields, a repeated singular
  field, a varint longer than ten bytes, and values out of their type's
  range are refused, where protobuf would skip, merge or truncate.
- **Signature payload versions**: besides the specification's rule (a
  third-party block is signed over version 1), a Datalog 3.3 block must be
  signed over version 1, and a block may not use version 0 after an earlier
  block used version 1. The version-1 payload binds a block to its
  predecessor's signature. Signing chooses versions as the reference does.
- **Version-0 payloads** put the next key's algorithm before the key; the
  specification's prose lists them the other way, the samples are signed
  this way.
- **Small-order Ed25519 keys** and signature `R` values are refused
  (libcrypto's RFC 8032 verification accepts them).
- **ECDSA** signatures are deterministic (RFC 6979), as the specification
  recommends; libcrypto refuses a signature that is not exactly DER.

## The sample runner

- It compares error classes, not the reference's error messages.
- It compares the block index of `InvalidBlockRule` as 0, the constant the
  reference reports (see "Evaluation" above), after checking the library's
  own index against the block that holds the rule.
- The sample `test035_ffi` calls an external function the manifest does not
  describe; the runner provides the one the upstream generator registers
  (it returns its single argument, and for two strings "equal strings" or
  "different strings").

## Known limitations

- **ECDSA signatures are malleable.** A secp256r1 signature `(r, s)` also
  verifies as `(r, n - s)`. Neither the specification nor the reference
  implementation requires the low-`s` form, and the reference signs without
  normalizing, so refusing high-`s` signatures would refuse about half the
  tokens it mints. A block's revocation identifier is its signature; for a
  block signed with a secp256r1 key whose signature no later signature
  covers (the last block of an unsealed token, or any block signed with
  payload version 0), a holder can produce a second valid identifier. A
  verifier revoking such tokens should revoke an earlier block's
  identifier, or the token's authority block signed with Ed25519.
- **Decoding time grows with the square of an expression's length.**
  Decoding prints every expression once to refuse those no text writes,
  and the printer builds the text by concatenation. Measured on Linux
  x86_64: a block holding one expression of 160,000 additions (a 1.9 MB
  token) takes 1.6 s to decode, one of 10,000 additions (120 kB) 18 ms.
  A service accepting tokens from untrusted holders should bound the token
  size it decodes.
