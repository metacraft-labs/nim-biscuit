# AGENTS.md

`nim-biscuit`: a general-purpose Nim implementation of Biscuit authorization
tokens, format version 3 (Datalog 3.0 to 3.3). It knows nothing about any
particular deployment's vocabulary; profiles of Biscuit live in the
libraries that use it.

## Repository class and branches

- A **product** repository: mainline `dev`, default branch `stable`. Feature
  work lands on `agents` by a fast-forward push and reaches `dev` through a
  promotion pull request. No CI runs on `agents`; run the gates below
  locally before pushing.
- It is **public**. File content, commit messages and links must never name
  or cite private repositories, plans, milestones, internal issue ids or local
  paths; `just check-public-boundary` (part of `just lint`) greps for them.

## Commands

Inside the dev shell (`nix develop`, or direnv):

```sh
just test            # every upstream sample, then every unit and property test (about a minute)
just test-samples    # the upstream format-version-3 samples only, with a line per validation
just test-unit attenuation   # one tests/test_<name>.nim
just test-mutants    # the recorded mutations: each must turn its test red (several minutes)
just lint            # nph, nim check, shellcheck, nixfmt, actionlint, the public-boundary check
just format          # nph, nixfmt
nix build .#default  # the package, which runs the samples and the unit tests
```

Run `just test` while developing; it is quick. Run `just test-mutants`
after changing a decision a mutation records (`scripts/mutations.sh`).
The tests run directly, not through `repro test` or `ct test`.

## Layout

| Path                                    | Contents                                                                           |
| --------------------------------------- | ---------------------------------------------------------------------------------- |
| `src/biscuit.nim`                       | The package's entry point; re-exports the modules below                            |
| `src/biscuit/protobuf.nim`              | The strict protobuf wire reader and writer                                         |
| `src/biscuit/format.nim`                | The schema messages, symbol and key tables, signed payloads                        |
| `src/biscuit/crypto.nim`                | Keys and signatures through libcrypto                                              |
| `src/biscuit/token.nim`                 | Verifying, minting, appending, sealing, third-party blocks, revocation ids         |
| `src/biscuit/datalog.nim`               | Values, rules, checks, the expression machine, the evaluator, limits               |
| `src/biscuit/parser.nim`, `printer.nim` | The Datalog text form                                                              |
| `src/biscuit/authorizer.nim`            | The authorization decision and its reasons                                         |
| `tools/sample_runner.nim`               | Runs the upstream samples (`just test-samples`)                                    |
| `tests/`                                | Unit and property tests; `test_attenuation.nim` is the attenuation suite           |
| `upstream/biscuit/`                     | Upstream schema and samples, copied unmodified (`UPSTREAM.md`)                     |
| `scripts/mutations.sh`                  | The recorded mutations and the test each must turn red                             |
| `docs/contributors/`                    | Design notes: where this implementation decides what the specification leaves open |

## Rules that are easy to break

- Never edit `upstream/`. To move to newer samples, copy them from a newer
  upstream commit and record it in `upstream/biscuit/UPSTREAM.md`.
- A sample that does not pass is a defect, never an exclusion: the runner's
  vacuity guard fails when it runs fewer samples than the manifest lists.
- Never implement a cryptographic primitive here; signatures and keys are
  libcrypto's.
- The library never terminates the program and holds no global state;
  errors are raised (`FormatError`, `ParseError`) or returned
  (`AuthorizationResult`). Arithmetic on decoded or parsed values must not
  raise `OverflowDefect`: check it (the property tests look for it).
- Whatever cannot be evaluated is refused, never skipped: an unknown field, a
  construct newer than the block's version, an invalid regular expression.
- Every refusal a test expects names its reason (the limit, the check, the
  format error), so that a test cannot pass for a different refusal.
- The printer escapes strings and parenthesises by precedence; anything it
  prints must parse back to the same value.
