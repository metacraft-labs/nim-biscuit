# Upstream Biscuit specification data

The files in this directory are copied unmodified from the Biscuit
specification repository, and are data: nothing here is executed.

| | |
| --- | --- |
| Repository | https://github.com/biscuit-auth/biscuit (redirects to https://github.com/eclipse-biscuit/biscuit) |
| Commit | `b3d3fe2d744ea8ee964ab0eba96dbc8c9bde1639` (2025-10-21, "Merge pull request #195") |
| Fetched | 2026-12-04, by `git clone` |
| Licence | Apache-2.0 (`LICENSE`, copied from the same commit) |

| Here | Upstream path |
| --- | --- |
| `schema.proto` | `schema.proto` |
| `LICENSE` | `LICENSE` |
| `samples/v3/*.bc`, `samples/v3/samples.json`, `samples/v3/README.md` | `samples/current/` |

`samples/current/` holds the samples of the current format version, 3
(Datalog 3.0 to 3.3); `samples/deprecated/` (versions 0 to 2) is not copied.
The manifest `samples.json` lists 38 test cases and 50 validations.

To update: copy the same paths from a newer commit, record its SHA and the
date above, and run `just test-samples`.
