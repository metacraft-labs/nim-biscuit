{
  description = "Biscuit authorization tokens (format version 3) for Nim: serialization, signatures, attenuation and the Datalog authorizer";

  inputs = {
    nixos-modules.url = "github:metacraft-labs/devops-modules";
    nixpkgs.follows = "nixos-modules/nixpkgs-unstable";
    flake-parts.follows = "nixos-modules/flake-parts";
    git-hooks.follows = "nixos-modules/git-hooks-nix";

    # The two Nim libraries the package depends on, pinned to release tags
    # (README "Dependencies" says why each is used). They are plain source
    # trees, not flakes; config.nims puts them on Nim's search path through
    # the environment variables the dev shell and the package set.
    nim-regex = {
      url = "github:nitely/nim-regex/v0.27.0";
      flake = false;
    };
    nim-unicodedb = {
      url = "github:nitely/nim-unicodedb/v0.14.1";
      flake = false;
    };
  };

  outputs =
    inputs@{
      flake-parts,
      nixos-modules,
      nim-regex,
      nim-unicodedb,
      ...
    }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [
        nixos-modules.modules.flake.git-hooks
      ];

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      perSystem =
        { pkgs, config, ... }:
        let
          # The package version, from biscuit.nimble: the one place it is
          # stated (`just bump-version`).
          version = builtins.head (
            builtins.concatMap (
              line:
              let
                m = builtins.match ''version = "([^"]+)"'' line;
              in
              if m == null then [ ] else m
            ) (pkgs.lib.splitString "\n" (builtins.readFile ./biscuit.nimble))
          );

          # Where config.nims finds the two Nim dependencies.
          nimDependencyEnv = {
            NIM_BISCUIT_REGEX_SRC = "${nim-regex}/src";
            NIM_BISCUIT_UNICODEDB_SRC = "${nim-unicodedb}/src";
          };

          # git-hooks.nix installs its hooks into `git rev-parse --show-toplevel`
          # of the directory the shell is entered from, so `nix develop
          # /path/to/this-repo` run inside another checkout would plant this
          # repository's hooks there. Install them only when that toplevel is
          # this repository, recognised by a `flake.nix` identical to the one
          # this shell was evaluated from; anything it cannot establish counts
          # as another repository, so it fails safe.
          ownRepoOnly = script: ''
            _own_repo_root="$(${pkgs.git}/bin/git rev-parse --show-toplevel 2>/dev/null || true)"
            if [ -n "$_own_repo_root" ] && [ -f "$_own_repo_root/flake.nix" ] \
              && [ "$(${pkgs.coreutils}/bin/sha256sum "$_own_repo_root/flake.nix" | ${pkgs.coreutils}/bin/cut -d' ' -f1)" \
                = "${builtins.hashFile "sha256" ./flake.nix}" ]; then
            ${script}
            fi
            unset _own_repo_root
          '';

          # The library, its tests, its tools and the upstream samples, and
          # nothing else.
          packageSrc = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./config.nims
              ./biscuit.nimble
              ./src
              ./tests
              ./tools
              ./upstream
              ./LICENSE
              ./NOTICE
              ./README.md
            ];
          };
        in
        {
          # upstream/ is copied byte for byte (upstream/biscuit/UPSTREAM.md):
          # no hook may reformat it.
          pre-commit.settings.excludes = [ "^upstream/" ];

          pre-commit.settings.hooks = {
            check-license = {
              enable = true;
              name = "Check License File";
              entry = "bash -c 'if [ ! -f LICENSE ] && [ ! -f LICENSE-APACHE ] && [ ! -f LICENSE-MIT ]; then echo \"Error: No license file (LICENSE, LICENSE-APACHE, LICENSE-MIT) found in repository root!\"; exit 1; fi'";
              always_run = true;
              pass_filenames = false;
            };
            lint = {
              enable = true;
              name = "just lint";
              entry = "just lint";
              files = "\\.(nim|nims|nix|json|md|sh|yml)$";
              pass_filenames = false;
            };
          };

          # The library's sources under share/nim-biscuit (a Nim library is
          # consumed as source), its sample runner in bin/, and the upstream
          # samples it was checked against.
          packages.default = config.packages.nim-biscuit;
          packages.nim-biscuit = pkgs.stdenv.mkDerivation (
            nimDependencyEnv
            // {
              pname = "nim-biscuit";
              inherit version;
              src = packageSrc;

              nativeBuildInputs = [ pkgs.nim2 ];
              buildInputs = [ pkgs.openssl ];

              # `--nimcache` is passed explicitly because config.nims would
              # otherwise place it inside the read-only source tree.
              buildPhase = ''
                runHook preBuild
                export HOME="$TMPDIR"
                nim c -d:release --hints:off --nimcache:"$TMPDIR/nimcache" \
                  -o:build/bin/biscuit-samples tools/sample_runner.nim
                runHook postBuild
              '';

              # Every upstream sample and every unit test runs against the
              # sources being packaged.
              doCheck = true;
              checkPhase = ''
                runHook preCheck
                build/bin/biscuit-samples --samples upstream/biscuit/samples/v3
                mkdir -p build/tests
                for t in tests/test_*.nim; do
                  name="$(basename "$t" .nim)"
                  nim c -r --hints:off --nimcache:"$TMPDIR/nimcache-$name" \
                    -o:"build/tests/$name" "$t"
                done
                runHook postCheck
              '';

              installPhase = ''
                runHook preInstall
                install -Dm755 build/bin/biscuit-samples "$out/bin/biscuit-samples"
                mkdir -p "$out/share/nim-biscuit"
                cp -r src biscuit.nimble upstream "$out/share/nim-biscuit/"
                install -Dm644 LICENSE "$out/share/doc/nim-biscuit/LICENSE"
                install -Dm644 NOTICE "$out/share/doc/nim-biscuit/NOTICE"
                runHook postInstall
              '';

              meta = {
                description = "Biscuit authorization tokens for Nim";
                homepage = "https://github.com/metacraft-labs/nim-biscuit";
                license = pkgs.lib.licenses.asl20;
                mainProgram = "biscuit-samples";
              };
            }
          );

          checks.nim-biscuit = config.packages.nim-biscuit;

          devShells.default = pkgs.mkShell (
            nimDependencyEnv
            // {
              # Not `inputsFrom = [ config.pre-commit.devShell ]`: that shell's
              # hook installs the git hooks without `ownRepoOnly`.
              shellHook = ownRepoOnly config.pre-commit.installationScript;
              packages = [
                pkgs.just
                pkgs.nim2
                pkgs.nph
                pkgs.nixfmt
                pkgs.shellcheck
                pkgs.actionlint
                # Signatures are libcrypto's; the tests link this OpenSSL.
                pkgs.openssl
                pkgs.git
                pkgs.coreutils
              ]
              ++ config.pre-commit.settings.enabledPackages
              ++ [ config.pre-commit.settings.package ];
            }
          );
        };
    };
}
