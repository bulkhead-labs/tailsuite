{
  description = "tailsuite: prove what your tailnet allows";

  # nixos-unstable, locked to a channel release at least two weeks old
  # (decision 0018). Its Go tools are built with Go 1.27, as the module is.
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      version = "0.0.0-${self.shortRev or self.dirtyShortRev or "unknown"}";

      # What CI runs. The dev shell adds the rest of the toolchain.
      ciTools =
        pkgs: with pkgs; [
          go_1_27
          golangci-lint
          lychee
          actionlint
          zizmor
          shellcheck # actionlint checks run: scripts with it
          nixfmt
          nodejs # the status page's unit tests (0041)
        ];
    in
    {
      packages = forAllSystems (pkgs: {
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.tailsuite;
        tailsuite = pkgs.buildGo127Module {
          pname = "tailsuite";
          inherit version;
          src =
            with pkgs.lib.fileset;
            toSource {
              root = ./.;
              fileset = unions [
                ./go.mod
                (maybeMissing ./go.sum)
                ./cmd
                ./internal
              ];
            };
          # The hash of the Go dependencies. Every change to go.sum changes
          # it: set it to the hash `nix build` reports. CI fails until it
          # matches.
          vendorHash = "sha256-PucERlTwnp7ooRHl7o5q2kFAF8uUZDzx8Fjhc0M1Hqs=";
          subPackages = [ "cmd/tailsuite" ];
          # The node agent for both Linux architectures, embedded (#52). Its one
          # dependency, golang.org/x/crypto, is vendored with tailsuite's own, so
          # it builds offline here.
          preBuild = ''
            go generate ./internal/agentbin
          '';
          # Not while vendoring the modules: it needs the vendored tree.
          overrideModAttrs = _: { preBuild = ""; };
          # The agents' own checks (Linux ELF, right architecture) run too.
          postCheck = ''
            go test ./internal/agentbin
          '';
          # `tailsuite diff` reads the base with git, and so do its tests.
          nativeCheckInputs = [ pkgs.gitMinimal ];
          # The package's tests fail unless both agents are embedded.
          env.TAILSUITE_REQUIRE_AGENT = "1";
          env.CGO_ENABLED = "0";
          ldflags = [
            "-s"
            "-w"
            "-X github.com/bulkhead-labs/tailsuite/internal/version.version=${version}"
          ];
          meta = {
            description = "Prove what your tailnet allows, with real traffic in a local lab";
            homepage = "https://github.com/bulkhead-labs/tailsuite";
            license = pkgs.lib.licenses.asl20;
            mainProgram = "tailsuite";
          };
        };
      });

      # Plain `go build` works without any of this.
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages =
            ciTools pkgs
            ++ (with pkgs; [
              gopls
              goreleaser
              cosign # snapshot artifacts and journey builds (0046)
              syft # snapshot SBOMs in scripts/journey.sh (0046)
              opentofu
              docker-client
              gh
              jq
            ]);
          env.CGO_ENABLED = "0";
        };
        ci = pkgs.mkShell {
          packages = ciTools pkgs;
          env.CGO_ENABLED = "0";
        };
        # What the snapshot job and the release workflow run (0045): Go,
        # GoReleaser, cosign, syft, gh and jq, all from the locked nixpkgs.
        release = pkgs.mkShell {
          packages = with pkgs; [
            go_1_27
            goreleaser
            cosign
            syft
            gh
            jq
          ];
          env.CGO_ENABLED = "0";
        };
      });

      checks = forAllSystems (pkgs: {
        tailsuite = self.packages.${pkgs.stdenv.hostPlatform.system}.tailsuite;
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
