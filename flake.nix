{
  description = "snapctl: drive a Ricoh/PFU ScanSnap iX2500 over Wi-Fi from Linux";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          # `scan --auto-rotate` runs `tesseract stdin - --psm 0` (orientation
          # detection only), which needs just the OSD data.
          tesseract = pkgs.tesseract.override {
            enableLanguages = [
              "osd"
              "eng"
            ];
          };
        in
        {
          snapctl = pkgs.rustPlatform.buildRustPackage {
            pname = "snapctl";
            version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
            src = pkgs.lib.fileset.toSource {
              root = ./.;
              fileset = pkgs.lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./src
                ./tests
              ];
            };
            cargoLock.lockFile = ./Cargo.lock;
            nativeBuildInputs = [ pkgs.makeWrapper ];
            # ring needs a C compiler only (stdenv); no cmake, no OpenSSL.
            # The local TLS tests bind 127.0.0.1, which the Linux sandbox allows.
            # The scan tests use named time zones; the sandbox has no /etc/zoneinfo.
            preCheck = ''
              export TZDIR=${pkgs.tzdata}/share/zoneinfo
            '';
            # A tesseract already on the user's PATH comes first.
            postFixup = ''
              wrapProgram $out/bin/snapctl --suffix PATH : ${pkgs.lib.makeBinPath [ tesseract ]}
            '';
            meta = {
              description = "Drive a ScanSnap iX2500 over Wi-Fi";
              license = pkgs.lib.licenses.mit;
              mainProgram = "snapctl";
              platforms = pkgs.lib.platforms.linux;
            };
          };
          default = self.packages.${pkgs.stdenv.hostPlatform.system}.snapctl;
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.snapctl ];
          packages = with pkgs; [
            cargo
            rustc
            clippy
            rustfmt
            rust-analyzer
            cargo-insta
          ];
          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
