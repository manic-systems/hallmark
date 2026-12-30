{
  inputs.nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.zst";

  outputs = {
    self,
    nixpkgs,
  }: let
    systems = ["x86_64-linux" "aarch64-linux" "aarch64-darwin"];
    forEachSystem = nixpkgs.lib.genAttrs systems;
    pkgsFor = system: nixpkgs.legacyPackages.${system};
  in {
    packages = forEachSystem (system: let
      pkgs = pkgsFor system;
    in {
      hallmark = pkgs.callPackage ./nix/package.nix {};
      default = self.packages.${system}.hallmark;
    });

    checks = forEachSystem (system: let
      pkgs = pkgsFor system;
      cargoCheck = name: buildPhase:
        pkgs.stdenv.mkDerivation {
          name = "hallmark-${name}";
          src = self;
          cargoDeps = pkgs.rustPlatform.importCargoLock {lockFile = ./Cargo.lock;};
          nativeBuildInputs = with pkgs; [
            rustPlatform.cargoSetupHook
            cargo
            rustc
            clippy
          ];
          inherit buildPhase;
          installPhase = "touch $out";
        };
    in {
      fmt =
        pkgs.runCommand "hallmark-fmt" {
          nativeBuildInputs = [
            pkgs.cargo
            (pkgs.rustfmt.override {asNightly = true;})
            pkgs.taplo
            pkgs.alejandra
          ];
        } ''
          cd ${self}
          cargo fmt --all --check
          taplo fmt --check
          alejandra --check .
          touch $out
        '';

      clippy = cargoCheck "clippy" ''
        cargo clippy --offline --locked --all-targets --all-features -- -D warnings
        cargo clippy --offline --locked --no-default-features -- -D warnings
        cargo clippy --offline --locked --no-default-features --features store_path -- -D warnings
        cargo clippy --offline --locked --no-default-features --features derivation -- -D warnings
        cargo clippy --offline --locked --no-default-features --features nar -- -D warnings
        cargo clippy --offline --locked --no-default-features --features narinfo -- -D warnings
      '';

      test = cargoCheck "test" ''
        cargo test --offline --locked --all-features
      '';
    });

    devShells = forEachSystem (system: let
      pkgs = pkgsFor system;
    in {
      default = pkgs.callPackage ./nix/shell.nix {};
    });

    formatter = forEachSystem (system: (pkgsFor system).alejandra);
  };
}
