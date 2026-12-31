{
  inputs.nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.zst";

  outputs = {nixpkgs, ...}: let
    inherit (nixpkgs) lib;
    forAllSystems = f:
      lib.genAttrs (lib.systems.doubles.linux ++ lib.systems.doubles.darwin) (
        system: f (nixpkgs.legacyPackages.${system} or (import nixpkgs {inherit system;}))
      );
  in {
    packages = forAllSystems (
      pkgs: let
        hallmark = pkgs.callPackage ./nix/package.nix {};
      in {
        inherit hallmark;
        default = hallmark;
      }
    );

    checks = forAllSystems (pkgs: (import ./nix/checks.nix pkgs).checks);

    releaseChecks = forAllSystems (pkgs: (import ./nix/checks.nix pkgs).release);

    devShells = forAllSystems (pkgs: {
      default = pkgs.callPackage ./nix/shell.nix {};
    });

    formatter = forAllSystems (pkgs: pkgs.alejandra);
  };
}
