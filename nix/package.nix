{
  lib,
  rustPlatform,
}: let
  manifest = (lib.importTOML ../Cargo.toml).package;
in
  rustPlatform.buildRustPackage {
    pname = manifest.name;
    inherit (manifest) version;

    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../src
        ../tests
        ../Cargo.toml
        ../Cargo.lock
        ../README.md
      ];
    };

    cargoLock.lockFile = ../Cargo.lock;
  }
