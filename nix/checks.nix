{
  lib,
  stdenv,
  runCommand,
  rustPlatform,
  cargo,
  rustc,
  clippy,
  rustfmt,
  tombi,
  alejandra,
  ...
}: let
  fs = lib.fileset;

  rustSrc = extra:
    fs.toSource {
      root = ../.;
      fileset = fs.unions (
        [
          ../src
          ../tests
          ../Cargo.toml
          ../Cargo.lock
          ../README.md
        ]
        ++ extra
      );
    };

  fmtSrc = fs.toSource {
    root = ../.;
    fileset =
      fs.fileFilter (
        file: file.hasExt "rs" || file.hasExt "toml" || file.hasExt "nix"
      )
      ../.;
  };

  cargoDeps = rustPlatform.importCargoLock {lockFile = ../Cargo.lock;};

  features = builtins.attrNames (
    removeAttrs (lib.importTOML ../Cargo.toml).features ["default"]
  );

  cargoCheck = {
    name,
    src,
    extraNativeBuildInputs ? [],
    buildPhase,
  }:
    stdenv.mkDerivation {
      name = "hallmark-${name}";
      inherit src cargoDeps buildPhase;
      nativeBuildInputs =
        [
          rustPlatform.cargoSetupHook
          cargo
          rustc
        ]
        ++ extraNativeBuildInputs;
      dontFixup = true;
      installPhase = "touch $out";
    };
in {
  checks = {
    fmt =
      runCommand "hallmark-fmt" {
        nativeBuildInputs = [
          cargo
          (rustfmt.override {asNightly = true;})
          tombi
          alejandra
        ];
      } ''
        export HOME=$TMPDIR
        cd ${fmtSrc}
        cargo fmt --all --check
        tombi format --offline --check
        alejandra --check .
        touch $out
      '';

    clippy = cargoCheck {
      name = "clippy";
      src = rustSrc [../.clippy.toml];
      extraNativeBuildInputs = [clippy];
      buildPhase = ''
        run() { cargo clippy --offline --locked "$@" -- -D warnings; }
        run --all-targets --all-features
        run --no-default-features
        for feature in ${lib.escapeShellArgs features}; do
          run --no-default-features --features "$feature"
        done
      '';
    };

    test = cargoCheck {
      name = "test";
      src = rustSrc [];
      buildPhase = ''
        cargo test --offline --locked --all-features
      '';
    };
  };

  release = {
    package = cargoCheck {
      name = "package";
      src = rustSrc [../LICENSE];
      buildPhase = ''
        cargo package --offline --locked
      '';
    };
  };
}
