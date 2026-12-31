{
  lib,
  stdenv,
  mkShell,
  cargo,
  rustc,
  rustfmt,
  clippy,
  wild,
  rust-analyzer,
  cargo-nextest,
  taplo,
}: let
  inherit (rustc) llvmPackages;
in
  mkShell {
    strictDeps = true;
    nativeBuildInputs =
      [
        cargo
        rustc

        llvmPackages.clang

        (rustfmt.override {asNightly = true;})
        clippy
        rust-analyzer

        cargo-nextest
        taplo
      ]
      ++ lib.optionals (
        stdenv.hostPlatform.isLinux && (stdenv.hostPlatform.isx86_64 || stdenv.hostPlatform.isAarch64)
      ) [wild];
  }
