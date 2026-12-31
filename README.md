# hallmark

Pure-Rust Nix binary-cache and store primitives, covering store paths,
derivations, `.narinfo`, fingerprints, Ed25519 signing and NAR archives.

## Motivation

Hallmark aims to be a dependency-light and safe library crate for interacting
with Nix binary caches without `libnix` or `nix-compat`. It is a foundation
crate meant to be the one correct implementation of the framing and hashing
rules other tools build on, with each concern behind its own feature flag.

## Feature flags

<!--markdownlint-disable MD013-->

| Feature       | Default | Pulls in                         | Provides                                                                            |
| ------------- | ------- | -------------------------------- | ----------------------------------------------------------------------------------- |
| `store_path`  | yes     | `hmac-sha256`                    | `/nix/store/<hash>-<name>` parsing, nixbase32, hashes, content addresses and paths  |
| `derivation`  | no      | `store_path`                     | `ATerm` `.drv` serialization and content-addressed placeholders                     |
| `narinfo`     | yes     | `store_path`                     | typed `.narinfo` parse and render                                                   |
| `fingerprint` | yes     | `narinfo`                        | the exact string Nix signs                                                          |
| `sign`        | yes     | `ed25519-compact`, `fingerprint` | Ed25519 signing and verification in Nix's `name:base64` format                      |
| `opt_size`    | yes     | -                                | smaller, faster-compiling Ed25519 code for `sign`, at about 23% slower verification |
| `nar`         | no      | -                                | NAR reader, writer, in-memory tree, dump, and restore                               |
| `serde`       | no      | `serde`, `store_path`            | string `Serialize`/`Deserialize` for store paths, store dirs, content addresses, hashes, and `hash::sri` |

<!--markdownlint-enable MD013-->

> [!NOTE]
> The `derivation`, `nar`, and `serde` features are off by default. Enable them with:
>
> ```toml
> hallmark = { version = "1.4", features = ["derivation", "nar", "serde"] }
> ```

## Examples

Parse, verify and render a narinfo:

```rust,no_run
use hallmark::{narinfo::NarInfo, sign::PublicKey};

let text = std::fs::read_to_string("example.narinfo")?;
let info = text.parse::<NarInfo>()?;

let key = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=".parse::<PublicKey>()?;
if info.verify(&[key]) {
  println!("signature ok");
}
print!("{info}");
# Ok::<(), Box<dyn std::error::Error>>(())
```

Sign a narinfo with a secret key:

```rust,no_run
use hallmark::{narinfo::NarInfo, sign::SecretKey};

let key = std::fs::read_to_string("cache-1.sec")?.trim().parse::<SecretKey>()?;
let mut info = std::fs::read_to_string("example.narinfo")?.parse::<NarInfo>()?;
info.sign(&key);
print!("{info}");
# Ok::<(), Box<dyn std::error::Error>>(())
```

Build a content-addressed store path (`builtins.toFile "foo" "bar"`):

```rust
use hallmark::store_path::build_text_path;

let path = build_text_path("foo", b"bar", &[])?;
assert_eq!(path.as_str(), "/nix/store/vxjiwkjkn7x4079qvh1jkl5pn05j2aw0-foo");
# Ok::<(), hallmark::store_path::BuildError>(())
```

Serialize a file and read the NAR back into a tree (requires `nar`):

```rust,ignore
use hallmark::nar::{self, Entry};

let mut bytes = Vec::new();
nar::write_nar(&mut bytes, &Entry::File {
  executable: false,
  contents: b"hello".to_vec(),
})?;

let tree = nar::read_nar(&mut bytes.as_slice())?;
assert!(matches!(tree, Entry::File { .. }));
# Ok::<(), std::io::Error>(())
```
