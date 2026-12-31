//! Nix `ATerm` derivation serialization and content-addressed placeholders.

use std::{
  collections::{
    BTreeMap,
    BTreeSet,
  },
  fmt,
};

use hmac_sha256::Hash as Sha256;

use crate::{
  hash::Algorithm,
  nixbase32,
  store_path::{
    BuildError,
    ContentAddress,
    ContentAddressed,
    DIGEST_SIZE,
    DrvPath,
    StoreDir,
    StorePath,
    compress_hash,
    validate_name,
  },
};

/// Content-addressing method and hash algorithm (`hashAlgo` in a derivation
/// output), shared by floating and impure outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashMode {
  /// Flat file (`<algo>`, e.g. `sha256`).
  Flat(Algorithm),
  /// Recursive NAR (`r:<algo>`, e.g. `r:sha256`).
  Recursive(Algorithm),
  /// Text file (`text:sha256`).
  Text,
}

impl HashMode {
  /// The `hashAlgo` spelling Nix writes in `.drv` outputs.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Flat(Algorithm::Sha1) => "sha1",
      Self::Flat(Algorithm::Sha256) => "sha256",
      Self::Flat(Algorithm::Sha512) => "sha512",
      Self::Recursive(Algorithm::Sha1) => "r:sha1",
      Self::Recursive(Algorithm::Sha256) => "r:sha256",
      Self::Recursive(Algorithm::Sha512) => "r:sha512",
      Self::Text => "text:sha256",
    }
  }
}

impl fmt::Display for HashMode {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

/// One output declaration in a derivation (`DerivationOutput`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Output {
  /// Input-addressed output at a known store path.
  InputAddressed(StorePath),
  /// Fixed content-addressed output with a precomputed store path and hash.
  Fixed {
    /// Store path of the fixed output.
    path:    StorePath,
    /// Content-addressing method and expected digest.
    content: ContentAddress,
  },
  /// Floating content-addressed output whose path is computed after building.
  Floating(HashMode),
  /// Impure output whose path is computed after building.
  Impure(HashMode),
  /// Input-addressed output whose path is deferred until dependencies resolve.
  Deferred,
}

impl Output {
  /// Fixed-output declaration in `/nix/store`, deriving its store path from
  /// `name` and `content`.
  ///
  /// # Errors
  ///
  /// Returns [`BuildError`] if `name` is not a valid store-path name.
  pub fn fixed(name: &str, content: ContentAddress) -> Result<Self, BuildError> {
    Self::fixed_in(&StoreDir::default(), name, content)
  }

  /// Fixed-output declaration in `dir`, deriving its store path from `name`
  /// and `content`.
  ///
  /// # Errors
  ///
  /// Returns [`BuildError`] if `name` is not a valid store-path name.
  pub fn fixed_in(dir: &StoreDir, name: &str, content: ContentAddress) -> Result<Self, BuildError> {
    Ok(Self::Fixed {
      path: content.store_path_in(dir, name)?,
      content,
    })
  }
}

/// Outputs required from an input derivation (`DerivedPathMap<StringSet>`).
///
/// Empty nodes (neither direct outputs nor non-empty dynamic children) are
/// omitted by [`Derivation::write_aterm`] and [`Derivation::references`]
/// because Nix rejects empty `inputDrvs` entries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct InputNode {
  /// Direct output names needed from this derivation.
  pub outputs:  BTreeSet<String>,
  /// Dynamic child outputs needed from derivations produced by this
  /// derivation's outputs.
  pub children: BTreeMap<String, Self>,
}

impl InputNode {
  /// Require direct output `name`.
  #[must_use]
  pub fn output(name: impl Into<String>) -> Self {
    Self {
      outputs:  BTreeSet::from([name.into()]),
      children: BTreeMap::new(),
    }
  }

  /// Require `output` of the derivation produced as output `of`.
  #[must_use]
  pub fn dynamic(of: impl Into<String>, output: impl Into<String>) -> Self {
    Self {
      outputs:  BTreeSet::new(),
      children: BTreeMap::from([(of.into(), Self::output(output))]),
    }
  }

  /// Merge another requirement tree into this one.
  pub fn merge(&mut self, other: Self) {
    self.outputs.extend(other.outputs);
    for (name, child) in other.children {
      if !child.is_empty() {
        self.children.entry(name).or_default().merge(child);
      }
    }
  }

  /// Whether this node requires no outputs at all.
  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.outputs.is_empty() && self.children.values().all(Self::is_empty)
  }

  /// Whether this node requests any non-empty dynamic derivation outputs.
  #[must_use]
  pub fn is_dynamic(&self) -> bool {
    self.children.values().any(|child| !child.is_empty())
  }
}

/// A Nix derivation (`Derivation`), serializable to canonical `ATerm`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Derivation {
  /// Declared outputs keyed by output name.
  pub outputs:    BTreeMap<String, Output>,
  /// Input derivations keyed by `.drv` store path.
  pub input_drvs: BTreeMap<StorePath, InputNode>,
  /// Input source store paths.
  pub input_srcs: BTreeSet<StorePath>,
  /// Target system string (e.g. `x86_64-linux` or `builtin`).
  pub system:     String,
  /// Builder executable path or `builtin:*` name.
  pub builder:    String,
  /// Arguments passed to `builder`.
  pub args:       Vec<String>,
  /// Environment variables passed to `builder` (values may be arbitrary bytes).
  pub env:        BTreeMap<String, Vec<u8>>,
}

impl Derivation {
  /// Whether any input derivation uses dynamic derivation outputs
  /// (`xp-dyn-drv`).
  #[must_use]
  pub fn is_dynamic(&self) -> bool {
    self.input_drvs.values().any(InputNode::is_dynamic)
  }

  /// Append Nix's canonical `ATerm` representation (`derivation::unparse`) to
  /// `out`.
  pub fn write_aterm(&self, out: &mut Vec<u8>) {
    self.write_aterm_to(out);
  }

  /// Serialize this derivation to canonical `ATerm` bytes
  /// (`derivation::unparse`).
  #[must_use]
  pub fn to_aterm(&self) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    self.write_aterm(&mut out);
    out
  }

  /// Sorted store-path references of the `.drv` file (non-empty `input_drvs`
  /// union `input_srcs`).
  #[must_use]
  pub fn references(&self) -> Vec<StorePath> {
    let mut refs = self.input_srcs.clone();
    refs.extend(
      self
        .input_drvs
        .iter()
        .filter(|(_, node)| !node.is_empty())
        .map(|(path, _)| path.clone()),
    );
    refs.into_iter().collect()
  }

  /// Store path of `<name>.drv` in `/nix/store` (`computeStorePath`).
  ///
  /// # Errors
  ///
  /// Returns [`BuildError`] if `name` or `<name>.drv` is not a valid
  /// store-path name.
  pub fn store_path(&self, name: &str) -> Result<StorePath, BuildError> {
    self.store_path_in(&StoreDir::default(), name)
  }

  /// Store path of `<name>.drv` in `dir` (`computeStorePath`).
  ///
  /// All store paths in `outputs`, `input_drvs`, and `input_srcs` must belong
  /// to `dir`.
  ///
  /// # Errors
  ///
  /// Returns [`BuildError`] if `name` or `<name>.drv` is not a valid
  /// store-path name.
  pub fn store_path_in(&self, dir: &StoreDir, name: &str) -> Result<StorePath, BuildError> {
    validate_name(name).map_err(|source| {
      BuildError {
        name: name.to_owned(),
        source,
      }
    })?;
    let drv_name = format!("{name}.drv");
    validate_name(&drv_name).map_err(|source| {
      BuildError {
        name: drv_name.clone(),
        source,
      }
    })?;
    let mut hasher = Sha256::new();
    self.write_aterm_to(&mut hasher);
    let references = self.references();
    ContentAddressed::Text {
      sha256:     hasher.finalize(),
      references: &references,
    }
    .store_path_in(dir, &drv_name)
  }

  fn write_aterm_to<S: AtermSink>(&self, out: &mut S) {
    if self.is_dynamic() {
      out.extend(b"DrvWithVersion(\"xp-dyn-drv\",");
    } else {
      out.extend(b"Derive(");
    }

    write_list(out, &self.outputs, |buf, (name, output)| {
      buf.push(b'(');
      write_string(buf, name.as_bytes());
      buf.push(b',');
      write_output(buf, output);
      buf.push(b')');
    });

    out.push(b',');
    write_list(
      out,
      self.input_drvs.iter().filter(|(_, node)| !node.is_empty()),
      |buf, (path, node)| {
        buf.push(b'(');
        write_string(buf, path.as_str().as_bytes());
        buf.push(b',');
        write_node(buf, node);
        buf.push(b')');
      },
    );

    out.push(b',');
    write_list(out, &self.input_srcs, |buf, path| {
      write_string(buf, path.as_str().as_bytes());
    });

    out.push(b',');
    write_string(out, self.system.as_bytes());
    out.push(b',');
    write_string(out, self.builder.as_bytes());
    out.push(b',');
    write_list(out, &self.args, |buf, arg| {
      write_string(buf, arg.as_bytes());
    });

    out.push(b',');
    write_list(out, &self.env, |buf, (key, value)| {
      buf.push(b'(');
      write_string(buf, key.as_bytes());
      buf.push(b',');
      write_string(buf, value);
      buf.push(b')');
    });

    out.push(b')');
  }
}

/// Content-addressed build placeholder, displayed as `/<nixbase32>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Placeholder([u8; 32]);

impl Placeholder {
  /// Own-output placeholder (`hashPlaceholder`) for a floating CA derivation
  /// output.
  #[must_use]
  pub fn own(output: &str) -> Self {
    let mut hasher = Sha256::new();
    hasher.update(b"nix-output:");
    hasher.update(output.as_bytes());
    Self(hasher.finalize())
  }

  /// Upstream CA output placeholder (`DownstreamPlaceholder::unknownCaOutput`).
  #[must_use]
  pub fn from_drv(drv: &DrvPath, output: &str) -> Self {
    unknown_ca_output_from_parts(drv.hash(), drv.drv_name(), output)
  }

  /// Upstream CA output placeholder (`DownstreamPlaceholder::unknownCaOutput`),
  /// or `None` if `drv` does not have a valid derivation name before `.drv`.
  #[must_use]
  pub fn unknown_ca_output(drv: &StorePath, output: &str) -> Option<Self> {
    let drv_name = drv
      .name()
      .strip_suffix(".drv")
      .filter(|name| validate_name(name).is_ok())?;
    Some(unknown_ca_output_from_parts(drv.hash(), drv_name, output))
  }

  /// Dynamic-derivation output placeholder
  /// (`DownstreamPlaceholder::unknownDerivation`).
  #[must_use]
  pub fn unknown_derivation(&self, output: &str) -> Self {
    let compressed = compress_hash::<DIGEST_SIZE>(&self.0);
    let encoded = nixbase32::encode(&compressed);
    let mut hasher = Sha256::new();
    hasher.update(b"nix-computed-output:");
    hasher.update(encoded.as_bytes());
    hasher.update(b":");
    hasher.update(output.as_bytes());
    Self(hasher.finalize())
  }

  /// Raw SHA-256 digest of the placeholder.
  #[must_use]
  pub const fn digest(&self) -> [u8; 32] {
    self.0
  }
}

impl fmt::Display for Placeholder {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "/{}", nixbase32::encode(&self.0))
  }
}

fn unknown_ca_output_from_parts(hash: &str, drv_name: &str, output: &str) -> Placeholder {
  let mut hasher = Sha256::new();
  hasher.update(b"nix-upstream-output:");
  hasher.update(hash.as_bytes());
  hasher.update(b":");
  hasher.update(drv_name.as_bytes());
  if output != "out" {
    hasher.update(b"-");
    hasher.update(output.as_bytes());
  }
  Placeholder(hasher.finalize())
}

trait AtermSink {
  fn push(&mut self, byte: u8);
  fn extend(&mut self, bytes: &[u8]);
}

impl AtermSink for Vec<u8> {
  fn push(&mut self, byte: u8) {
    Self::push(self, byte);
  }

  fn extend(&mut self, bytes: &[u8]) {
    self.extend_from_slice(bytes);
  }
}

impl AtermSink for Sha256 {
  fn push(&mut self, byte: u8) {
    self.update([byte]);
  }

  fn extend(&mut self, bytes: &[u8]) {
    self.update(bytes);
  }
}

const fn content_address_mode(content: &ContentAddress) -> (HashMode, &[u8]) {
  match *content {
    ContentAddress::Flat(ref hash) => (HashMode::Flat(hash.algorithm()), hash.digest()),
    ContentAddress::Recursive(ref hash) => (HashMode::Recursive(hash.algorithm()), hash.digest()),
    ContentAddress::Text(ref digest) => (HashMode::Text, digest),
  }
}

fn write_output<S: AtermSink>(out: &mut S, output: &Output) {
  match *output {
    Output::InputAddressed(ref path) => {
      write_string(out, path.as_str().as_bytes());
      out.extend(b",\"\",\"\"");
    },
    Output::Fixed { ref path, content } => {
      let (mode, digest) = content_address_mode(&content);
      write_string(out, path.as_str().as_bytes());
      out.push(b',');
      write_string(out, mode.as_str().as_bytes());
      out.push(b',');
      write_hex_string(out, digest);
    },
    Output::Floating(mode) => {
      out.extend(b"\"\",");
      write_string(out, mode.as_str().as_bytes());
      out.extend(b",\"\"");
    },
    Output::Impure(mode) => {
      out.extend(b"\"\",");
      write_string(out, mode.as_str().as_bytes());
      out.extend(b",\"impure\"");
    },
    Output::Deferred => out.extend(b"\"\",\"\",\"\""),
  }
}

fn write_hex_string<S: AtermSink>(out: &mut S, bytes: &[u8]) {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  out.push(b'"');
  for &byte in bytes {
    out.extend(&[HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0x0F)]]);
  }
  out.push(b'"');
}

fn write_string<S: AtermSink>(out: &mut S, bytes: &[u8]) {
  out.push(b'"');
  let mut start = 0;
  for (index, &byte) in bytes.iter().enumerate() {
    let escaped: &[u8] = match byte {
      b'"' => b"\\\"",
      b'\\' => b"\\\\",
      b'\n' => b"\\n",
      b'\r' => b"\\r",
      b'\t' => b"\\t",
      _ => continue,
    };
    if start < index {
      out.extend(&bytes[start..index]);
    }
    out.extend(escaped);
    start = index + 1;
  }
  if start < bytes.len() {
    out.extend(&bytes[start..]);
  }
  out.push(b'"');
}

fn write_list<S: AtermSink, T>(
  out: &mut S,
  items: impl IntoIterator<Item = T>,
  mut item: impl FnMut(&mut S, T),
) {
  out.push(b'[');
  for (index, value) in items.into_iter().enumerate() {
    if index > 0 {
      out.push(b',');
    }
    item(out, value);
  }
  out.push(b']');
}

fn write_node<S: AtermSink>(out: &mut S, node: &InputNode) {
  let write_outputs = |buf: &mut S| {
    write_list(buf, &node.outputs, |inner, name| {
      write_string(inner, name.as_bytes());
    });
  };
  let mut children = node
    .children
    .iter()
    .filter(|(_, child)| !child.is_empty())
    .peekable();
  if children.peek().is_none() {
    write_outputs(out);
    return;
  }
  out.push(b'(');
  write_outputs(out);
  out.push(b',');
  write_list(out, children, |buf, (name, child)| {
    buf.push(b'(');
    write_string(buf, name.as_bytes());
    buf.push(b',');
    write_node(buf, child);
    buf.push(b')');
  });
  out.push(b')');
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    hash::Hash,
    store_path::{
      ParseStorePathError,
      build_text_path,
    },
  };

  #[test]
  fn golden_nix_ca_derivation_aterm_and_store_path() {
    let drv = Derivation {
      outputs:    BTreeMap::from([(
        "out".to_owned(),
        Output::Floating(HashMode::Recursive(Algorithm::Sha256)),
      )]),
      input_drvs: BTreeMap::new(),
      input_srcs: BTreeSet::new(),
      system:     "x86_64-linux".to_owned(),
      builder:    "/bin/sh".to_owned(),
      args:       vec!["-c".to_owned(), "a\"b\\c\nd\re\tf".to_owned()],
      env:        BTreeMap::from([
        ("builder".to_owned(), b"/bin/sh".to_vec()),
        ("name".to_owned(), b"demo".to_vec()),
        (
          "out".to_owned(),
          Placeholder::own("out").to_string().into_bytes(),
        ),
        ("outputHashAlgo".to_owned(), b"sha256".to_vec()),
        ("outputHashMode".to_owned(), b"recursive".to_vec()),
        ("system".to_owned(), b"x86_64-linux".to_vec()),
      ]),
    };

    let expected_aterm = concat!(
      r#"Derive([("out","","r:sha256","")],[],[],"x86_64-linux","/bin/sh","#,
      r#"["-c","a\"b\\c\nd\re\tf"],"#,
      r#"[("builder","/bin/sh"),("name","demo"),"#,
      r#"("out","/1rz4g4znpzjwh1xymhjpm42vipw92pr73vdgl6xs1hycac8kf2n9"),"#,
      r#"("outputHashAlgo","sha256"),("outputHashMode","recursive"),"#,
      r#"("system","x86_64-linux")])"#,
    );
    assert_eq!(drv.to_aterm(), expected_aterm.as_bytes());
    assert_eq!(
      drv.store_path("demo").unwrap().as_str(),
      "/nix/store/86vcgljk2nvlfsxhdq3gyi8q9d17db4a-demo.drv"
    );
  }

  #[test]
  fn output_variants_and_hash_mode_display() {
    assert_eq!(HashMode::Flat(Algorithm::Sha1).to_string(), "sha1");
    assert_eq!(HashMode::Flat(Algorithm::Sha256).to_string(), "sha256");
    assert_eq!(HashMode::Flat(Algorithm::Sha512).to_string(), "sha512");
    assert_eq!(HashMode::Recursive(Algorithm::Sha1).to_string(), "r:sha1");
    assert_eq!(
      HashMode::Recursive(Algorithm::Sha256).to_string(),
      "r:sha256"
    );
    assert_eq!(
      HashMode::Recursive(Algorithm::Sha512).to_string(),
      "r:sha512"
    );
    assert_eq!(HashMode::Text.to_string(), "text:sha256");

    let ia = "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-ia"
      .parse::<StorePath>()
      .unwrap();
    let digest = [0xAB_u8; 32];
    let flat_ca = ContentAddress::Flat(Hash::Sha256(digest));
    let nar_ca = ContentAddress::Recursive(Hash::Sha256(digest));
    let txt_ca = ContentAddress::Text(digest);
    let flat_path = flat_ca.store_path("flat").unwrap();
    let nar_path = nar_ca.store_path("nar").unwrap();
    let txt_path = txt_ca.store_path("txt").unwrap();
    let fixed_flat = Output::fixed("flat", flat_ca).unwrap();
    let fixed_nar = Output::fixed("nar", nar_ca).unwrap();
    let fixed_text = Output::fixed("txt", txt_ca).unwrap();
    assert_eq!(fixed_flat, Output::Fixed {
      path:    flat_path.clone(),
      content: flat_ca,
    });

    let drv = Derivation {
      outputs: BTreeMap::from([
        ("a_ia".to_owned(), Output::InputAddressed(ia.clone())),
        ("b_flat".to_owned(), fixed_flat),
        ("c_nar".to_owned(), fixed_nar),
        ("d_txt".to_owned(), fixed_text),
        (
          "e_flt".to_owned(),
          Output::Floating(HashMode::Flat(Algorithm::Sha512)),
        ),
        ("f_imp".to_owned(), Output::Impure(HashMode::Text)),
        ("g_def".to_owned(), Output::Deferred),
      ]),
      system: "builtin".to_owned(),
      builder: "builtin:fetchurl".to_owned(),
      env: BTreeMap::from([("bin".to_owned(), vec![0xFF, b'\n'])]),
      ..Derivation::default()
    };

    let hex = "ab".repeat(32);
    let mut expected = format!(
      "Derive([(\"a_ia\",\"{ia}\",\"\",\"\"),(\"b_flat\",\"{flat_path}\",\"sha256\",\"{hex}\"),(\"\
       c_nar\",\"{nar_path}\",\"r:sha256\",\"{hex}\"),(\"d_txt\",\"{txt_path}\",\"text:sha256\",\"\
       {hex}\"),(\"e_flt\",\"\",\"sha512\",\"\"),(\"f_imp\",\"\",\"text:sha256\",\"impure\"),(\"\
       g_def\",\"\",\"\",\"\")],[],[],\"builtin\",\"builtin:fetchurl\",[],[(\"bin\",\"",
    )
    .into_bytes();
    expected.extend_from_slice(&[0xFF, b'\\', b'n']);
    expected.extend_from_slice(b"\")])");
    assert_eq!(drv.to_aterm(), expected);
  }

  #[test]
  fn dynamic_nodes_pruning_merge_references_and_store_dir() {
    let drv_a = "/nix/store/j56sf12rxpcv5swr14vsjn5cwm6bj03h-foo.drv"
      .parse::<StorePath>()
      .unwrap();
    let drv_empty = "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-empty.drv"
      .parse::<StorePath>()
      .unwrap();

    // Empty children do not trigger xp-dyn-drv, and empty InputNodes are
    // omitted from both ATerm and references().
    let mut dead_child = InputNode::output("out");
    dead_child
      .children
      .insert("unused".to_owned(), InputNode::default());
    assert!(!dead_child.is_dynamic());

    let mut drv = Derivation {
      outputs:    BTreeMap::from([("out".to_owned(), Output::Deferred)]),
      input_drvs: BTreeMap::from([
        (drv_a.clone(), dead_child),
        (drv_empty, InputNode::default()),
      ]),
      input_srcs: BTreeSet::from([drv_a.clone()]),
      system:     "x86_64-linux".to_owned(),
      builder:    "/bin/sh".to_owned(),
      args:       Vec::new(),
      env:        BTreeMap::new(),
    };
    assert!(!drv.is_dynamic());
    assert_eq!(drv.references(), vec![drv_a.clone()]);
    assert_eq!(
      drv.to_aterm(),
      format!(
        concat!(
          r#"Derive([("out","","","")],[("{drv_a}",["out"])],["{drv_a}"],"#,
          r#""x86_64-linux","/bin/sh",[],[])"#,
        ),
        drv_a = drv_a
      )
      .as_bytes()
    );

    let mut deep = InputNode::output("out");
    deep.merge(InputNode::dynamic("lvl1", "a"));
    let mut lvl2 = InputNode::default();
    lvl2
      .children
      .insert("lvl1".to_owned(), InputNode::dynamic("lvl2", "b"));
    deep.merge(lvl2);
    drv.input_drvs.insert(drv_a.clone(), deep);
    assert!(drv.is_dynamic());
    let dyn_aterm = String::from_utf8(drv.to_aterm()).unwrap();
    assert_eq!(
      dyn_aterm,
      format!(
        concat!(
          r#"DrvWithVersion("xp-dyn-drv",[("out","","","")],"#,
          r#"[("{drv_a}",(["out"],[("lvl1",(["a"],[("lvl2",["b"])]))]))],"#,
          r#"["{drv_a}"],"x86_64-linux","/bin/sh",[],[])"#,
        ),
        drv_a = drv_a
      )
    );
    assert_eq!(
      drv.store_path("dyn").unwrap(),
      build_text_path("dyn.drv", dyn_aterm.as_bytes(), &drv.references()).unwrap()
    );

    let custom_dir = StoreDir::new("/alt/store").unwrap();
    let custom_drv = Derivation {
      outputs: BTreeMap::from([("out".to_owned(), Output::Deferred)]),
      system: "x86_64-linux".to_owned(),
      builder: "/bin/sh".to_owned(),
      ..Derivation::default()
    };
    let custom_path = custom_drv.store_path_in(&custom_dir, "demo").unwrap();
    assert!(custom_path.as_str().starts_with("/alt/store/"));
    assert!(custom_path.as_str().ends_with("-demo.drv"));

    for bad in ["", ".", "..", ".-bad", "..-bad"] {
      assert!(custom_drv.store_path(bad).is_err(), "{bad:?}");
    }
    let too_long = "a".repeat(208);
    assert_eq!(
      custom_drv.store_path(&too_long).unwrap_err().source,
      ParseStorePathError::Length
    );
  }

  #[test]
  fn placeholders_match_nix_vectors() {
    let own = Placeholder::own("out");
    assert_eq!(
      own.to_string(),
      "/1rz4g4znpzjwh1xymhjpm42vipw92pr73vdgl6xs1hycac8kf2n9"
    );
    assert_eq!(own.digest(), Sha256::hash(b"nix-output:out"));

    // Upstream Nix DownstreamPlaceholder test vectors.
    let upstream_foo = "/nix/store/g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo.drv"
      .parse::<StorePath>()
      .unwrap();
    let upstream_foo_drv_path = DrvPath::try_from(upstream_foo.clone()).unwrap();
    assert_eq!(
      Placeholder::unknown_ca_output(&upstream_foo, "out")
        .unwrap()
        .to_string(),
      "/0c6rn30q4frawknapgwq386zq358m8r6msvywcvc89n6m5p2dgbz"
    );
    assert_eq!(
      Placeholder::from_drv(&upstream_foo_drv_path, "out"),
      Placeholder::unknown_ca_output(&upstream_foo, "out").unwrap()
    );
    let upstream_foo_drv = "/nix/store/g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo.drv.drv"
      .parse::<StorePath>()
      .unwrap();
    let dynamic_drv = Placeholder::unknown_ca_output(&upstream_foo_drv, "out").unwrap();
    assert_eq!(
      dynamic_drv.to_string(),
      "/0glc0ffbbgasr1xxp7lbjwhdxqah2znyzvlmvmsg84fl8c91p25r"
    );
    assert_eq!(
      dynamic_drv.unknown_derivation("out").to_string(),
      "/0gn6agqxjyyalf0dpihgyf49xq5hqxgw100f0wydnj6yqrhqsb3w"
    );

    let foo = "/nix/store/j56sf12rxpcv5swr14vsjn5cwm6bj03h-foo.drv"
      .parse::<StorePath>()
      .unwrap();
    let foo_drv = DrvPath::try_from(foo.clone()).unwrap();
    assert_eq!(
      Placeholder::unknown_ca_output(&foo, "dev")
        .unwrap()
        .to_string(),
      "/0nr45p69vn6izw9446wsh9bng9nndhvn19kpsm4n96a5mycw0s4z"
    );
    assert_eq!(
      Placeholder::from_drv(&foo_drv, "dev"),
      Placeholder::unknown_ca_output(&foo, "dev").unwrap()
    );

    let producer = "/nix/store/3jgwk7rz6mygkb5fm1hg4il9fkqycx98-npm-deps.drv.drv"
      .parse::<DrvPath>()
      .unwrap();
    assert_eq!(
      Placeholder::from_drv(&producer, "out")
        .unknown_derivation("out")
        .to_string(),
      "/15pmch2ksk2zlnncmqphxzz713q8ssvl0bwgkn9822ycxwgq4zhp"
    );

    for bad in [
      "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-not-a-drv",
      "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-.drv",
      "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-..drv",
      "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-...drv",
    ] {
      let path = bad.parse::<StorePath>().unwrap();
      assert!(
        Placeholder::unknown_ca_output(&path, "out").is_none(),
        "{bad}"
      );
    }
  }
}
