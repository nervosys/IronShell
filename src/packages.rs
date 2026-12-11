//! IronShell Package Management
//!
//! This module provides package management capabilities including:
//! - Package registry integration
//! - Dependency resolution
//! - Version management
//!
//! `import` and `export` of `.ish` files are implemented in
//! `crate::module_loader`; package-name imports (`pkg:`) are not wired to it yet.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

/// The builtin name on errors from this module. `RegistryClient` serves several
/// builtins (the `marketplace_*` family), so the errors name the module instead.
const BUILTIN: &str = "pkg";

/// The hint for an upstream registry failure. The shell's own policy refusals
/// have their own hints; a registry that answers badly gets this one.
#[cfg(not(target_arch = "wasm32"))]
const REGISTRY_HINT: &str =
    "the registry refused the request or could not be reached; check the network and IRONSHELL_REGISTRY_TOKEN, then retry";

/// An upstream registry failure (`E_IO`): the registry, not the shell's
/// policy, failed the request.
#[cfg(not(target_arch = "wasm32"))]
fn registry_refused(message: String) -> anyhow::Error {
    crate::safety::io_fault(BUILTIN, &message, REGISTRY_HINT)
}

/// The registry's answer that a package does not exist (`E_NOT_FOUND`).
///
/// `builtins.rs` (`registry_says_absent`) tells an absent package from an
/// unreachable registry by this code, so `marketplace_install` and
/// `marketplace_info` depend on it being `E_NOT_FOUND`.
#[cfg(not(target_arch = "wasm32"))]
fn registry_absent(name: &str) -> anyhow::Error {
    use crate::safety::{ErrorCode, SafetyError};
    anyhow::Error::new(SafetyError {
        code: ErrorCode::NotFound,
        message: format!("package '{name}' not found in registry"),
        builtin: BUILTIN.to_string(),
        hint: "list the registry's packages with marketplace.search and use a name from it"
            .to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "an existing package".to_string(),
        got: name.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// Publishing or yanking without a registry token (`E_BAD_STATE`): no policy
/// refused it, the environment lacks the credential.
#[cfg(not(target_arch = "wasm32"))]
fn auth_required() -> anyhow::Error {
    use crate::safety::{ErrorCode, SafetyError};
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadState,
        message: format!("{BUILTIN}: authentication required; no registry token is set"),
        builtin: BUILTIN.to_string(),
        hint: "set IRONSHELL_REGISTRY_TOKEN or IRONSHELL_TOKEN in the environment, then retry"
            .to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "IRONSHELL_REGISTRY_TOKEN or IRONSHELL_TOKEN".to_string(),
        got: "neither set".to_string(),
        extra: serde_json::Map::new(),
    })
}

/// The wasm build has no HTTP client (`E_UNIMPLEMENTED`).
#[cfg(target_arch = "wasm32")]
fn wasm_unavailable() -> anyhow::Error {
    crate::safety::unimplemented(
        BUILTIN,
        "the package registry is not available in a wasm build",
        "use a native build of ish to reach the package registry",
    )
}

/// Package manifest (ironshell.toml)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageManifest {
    pub package: PackageInfo,
    #[serde(default)]
    pub dependencies: HashMap<String, Dependency>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageInfo {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub authors: Vec<String>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub repository: Option<String>,
    /// Main entry point (default: "main.ish")
    #[serde(default = "default_main")]
    pub main: String,
}

fn default_main() -> String {
    "main.ish".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Dependency {
    /// Simple version string: "1.0"
    Version(String),
    /// Detailed dependency spec
    Detailed(DependencySpec),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencySpec {
    pub version: String,
    #[serde(default)]
    pub git: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub optional: bool,
}

/// Package registry client
#[derive(Debug, Clone)]
pub struct PackageRegistry {
    /// Registry URL
    pub url: String,
    /// Local cache directory
    pub cache_dir: PathBuf,
}

impl Default for PackageRegistry {
    fn default() -> Self {
        // The shell's cache directory, which IRONSHELL_CACHE_HOME moves.
        let cache_dir = crate::config::ShellConfig::cache_dir().join("packages");

        Self {
            url: "https://packages.nervosys.ai".to_string(),
            cache_dir,
        }
    }
}

impl PackageRegistry {
    /// Resolve a package name to a local path
    pub fn resolve(&self, package: &str) -> Result<PathBuf> {
        // Parse package spec: "name" or "name@version"
        let (name, version) = if let Some(idx) = package.find('@') {
            (&package[..idx], Some(&package[idx + 1..]))
        } else {
            (package, None)
        };

        // Check local cache first
        let pkg_dir = self.cache_dir.join(name);
        if let Some(ver) = version {
            let versioned_dir = pkg_dir.join(ver);
            if versioned_dir.exists() {
                return Ok(versioned_dir);
            }
        } else if pkg_dir.exists() {
            // Find latest version
            if let Some(latest) = self.find_latest_version(&pkg_dir)? {
                return Ok(pkg_dir.join(latest));
            }
        }

        // Package not found locally - would need to fetch from registry
        Err(anyhow!(
            "package '{}' not found. Install with: ish pkg install {}",
            package,
            package
        ))
    }

    /// Find the latest version in a package directory
    fn find_latest_version(&self, pkg_dir: &Path) -> Result<Option<String>> {
        let mut versions: Vec<semver::Version> = Vec::new();

        for entry in fs::read_dir(pkg_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                if let Ok(ver) = semver::Version::parse(&entry.file_name().to_string_lossy()) {
                    versions.push(ver);
                }
            }
        }

        versions.sort();
        Ok(versions.last().map(|v| v.to_string()))
    }

    /// List installed packages
    pub fn list_installed(&self) -> Result<Vec<(String, Vec<String>)>> {
        let mut packages = Vec::new();

        if !self.cache_dir.exists() {
            return Ok(packages);
        }

        for entry in fs::read_dir(&self.cache_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                let name = entry.file_name().to_string_lossy().to_string();
                let mut versions = Vec::new();

                for ver_entry in fs::read_dir(entry.path())? {
                    let ver_entry = ver_entry?;
                    if ver_entry.file_type()?.is_dir() {
                        versions.push(ver_entry.file_name().to_string_lossy().to_string());
                    }
                }

                if !versions.is_empty() {
                    packages.push((name, versions));
                }
            }
        }

        Ok(packages)
    }
}

// ===================== Registry HTTP Client =====================

/// Response types from the packages.nervosys.ai registry API.
///
/// The registry (`infra/aws/lambda`) answers in three shapes, all read into this
/// one: a search or list item names its newest version `latest_version`; a
/// package's detail has no top-level version and lists every version, each with
/// its digest, in `versions`; a version's own record has `version` and
/// `checksum`. Authors come as `authors`. [`RegistryPackage::settle`] fills
/// `version`, `checksum` and `author` from the others.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryPackage {
    pub name: String,
    #[serde(default, alias = "latest_version")]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub authors: Vec<String>,
    #[serde(default)]
    pub versions: Vec<RegistryVersion>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub downloads: i64,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub checksum: Option<String>,
}

/// One entry of a package detail's `versions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryVersion {
    pub version: String,
    #[serde(default)]
    pub checksum: Option<String>,
}

impl RegistryPackage {
    /// Fill `version` (the newest of `versions` by semver precedence when the
    /// record has none; the registry lists them in text order, where 1.9.0
    /// follows 1.10.0), `checksum` (that version's digest) and `author`.
    pub fn settle(mut self) -> Self {
        if self.version.is_empty() {
            let newest = self
                .versions
                .iter()
                .map(|v| v.version.as_str())
                .max_by(
                    |a, b| match (semver::Version::parse(a), semver::Version::parse(b)) {
                        (Ok(x), Ok(y)) => x.cmp(&y),
                        (Ok(_), Err(_)) => std::cmp::Ordering::Greater,
                        (Err(_), Ok(_)) => std::cmp::Ordering::Less,
                        (Err(_), Err(_)) => a.cmp(b),
                    },
                );
            if let Some(v) = newest {
                self.version = v.to_string();
            }
        }
        if self.checksum.is_none() {
            self.checksum = self.checksum_of(&self.version.clone()).map(str::to_string);
        }
        if self.author.is_empty() {
            self.author = self.authors.join(", ");
        }
        self
    }

    /// The digest the registry published for `version`: the record's own when
    /// it is that version's record, else the matching entry of `versions`.
    pub fn checksum_of(&self, version: &str) -> Option<&str> {
        if version == self.version {
            if let Some(c) = self.checksum.as_deref() {
                return Some(c);
            }
        }
        self.versions
            .iter()
            .find(|v| v.version == version)
            .and_then(|v| v.checksum.as_deref())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrySearchResponse {
    #[serde(default)]
    pub packages: Vec<RegistryPackage>,
    #[serde(default)]
    pub total: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryListResponse {
    #[serde(default)]
    pub packages: Vec<RegistryPackage>,
    #[serde(default)]
    pub next_token: Option<String>,
}

/// HTTP client for the IronShell package registry at packages.nervosys.ai
#[derive(Debug, Clone)]
pub struct RegistryClient {
    /// Base URL (e.g. "https://packages.nervosys.ai")
    pub base_url: String,
    /// Registry name (e.g. "ironshell")
    pub registry: String,
    /// Local cache directory
    pub cache_dir: PathBuf,
}

/// The registry the marketplace builtins use when [`REGISTRY_URL_ENV`] is unset.
pub const DEFAULT_REGISTRY_URL: &str = "https://packages.nervosys.ai";

/// The variable an operator sets to use another registry, such as a mirror or
/// a local test server. An agent cannot set it (`set_env` refuses every
/// `IRONSHELL_*` name), and the registry token is sent to whatever it names.
pub const REGISTRY_URL_ENV: &str = "IRONSHELL_REGISTRY_URL";

/// The registry base URL: [`REGISTRY_URL_ENV`] when set, else the default.
/// It must be `https`, or `http` to a loopback host (`localhost`, `127.0.0.0/8`,
/// `::1`), with no user, password, query or fragment; anything else is
/// E_BAD_ARG naming the variable, before any request. A trailing `/` is dropped.
pub fn registry_url(builtin: &str) -> Result<String> {
    match std::env::var(REGISTRY_URL_ENV) {
        Ok(raw) if !raw.is_empty() => checked_registry_url(builtin, &raw),
        _ => Ok(DEFAULT_REGISTRY_URL.to_string()),
    }
}

/// The check [`registry_url`] applies to a value of [`REGISTRY_URL_ENV`].
fn checked_registry_url(builtin: &str, raw: &str) -> Result<String> {
    let url = url::Url::parse(raw).ok();
    // A URL that carries a user or password is not echoed back.
    let shown = match &url {
        Some(u) if !u.username().is_empty() || u.password().is_some() => {
            format!("{REGISTRY_URL_ENV} holding a URL with a user or password")
        }
        _ => format!("{REGISTRY_URL_ENV}={raw:?}"),
    };
    let bad = || {
        crate::safety::bad_arg_with_hint(
            builtin,
            &format!(
                "{REGISTRY_URL_ENV} as an https URL, or http to a loopback host, with no user, password, query or fragment, or unset"
            ),
            &shown,
            &format!("whoever starts the shell sets it; remove it to use {DEFAULT_REGISTRY_URL}"),
        )
    };
    let url = url.ok_or_else(bad)?;
    let loopback = match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    let scheme_ok = match url.scheme() {
        "https" => url.host().is_some(),
        "http" => loopback,
        _ => false,
    };
    if !scheme_ok
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(bad());
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

impl RegistryClient {
    /// The client for the configured registry ([`registry_url`]).
    pub fn configured(builtin: &str) -> Result<Self> {
        Ok(Self {
            base_url: registry_url(builtin)?,
            ..Self::default()
        })
    }
}

impl Default for RegistryClient {
    fn default() -> Self {
        // The shell's cache directory, which IRONSHELL_CACHE_HOME moves.
        let cache_dir = crate::config::ShellConfig::cache_dir().join("packages");

        Self {
            base_url: DEFAULT_REGISTRY_URL.to_string(),
            registry: "ironshell".to_string(),
            cache_dir,
        }
    }
}

/// Largest JSON body the registry is read as. A search or a package record is
/// a few kilobytes; a server that sends megabytes is not answering the query.
#[cfg(not(target_arch = "wasm32"))]
const MAX_JSON_BYTES: u64 = 4 * 1024 * 1024;

/// Largest package archive, in either direction.
#[cfg(not(target_arch = "wasm32"))]
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// Default maximum uncompressed bytes accepted when unpacking a package
/// tarball (256 MiB). `IRONSHELL_EXTRACT_MAX_BYTES` overrides it.
const DEFAULT_MAX_EXTRACT_BYTES: u64 = 256 * 1024 * 1024;

/// Default maximum archive entries accepted when unpacking a package tarball.
/// `IRONSHELL_EXTRACT_MAX_ENTRIES` overrides it.
const DEFAULT_MAX_EXTRACT_ENTRIES: usize = 10_000;

fn extract_max_bytes() -> u64 {
    std::env::var("IRONSHELL_EXTRACT_MAX_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_MAX_EXTRACT_BYTES)
}

fn extract_max_entries() -> usize {
    std::env::var("IRONSHELL_EXTRACT_MAX_ENTRIES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_EXTRACT_ENTRIES)
}

/// Format a URL for an error message without ever echoing embedded userinfo
/// (`user:pass@host` or `user@host`).
#[cfg(not(target_arch = "wasm32"))]
fn redact_url_for_error(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) if !u.username().is_empty() || u.password().is_some() => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            format!("{:?} (credentials omitted)", u.as_str())
        }
        Ok(_) => format!("{raw:?}"),
        Err(_) if raw.contains('@') => "a malformed URL with credentials".to_string(),
        Err(_) => format!("{raw:?}"),
    }
}

/// A validated registry or archive download URL with optional DNS pinning
/// (present for domain hosts so reqwest cannot rebind DNS between validation
/// and connection).
#[cfg(not(target_arch = "wasm32"))]
struct PinnedUrl {
    url: url::Url,
    pin: Option<(String, Vec<std::net::SocketAddr>)>,
}

/// RAII staging directory that deletes itself on drop unless disarmed.
struct StagingDir(Option<PathBuf>);

impl StagingDir {
    fn new(parent: &Path, label: &str) -> Result<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        fs::create_dir_all(parent).context("failed to create staging parent directory")?;
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = parent.join(format!(
            ".ironshell-stage-{label}-{}-{nanos}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&path).context("failed to create staging directory")?;
        Ok(Self(Some(path)))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().expect("staging dir already disarmed")
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_dir_all(p);
        }
    }
}

/// Byte-counting wrapper around a decompressor so a gzip bomb is stopped
/// mid-stream before inflating gigabytes into RAM or disk.
struct LimitedReader<R> {
    inner: R,
    limit: u64,
    read: u64,
    exceeded: std::rc::Rc<std::cell::Cell<bool>>,
}

impl<R: std::io::Read> std::io::Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.read >= self.limit {
            let mut extra = [0u8; 1];
            match self.inner.read(&mut extra)? {
                0 => return Ok(0),
                _ => {
                    self.exceeded.set(true);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "archive decompressed stream exceeded byte limit",
                    ));
                }
            }
        }
        let remaining = (self.limit - self.read).min(buf.len() as u64) as usize;
        let n = self.inner.read(&mut buf[..remaining])?;
        self.read = self.read.saturating_add(n as u64);
        Ok(n)
    }
}

/// Move every top-level entry from `src` into `dst`, merging subdirectories
/// cleanly on both Unix and Windows.
fn move_dir_contents(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).context("failed to create destination directory")?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let from_is_dir = fs::symlink_metadata(&from).is_ok_and(|m| m.file_type().is_dir());
        if let Ok(to_meta) = fs::symlink_metadata(&to) {
            let to_is_dir = to_meta.file_type().is_dir();
            if from_is_dir && to_is_dir {
                move_dir_contents(&from, &to)?;
                let _ = fs::remove_dir(&from);
                continue;
            }
            if to_is_dir {
                fs::remove_dir_all(&to)?;
            } else {
                fs::remove_file(&to).or_else(|_| fs::remove_dir(&to))?;
            }
        }
        fs::rename(&from, &to)?;
    }
    Ok(())
}

/// Atomically replace `dest` with `staged` (both on the same filesystem).
/// If `dest` already exists (re-install), it is parked at `backup` during the
/// rename and restored if the rename fails.
#[cfg(not(target_arch = "wasm32"))]
fn replace_dir_atomically(staged: &Path, dest: &Path, backup: &Path) -> Result<()> {
    let had_existing = dest.exists();
    if had_existing {
        fs::rename(dest, backup).context("failed to back up existing cached package")?;
    }
    if let Err(e) = fs::rename(staged, dest) {
        if had_existing {
            let _ = fs::rename(backup, dest);
        }
        return Err(e).context("failed to install staged package directory");
    }
    Ok(())
}

/// One path segment: non-empty, not `.` or `..`, and no separator or drive
/// colon, so that joining it onto a directory stays inside that directory.
#[cfg(not(target_arch = "wasm32"))]
fn check_segment(s: &str, what: &str) -> Result<()> {
    let ok = !s.is_empty()
        && s != "."
        && s != ".."
        && s.len() <= 128
        && !s
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':') || c.is_control());
    if ok {
        Ok(())
    } else {
        Err(crate::safety::bad_arg(
            BUILTIN,
            &format!("a {what} that is one safe path segment"),
            &format!("{s:?}"),
        ))
    }
}

/// Whether `s` has the shape of a SHA-256 digest: 64 hex digits. MD5 and every
/// other length are refused by the callers, not weakened to a prefix match.
pub(crate) fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether `bytes` hash to `expected` (a 64-hex SHA-256, case-insensitive).
/// The comparison is constant-time. Callers check the shape first.
pub(crate) fn sha256_matches(bytes: &[u8], expected: &str) -> Result<bool> {
    use ironcrypto::core_types::traits::Digest;
    let digest = ironcrypto::hash::Sha256::digest(bytes)
        .map_err(|e| crate::safety::ic_failed("marketplace install", e))?;
    Ok(ironcrypto::core_types::ct::verify(
        hex::encode(digest).as_bytes(),
        expected.to_ascii_lowercase().as_bytes(),
    ))
}

/// Read a response body, refusing one longer than `max` bytes rather than
/// buffering whatever a server chooses to send.
#[cfg(not(target_arch = "wasm32"))]
fn read_body_limited(resp: reqwest::blocking::Response, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    if let Some(len) = resp.content_length() {
        if len > max {
            return Err(crate::safety::budget_exceeded(
                BUILTIN,
                format!(
                    "registry response declares {len} bytes, larger than {max} bytes; refusing it"
                ),
                "the registry sent more than this client accepts; the response was not buffered",
            ));
        }
    }
    let mut buf = Vec::new();
    resp.take(max + 1)
        .read_to_end(&mut buf)
        .context("failed to read registry response")?;
    if buf.len() as u64 > max {
        return Err(crate::safety::budget_exceeded(
            BUILTIN,
            format!("registry response is larger than {max} bytes; refusing it"),
            "the registry sent more than this client accepts; the response was not buffered",
        ));
    }
    Ok(buf)
}

impl RegistryClient {
    /// Build the API base path: {base_url}/{registry}/api/v1
    fn api_url(&self, path: &str) -> String {
        format!("{}/{}/api/v1{}", self.base_url, self.registry, path)
    }

    /// Get the auth token from IRONSHELL_REGISTRY_TOKEN or IRONSHELL_TOKEN env var
    fn auth_token() -> Option<String> {
        std::env::var("IRONSHELL_REGISTRY_TOKEN")
            .or_else(|_| std::env::var("IRONSHELL_TOKEN"))
            .ok()
    }

    /// Build a blocking HTTP client with strict timeouts, redirects disabled,
    /// and optional DNS pinning to the validated IP addresses.
    #[cfg(not(target_arch = "wasm32"))]
    fn build_http_client(
        timeout_secs: u64,
        pin: Option<&(String, Vec<std::net::SocketAddr>)>,
    ) -> Result<reqwest::blocking::Client> {
        crate::tls::install_provider();
        let mut builder = reqwest::blocking::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(timeout_secs))
            .redirect(reqwest::redirect::Policy::none());
        if let Some((host, addrs)) = pin {
            builder = builder.resolve_to_addrs(host, addrs);
        }
        Ok(builder.build()?)
    }

    /// Refuse any HTTP 3xx redirect with `E_POLICY_DENY` before any request to
    /// the redirect target can be made (redacting credentials in `Location`).
    #[cfg(not(target_arch = "wasm32"))]
    fn check_not_redirect(resp: &reqwest::blocking::Response) -> Result<()> {
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(redact_url_for_error)
                .unwrap_or_else(|| "<missing Location>".to_string());
            return Err(crate::safety::policy_deny(
                BUILTIN,
                format!(
                    "registry returned HTTP {} redirect to {loc}; redirects are refused",
                    resp.status()
                ),
                "package registry requests do not follow HTTP redirects; nothing was downloaded or sent",
            ));
        }
        Ok(())
    }

    /// Validate a registry or archive download URL before any request:
    /// - rejects control chars and embedded credentials (never echoing creds);
    /// - requires `https`, or same-origin loopback `http` with `self.base_url`;
    /// - enforces `IRONSHELL_NET_ALLOW` whenever set;
    /// - always blocks link-local, cloud-metadata and reserved addresses (even
    ///   for same-origin URLs);
    /// - for non-same-origin URLs, blocks loopback/private addresses both
    ///   literally and after DNS resolution, and pins the resolved addresses.
    #[cfg(not(target_arch = "wasm32"))]
    fn validate_url(&self, raw: &str, allow_same_origin: bool) -> Result<PinnedUrl> {
        let shown = redact_url_for_error(raw);
        let refused_scheme = || {
            crate::safety::policy_deny(
                BUILTIN,
                format!("the registry gave a download link that is not allowed: {shown}"),
                "a package archive is fetched over https (with no embedded credentials), or from the registry itself; nothing was downloaded",
            )
        };
        if raw.chars().any(char::is_control) {
            return Err(refused_scheme());
        }
        let url = url::Url::parse(raw).map_err(|_| refused_scheme())?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(refused_scheme());
        }
        let base = url::Url::parse(&self.base_url).map_err(|_| refused_scheme())?;
        let same_origin = url.scheme() == base.scheme()
            && url.host_str().map(str::to_ascii_lowercase)
                == base.host_str().map(str::to_ascii_lowercase)
            && url.port_or_known_default() == base.port_or_known_default();
        let loopback_host = match url.host() {
            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };
        let scheme_ok = match url.scheme() {
            "https" => url.host().is_some(),
            "http" => allow_same_origin && same_origin && loopback_host,
            _ => false,
        };
        if !scheme_ok {
            return Err(refused_scheme());
        }
        let shown = redact_url_for_error(url.as_str());
        if !crate::safety::policy_permissive() {
            if let Some(allow) = crate::safety::net_allowlist() {
                if let Err(detail) =
                    crate::safety::egress_permitted(&[url.as_str().to_string()], &allow)
                {
                    return Err(crate::safety::policy_deny(
                        BUILTIN,
                        format!("registry URL {shown} denied by IRONSHELL_NET_ALLOW: {detail}"),
                        &format!(
                            "IRONSHELL_NET_ALLOW permits only: {allow}; nothing was downloaded"
                        ),
                    ));
                }
            }
        }
        match crate::security::reach_of_url(url.as_str()) {
            crate::security::Reach::Public => {}
            crate::security::Reach::Internal if allow_same_origin && same_origin => {}
            crate::security::Reach::Metadata => {
                return Err(crate::safety::policy_deny(
                    BUILTIN,
                    format!(
                        "refused registry URL {shown}: link-local or cloud-metadata address (SSRF protection)"
                    ),
                    "link-local and cloud-metadata addresses are refused in every mode; nothing was downloaded",
                ));
            }
            crate::security::Reach::Reserved => {
                return Err(crate::safety::policy_deny(
                    BUILTIN,
                    format!(
                        "refused registry URL {shown}: non-routable reserved address (SSRF protection)"
                    ),
                    "reserved and unroutable addresses are refused in every mode; nothing was downloaded",
                ));
            }
            crate::security::Reach::Internal => {
                return Err(crate::safety::policy_deny(
                    BUILTIN,
                    format!(
                        "refused cross-origin download URL {shown}: loopback or private address (SSRF protection)"
                    ),
                    "a cross-origin package download URL must target a public address; nothing was downloaded",
                ));
            }
        }
        let pin = if let Some(url::Host::Domain(domain)) = url.host() {
            use std::net::ToSocketAddrs;
            let host = domain.to_string();
            let port = url.port_or_known_default().unwrap_or(443);
            let addrs: Vec<std::net::SocketAddr> = format!("{host}:{port}")
                .to_socket_addrs()
                .map_err(|e| {
                    registry_refused(format!("could not resolve registry host {host}: {e}"))
                })?
                .collect();
            if addrs.is_empty() {
                return Err(registry_refused(format!(
                    "registry host {host} resolved to no addresses"
                )));
            }
            for addr in &addrs {
                let ip = addr.ip();
                match crate::security::reach_of_ip(&ip) {
                    crate::security::Reach::Public => {}
                    crate::security::Reach::Internal if allow_same_origin && same_origin => {}
                    crate::security::Reach::Metadata => {
                        return Err(crate::safety::policy_deny(
                            BUILTIN,
                            format!(
                                "refused registry URL {shown}: host {host} resolved to link-local or metadata address {ip} (SSRF protection)"
                            ),
                            "link-local and cloud-metadata addresses are refused in every mode; nothing was downloaded",
                        ));
                    }
                    crate::security::Reach::Reserved => {
                        return Err(crate::safety::policy_deny(
                            BUILTIN,
                            format!(
                                "refused registry URL {shown}: host {host} resolved to reserved address {ip} (SSRF protection)"
                            ),
                            "reserved and unroutable addresses are refused in every mode; nothing was downloaded",
                        ));
                    }
                    crate::security::Reach::Internal => {
                        return Err(crate::safety::policy_deny(
                            BUILTIN,
                            format!(
                                "refused cross-origin download URL {shown}: host {host} resolved to loopback or private address {ip} (SSRF protection)"
                            ),
                            "a cross-origin package download URL must resolve to a public address; nothing was downloaded",
                        ));
                    }
                }
            }
            let mut unique: Vec<std::net::SocketAddr> = Vec::with_capacity(addrs.len());
            for addr in addrs {
                if !unique.contains(&addr) {
                    unique.push(addr);
                }
            }
            unique.sort_by_key(|a| a.ip().is_ipv6());
            Some((host, unique))
        } else {
            None
        };
        Ok(PinnedUrl { url, pin })
    }

    /// Search packages on the remote registry
    #[cfg(not(target_arch = "wasm32"))]
    pub fn search(&self, query: &str, category: Option<&str>) -> Result<Vec<RegistryPackage>> {
        let mut url = self.api_url("/search");
        url.push_str(&format!("?q={}", urlencoding::encode(query)));
        if let Some(cat) = category {
            url.push_str(&format!("&category={}", urlencoding::encode(cat)));
        }

        let target = self.validate_url(&url, true)?;
        let client = Self::build_http_client(15, target.pin.as_ref())?;

        let resp = client
            .get(target.url)
            .header("User-Agent", "IronShell/1.5.0")
            .send()
            .context("failed to connect to package registry")?;
        Self::check_not_redirect(&resp)?;

        if resp.status().is_success() {
            let body: RegistrySearchResponse =
                serde_json::from_slice(&read_body_limited(resp, MAX_JSON_BYTES)?)
                    .context("failed to parse registry search response")?;
            Ok(body
                .packages
                .into_iter()
                .map(RegistryPackage::settle)
                .collect())
        } else if resp.status().as_u16() == 404 {
            Ok(vec![])
        } else {
            Err(registry_refused(format!(
                "registry search failed: HTTP {}",
                resp.status()
            )))
        }
    }

    /// List all packages on the remote registry
    #[cfg(not(target_arch = "wasm32"))]
    pub fn list_remote(&self) -> Result<Vec<RegistryPackage>> {
        let url = self.api_url("/packages");

        let target = self.validate_url(&url, true)?;
        let client = Self::build_http_client(15, target.pin.as_ref())?;

        let resp = client
            .get(target.url)
            .header("User-Agent", "IronShell/1.5.0")
            .send()
            .context("failed to connect to package registry")?;
        Self::check_not_redirect(&resp)?;

        if resp.status().is_success() {
            let body: RegistryListResponse =
                serde_json::from_slice(&read_body_limited(resp, MAX_JSON_BYTES)?)
                    .context("failed to parse registry list response")?;
            Ok(body
                .packages
                .into_iter()
                .map(RegistryPackage::settle)
                .collect())
        } else {
            Err(registry_refused(format!(
                "registry list failed: HTTP {}",
                resp.status()
            )))
        }
    }

    /// Get package details from the remote registry
    #[cfg(not(target_arch = "wasm32"))]
    pub fn get_package(&self, name: &str) -> Result<RegistryPackage> {
        let url = self.api_url(&format!("/packages/{}", urlencoding::encode(name)));

        let target = self.validate_url(&url, true)?;
        let client = Self::build_http_client(15, target.pin.as_ref())?;

        let resp = client
            .get(target.url)
            .header("User-Agent", "IronShell/1.5.0")
            .send()
            .context("failed to connect to package registry")?;
        Self::check_not_redirect(&resp)?;

        if resp.status().is_success() {
            let pkg: RegistryPackage =
                serde_json::from_slice(&read_body_limited(resp, MAX_JSON_BYTES)?)
                    .context("failed to parse registry package response")?;
            let pkg = pkg.settle();
            if pkg.version.is_empty() {
                return Err(registry_refused(format!(
                    "the registry's record of {name} names no version"
                )));
            }
            Ok(pkg)
        } else if resp.status().as_u16() == 404 {
            Err(registry_absent(name))
        } else {
            Err(registry_refused(format!(
                "registry get failed: HTTP {}",
                resp.status()
            )))
        }
    }

    /// Download a package tarball from the registry and cache it locally.
    ///
    /// `checksum` is the registry's SHA-256 digest for this package. The archive
    /// is refused, and nothing is written, unless it is present, is 64 hex
    /// digits, and matches the bytes received. The digest comes from the same
    /// registry as the archive, so this detects corruption, not a compromised
    /// registry.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn download_package(
        &self,
        name: &str,
        version: &str,
        checksum: Option<&str>,
    ) -> Result<PathBuf> {
        // Both become directory names under the cache. A name that is not one
        // path segment would write outside it, and an absolute one would
        // replace the cache directory entirely.
        check_segment(name, "package name")?;
        check_segment(version, "package version")?;
        let expected = match checksum {
            Some(d) if is_sha256_hex(d) => d,
            Some(d) => {
                return Err(crate::safety::policy_deny(
                    BUILTIN,
                    format!(
                        "package {name}@{version} has a digest of {} characters, not a SHA-256 (64 hex digits); refusing to install it",
                        d.len()
                    ),
                    "the registry must publish a SHA-256 digest for each package; nothing was downloaded",
                ))
            }
            None => {
                return Err(crate::safety::policy_deny(
                    BUILTIN,
                    format!("package {name}@{version} has no published digest; refusing to install it"),
                    "a package is installed only with the SHA-256 digest its registry publishes; nothing was downloaded",
                ))
            }
        };
        let url = self.api_url(&format!(
            "/packages/{}/{}/download",
            urlencoding::encode(name),
            urlencoding::encode(version)
        ));

        let target = self.validate_url(&url, true)?;
        let client = Self::build_http_client(120, target.pin.as_ref())?;

        let resp = client
            .get(target.url)
            .header("User-Agent", "IronShell/1.5.0")
            .send()
            .context("failed to download package from registry")?;
        Self::check_not_redirect(&resp)?;

        if !resp.status().is_success() {
            return Err(registry_refused(format!(
                "download failed for {}@{}: HTTP {}",
                name,
                version,
                resp.status()
            )));
        }

        let json_answer = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|t| t.starts_with("application/json"));
        let mut bytes = read_body_limited(resp, MAX_ARCHIVE_BYTES)?;
        // The registry answers with `{"download_url": ...}`, a presigned link
        // to the archive, rather than the archive itself.
        if json_answer {
            let link = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| v.get("download_url")?.as_str().map(str::to_string))
                .ok_or_else(|| {
                    registry_refused(format!(
                        "download of {name}@{version} answered JSON without a download_url"
                    ))
                })?;
            let pinned_link = self.checked_download_link(&link)?;
            let dl_client = Self::build_http_client(120, pinned_link.pin.as_ref())?;
            let resp = dl_client
                .get(pinned_link.url)
                .header("User-Agent", "IronShell/1.5.0")
                .send()
                .context("failed to download package archive")?;
            Self::check_not_redirect(&resp)?;
            if !resp.status().is_success() {
                return Err(registry_refused(format!(
                    "download failed for {}@{}: HTTP {}",
                    name,
                    version,
                    resp.status()
                )));
            }
            bytes = read_body_limited(resp, MAX_ARCHIVE_BYTES)?;
        }

        // Verify before anything is written or unpacked.
        if !sha256_matches(&bytes, expected)? {
            return Err(crate::safety::policy_deny(
                BUILTIN,
                format!("package {name}@{version} does not match its published SHA-256 digest; refusing to install it"),
                "the download is corrupt or was altered in transit; nothing was written, so retry the install",
            ));
        }

        // Stage the tarball and its unpacked files inside a unique directory
        // under `cache_dir` so any extraction failure (gzip bomb, link entry,
        // escaping path, I/O error) cleans up completely and leaves nothing in
        // `{cache_dir}/{name}/{version}`.
        let stage = StagingDir::new(&self.cache_dir, "pkg")?;
        let tarball_name = format!("{}-{}.tar.gz", name, version);
        let staged_tarball = stage.path().join(&tarball_name);
        fs::write(&staged_tarball, &bytes).context("failed to write package archive")?;
        let unpacked_dir = stage.path().join("unpacked");
        fs::create_dir_all(&unpacked_dir).context("failed to create staging unpack directory")?;
        self.extract_tarball_into_empty(&staged_tarball, &unpacked_dir)?;
        fs::rename(&staged_tarball, unpacked_dir.join(&tarball_name))
            .context("failed to move package archive into staged directory")?;

        let pkg_parent = self.cache_dir.join(name);
        fs::create_dir_all(&pkg_parent).context("failed to create package cache directory")?;
        let pkg_dir = pkg_parent.join(version);
        let backup_dir = stage.path().join("prev");
        replace_dir_atomically(&unpacked_dir, &pkg_dir, &backup_dir)?;

        Ok(pkg_dir)
    }

    /// A `download_url` the registry gave: public https (with SSRF checks, DNS
    /// pinning and `IRONSHELL_NET_ALLOW`), or the registry's own scheme, host
    /// and port (still subject to metadata SSRF and `IRONSHELL_NET_ALLOW`),
    /// with no user or password. Embedded credentials are never echoed.
    #[cfg(not(target_arch = "wasm32"))]
    fn checked_download_link(&self, link: &str) -> Result<PinnedUrl> {
        self.validate_url(link, true)
    }

    /// Extract a .tar.gz archive into a directory atomically and safely.
    ///
    /// Unpacks into a unique staging directory first, enforcing entry count,
    /// decompressed byte caps (stopping gzip bombs mid-stream), and refusing
    /// links/special nodes and escaping paths. Only after every entry succeeds
    /// are the files moved into `dest`; on any failure the staging directory is
    /// removed so zero partial files remain.
    pub fn extract_tarball(&self, tarball: &Path, dest: &Path) -> Result<()> {
        let stage_parent = dest.parent().unwrap_or(dest);
        let stage = StagingDir::new(stage_parent, "extract")?;
        self.extract_tarball_into_empty(tarball, stage.path())?;
        move_dir_contents(stage.path(), dest)?;
        Ok(())
    }

    fn extract_tarball_into_empty(&self, tarball: &Path, dest: &Path) -> Result<()> {
        let max_bytes = extract_max_bytes();
        let max_entries = extract_max_entries();
        let overhead = (max_bytes / 4).clamp(64 * 1024, 16 * 1024 * 1024);
        let stream_limit = max_bytes.saturating_add(overhead);
        let exceeded = std::rc::Rc::new(std::cell::Cell::new(false));
        let budget_err = |msg: String| {
            crate::safety::budget_exceeded(
                BUILTIN,
                msg,
                "the package archive exceeds extraction safety limits; nothing was installed (raise IRONSHELL_EXTRACT_MAX_BYTES or IRONSHELL_EXTRACT_MAX_ENTRIES if legitimate)",
            )
        };

        let file = fs::File::open(tarball)?;
        let gz = flate2::read::MultiGzDecoder::new(file);
        let limited = LimitedReader {
            inner: gz,
            limit: stream_limit,
            read: 0,
            exceeded: std::rc::Rc::clone(&exceeded),
        };
        let mut archive = tar::Archive::new(limited);
        let entries = archive.entries().map_err(|e| {
            if exceeded.get() {
                budget_err(format!(
                    "package archive decompressed stream exceeded {max_bytes} bytes; refusing it"
                ))
            } else {
                anyhow::Error::new(e).context("failed to read package archive")
            }
        })?;

        let mut count: usize = 0;
        let mut total_bytes: u64 = 0;
        for entry in entries {
            let mut entry = entry.map_err(|e| {
                if exceeded.get() {
                    budget_err(format!(
                        "package archive decompressed stream exceeded {max_bytes} bytes; refusing it"
                    ))
                } else {
                    anyhow::Error::new(e).context("failed to read package archive entry")
                }
            })?;
            count += 1;
            if count > max_entries {
                return Err(budget_err(format!(
                    "package archive holds more than {max_entries} entries; refusing to unpack it"
                )));
            }
            let kind = entry.header().entry_type();
            // Device nodes and FIFOs are not package content, and creating
            // them would need the same trust as a link.
            if kind.is_symlink()
                || kind.is_hard_link()
                || kind.is_character_special()
                || kind.is_block_special()
                || kind.is_fifo()
            {
                return Err(crate::safety::policy_deny(
                    BUILTIN,
                    format!(
                        "package archive contains a link entry ({}); refusing to unpack it",
                        entry
                            .path()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default()
                    ),
                    "a link in a package archive can point outside the cache; the archive was not unpacked",
                ));
            }
            let entry_size = entry.size();
            if entry_size > max_bytes {
                return Err(budget_err(format!(
                    "package archive entry declares {entry_size} bytes, exceeding the {max_bytes}-byte extraction limit"
                )));
            }
            total_bytes = total_bytes.saturating_add(entry_size);
            if total_bytes > max_bytes {
                return Err(budget_err(format!(
                    "package archive expands past {max_bytes} bytes; refusing to unpack it"
                )));
            }
            // `Ok(false)` is the library declining an entry that would leave
            // `dest`. That is a hostile archive, not a file to skip.
            let written = entry.unpack_in(dest).map_err(|e| {
                if exceeded.get() {
                    budget_err(format!(
                        "package archive decompressed stream exceeded {max_bytes} bytes; refusing it"
                    ))
                } else {
                    anyhow::Error::new(e).context("failed to extract package archive")
                }
            })?;
            if !written {
                return Err(crate::safety::policy_deny(
                    BUILTIN,
                    "package archive has an entry that would leave the cache directory; refusing it",
                    "the archive names a path outside its own directory; it was not unpacked",
                ));
            }
        }
        if exceeded.get() {
            return Err(budget_err(format!(
                "package archive decompressed stream exceeded {max_bytes} bytes; refusing it"
            )));
        }
        Ok(())
    }

    /// Publish a package to the registry (requires auth token)
    #[cfg(not(target_arch = "wasm32"))]
    pub fn publish(&self, tarball_path: &Path, manifest: &PackageManifest) -> Result<()> {
        let token = Self::auth_token().ok_or_else(auth_required)?;

        let url = self.api_url("/packages");
        let target = self.validate_url(&url, true)?;
        let size = fs::metadata(tarball_path)
            .context("failed to read package tarball")?
            .len();
        if size > MAX_ARCHIVE_BYTES {
            return Err(crate::safety::bad_arg(
                BUILTIN,
                &format!("a package archive of at most {MAX_ARCHIVE_BYTES} bytes"),
                &format!("{size} bytes"),
            ));
        }
        let tarball_bytes = fs::read(tarball_path).context("failed to read package tarball")?;

        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&tarball_bytes);

        let body = serde_json::json!({
            "name": manifest.package.name,
            "version": manifest.package.version,
            "description": manifest.package.description,
            "authors": manifest.package.authors,
            "license": manifest.package.license,
            "data": encoded,
        });

        let client = Self::build_http_client(60, target.pin.as_ref())?;

        let resp = client
            .post(target.url)
            .header("User-Agent", "IronShell/1.5.0")
            .header("Authorization", format!("Bearer {}", token))
            .json(&body)
            .send()
            .context("failed to publish package to registry")?;
        Self::check_not_redirect(&resp)?;

        if resp.status().is_success() {
            Ok(())
        } else {
            let status = resp.status();
            let err_body = read_body_limited(resp, MAX_JSON_BYTES)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            Err(registry_refused(format!(
                "publish failed: HTTP {} — {}",
                status, err_body
            )))
        }
    }

    /// Yank (remove) a package version from the registry (requires auth token)
    #[cfg(not(target_arch = "wasm32"))]
    pub fn yank(&self, name: &str, version: &str) -> Result<()> {
        let token = Self::auth_token().ok_or_else(auth_required)?;

        let url = self.api_url(&format!(
            "/packages/{}/{}",
            urlencoding::encode(name),
            urlencoding::encode(version)
        ));
        let target = self.validate_url(&url, true)?;
        let client = Self::build_http_client(30, target.pin.as_ref())?;

        let resp = client
            .delete(target.url)
            .header("User-Agent", "IronShell/1.5.0")
            .header("Authorization", format!("Bearer {}", token))
            .send()
            .context("failed to yank package from registry")?;
        Self::check_not_redirect(&resp)?;

        if resp.status().is_success() {
            Ok(())
        } else {
            let status = resp.status();
            let err_body = read_body_limited(resp, MAX_JSON_BYTES)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            Err(registry_refused(format!(
                "yank failed: HTTP {} — {}",
                status, err_body
            )))
        }
    }

    /// Convert a RegistryPackage to a Value::Record for pipeline consumption
    pub fn package_to_value(pkg: &RegistryPackage) -> crate::value::Value {
        let mut rec = BTreeMap::new();
        rec.insert(
            "name".to_string(),
            crate::value::Value::Str(pkg.name.clone()),
        );
        rec.insert(
            "version".to_string(),
            crate::value::Value::Str(pkg.version.clone()),
        );
        rec.insert(
            "description".to_string(),
            crate::value::Value::Str(pkg.description.clone()),
        );
        rec.insert(
            "author".to_string(),
            crate::value::Value::Str(pkg.author.clone()),
        );
        rec.insert(
            "downloads".to_string(),
            crate::value::Value::Int(pkg.downloads),
        );
        rec.insert(
            "created_at".to_string(),
            crate::value::Value::Str(pkg.created_at.clone()),
        );
        if let Some(ref cat) = pkg.category {
            rec.insert(
                "category".to_string(),
                crate::value::Value::Str(cat.clone()),
            );
        }
        if !pkg.keywords.is_empty() {
            rec.insert(
                "keywords".to_string(),
                crate::value::Value::Array(
                    pkg.keywords
                        .iter()
                        .map(|k| crate::value::Value::Str(k.clone()))
                        .collect(),
                ),
            );
        }
        if let Some(ref lic) = pkg.license {
            rec.insert("license".to_string(), crate::value::Value::Str(lic.clone()));
        }
        crate::value::Value::Record(rec)
    }
}

// Wasm stubs — no HTTP client available
#[cfg(target_arch = "wasm32")]
impl RegistryClient {
    pub fn search(&self, _query: &str, _category: Option<&str>) -> Result<Vec<RegistryPackage>> {
        Err(wasm_unavailable())
    }
    pub fn list_remote(&self) -> Result<Vec<RegistryPackage>> {
        Err(wasm_unavailable())
    }
    pub fn get_package(&self, _name: &str) -> Result<RegistryPackage> {
        Err(wasm_unavailable())
    }
    pub fn download_package(&self, _name: &str, _version: &str) -> Result<PathBuf> {
        Err(wasm_unavailable())
    }
    pub fn publish(&self, _tarball_path: &Path, _manifest: &PackageManifest) -> Result<()> {
        Err(wasm_unavailable())
    }
    pub fn yank(&self, _name: &str, _version: &str) -> Result<()> {
        Err(wasm_unavailable())
    }
}

/// Parse dependency version requirement
pub fn parse_version_req(req: &str) -> Result<semver::VersionReq> {
    semver::VersionReq::parse(req)
        .map_err(|e| anyhow!("invalid version requirement '{}': {}", req, e))
}

/// Check if a version satisfies a requirement
pub fn version_satisfies(version: &str, requirement: &str) -> Result<bool> {
    let ver = semver::Version::parse(version)
        .map_err(|e| anyhow!("invalid version '{}': {}", version, e))?;
    let req = parse_version_req(requirement)?;
    Ok(req.matches(&ver))
}

/// Builtins for package management
pub mod builtins {
    use super::*;
    use crate::value::Value;

    /// List installed packages
    pub fn pkg_list() -> Result<Value> {
        let registry = PackageRegistry::default();
        let packages = registry.list_installed()?;

        let mut result = Vec::new();
        for (name, versions) in packages {
            let mut pkg_info = BTreeMap::new();
            pkg_info.insert("name".to_string(), Value::Str(name));
            pkg_info.insert(
                "versions".to_string(),
                Value::Array(versions.into_iter().map(Value::Str).collect()),
            );
            result.push(Value::Record(pkg_info));
        }

        Ok(Value::Array(result))
    }

    /// Get package info
    pub fn pkg_info(name: &str) -> Result<Value> {
        let registry = PackageRegistry::default();
        let pkg_dir = registry.cache_dir.join(name);

        if !pkg_dir.exists() {
            return Err(anyhow!("package '{}' not installed", name));
        }

        // Find latest version and read manifest
        if let Some(latest) = registry.find_latest_version(&pkg_dir)? {
            let manifest_path = pkg_dir.join(&latest).join("ironshell.toml");
            if manifest_path.exists() {
                let content = fs::read_to_string(&manifest_path)?;
                let manifest: PackageManifest = toml::from_str(&content)?;

                let mut info = BTreeMap::new();
                info.insert("name".to_string(), Value::Str(manifest.package.name));
                info.insert("version".to_string(), Value::Str(manifest.package.version));
                info.insert(
                    "description".to_string(),
                    Value::Str(manifest.package.description),
                );
                info.insert(
                    "authors".to_string(),
                    Value::Array(
                        manifest
                            .package
                            .authors
                            .into_iter()
                            .map(Value::Str)
                            .collect(),
                    ),
                );
                if let Some(license) = manifest.package.license {
                    info.insert("license".to_string(), Value::Str(license));
                }
                if let Some(repo) = manifest.package.repository {
                    info.insert("repository".to_string(), Value::Str(repo));
                }

                return Ok(Value::Record(info));
            }
        }

        Err(anyhow!("package manifest not found for '{}'", name))
    }

    /// Get package cache directory
    pub fn pkg_cache_dir() -> Value {
        let registry = PackageRegistry::default();
        Value::Str(registry.cache_dir.display().to_string())
    }

    /// Initialize a new package in the current directory
    pub fn pkg_init(name: &str, description: &str) -> Result<Value> {
        let manifest = PackageManifest {
            package: PackageInfo {
                name: name.to_string(),
                version: "0.1.0".to_string(),
                description: description.to_string(),
                authors: vec![],
                license: Some("MIT".to_string()),
                repository: None,
                main: "main.ish".to_string(),
            },
            dependencies: HashMap::new(),
        };

        let toml_content = toml::to_string_pretty(&manifest)?;
        fs::write("ironshell.toml", &toml_content)?;

        // Create main.ish if it doesn't exist
        if !Path::new("main.ish").exists() {
            fs::write(
                "main.ish",
                "# IronShell package: {}\n\nprint(\"Hello from {}!\")\n".replace("{}", name),
            )?;
        }

        Ok(Value::Str(format!(
            "Created package '{}' with ironshell.toml",
            name
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_satisfies() {
        assert!(version_satisfies("1.0.0", "^1.0").unwrap());
        assert!(version_satisfies("1.2.3", "^1.0").unwrap());
        assert!(!version_satisfies("2.0.0", "^1.0").unwrap());
        assert!(version_satisfies("1.0.0", ">=1.0.0").unwrap());
        assert!(version_satisfies("1.0.0", "1.0.0").unwrap());
    }

    /// A refused path segment is coded `E_BAD_ARG`, not `E_UNKNOWN`. The check
    /// runs before any request is made, so this touches no network and no cache.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn refused_segment_carries_its_code() {
        let err = RegistryClient::default()
            .download_package("../escape", "1.0.0", None)
            .unwrap_err();
        let se = err
            .downcast_ref::<crate::safety::SafetyError>()
            .expect("a coded error");
        assert!(matches!(se.code, crate::safety::ErrorCode::BadArg));
        assert_eq!(se.builtin, "pkg");
    }

    #[test]
    fn test_parse_manifest() {
        let toml = r#"
            [package]
            name = "my-package"
            version = "1.0.0"
            description = "A test package"
            
            [dependencies]
            utils = "^1.0"
        "#;

        let manifest: PackageManifest = toml::from_str(toml).unwrap();
        assert_eq!(manifest.package.name, "my-package");
        assert_eq!(manifest.package.version, "1.0.0");
        assert!(manifest.dependencies.contains_key("utils"));
    }

    #[test]
    fn a_registry_url_is_https_or_loopback_http() {
        let ok = |raw: &str| checked_registry_url("t", raw).unwrap();
        assert_eq!(ok("https://mirror.example/"), "https://mirror.example");
        assert_eq!(
            ok("https://mirror.example/pkgs/"),
            "https://mirror.example/pkgs"
        );
        assert_eq!(ok("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
        assert_eq!(ok("http://localhost:9"), "http://localhost:9");
        assert_eq!(ok("http://[::1]:9/"), "http://[::1]:9");
        for raw in [
            "http://mirror.example",
            "http://10.0.0.1",
            "ftp://mirror.example",
            "file:///etc",
            "https://user:pw@mirror.example",
            "https://mirror.example?x=1",
            "https://mirror.example#x",
            "mirror.example",
        ] {
            let e = checked_registry_url("t", raw).unwrap_err().to_string();
            assert!(
                e.contains("E_BAD_ARG") || e.contains(REGISTRY_URL_ENV),
                "{raw}: {e}"
            );
            assert!(e.contains(REGISTRY_URL_ENV), "{raw}: {e}");
            assert!(!e.contains("user:pw"), "credentials echoed: {e}");
        }
    }

    /// The three shapes `infra/aws/lambda` answers in, read as one record.
    #[test]
    fn registry_answers_settle_to_a_version_and_its_digest() {
        let detail: RegistryPackage = serde_json::from_str(
            r#"{"registry": "ironshell", "name": "p", "description": "d", "authors": ["a", "b"],
                "versions": [{"version": "1.9.0", "checksum": "c9"}, {"version": "1.10.0", "checksum": "c10"}],
                "downloads": 3, "created_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-01T00:00:00Z"}"#,
        )
        .unwrap();
        let detail = detail.settle();
        assert_eq!(detail.version, "1.10.0", "semver, not text order");
        assert_eq!(detail.checksum.as_deref(), Some("c10"));
        assert_eq!(detail.checksum_of("1.9.0"), Some("c9"));
        assert_eq!(detail.checksum_of("2.0.0"), None);
        assert_eq!(detail.author, "a, b");

        let item: RegistryPackage = serde_json::from_str(
            r#"{"name": "p", "description": "d", "latest_version": "2.0.0", "downloads": 1,
                "updated_at": "2026-12-01T00:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(item.settle().version, "2.0.0");

        let one: RegistryPackage = serde_json::from_str(
            r#"{"name": "p", "version": "1.0.0", "checksum": "c1", "authors": []}"#,
        )
        .unwrap();
        assert_eq!(one.checksum_of("1.0.0"), Some("c1"));
    }
}
