#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const DAY: f64 = 86400.0;
/// A failed re-check is retried this much later.
const RETRY: f64 = 6.0 * 3600.0;
/// The only two 404 answers that mean "not licensed here" (spec, Re-checking).
const DROPPING: [&str; 2] = [
    "Instance not activated",
    "Unknown license key for this product",
];

// --- errors -----------------------------------------------------------------------------

/// A refusal from the license server. `detail` is a sentence written for the user: show it
/// as is. `status` is the HTTP status, or `None` when the server couldn't be reached (or the
/// license file couldn't be written).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseError {
    pub status: Option<u16>,
    pub detail: String,
}

impl LicenseError {
    fn new(status: Option<u16>, detail: impl Into<String>) -> Self {
        LicenseError {
            status,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for LicenseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for LicenseError {}

/// A mistake in how the client is set up (the server URL, the public key, the instance):
/// fix the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupError(pub &'static str);

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for SetupError {}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

// --- tokens -----------------------------------------------------------------------------

/// The license public key: raw Ed25519, written as the console's 64 hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    pub fn from_hex(hex: &str) -> Result<Self, SetupError> {
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SetupError(
                "The public key is 64 hex characters (raw Ed25519)",
            ));
        }
        let mut raw = [0u8; 32];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or(0);
        }
        VerifyingKey::from_bytes(&raw)
            .map(PublicKey)
            .map_err(|_| SetupError("The public key is not a valid Ed25519 key"))
    }
}

/// The step that rejected a token, as the spec names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Malformed,
    Algorithm,
    Signature,
    Expired,
    Product,
    Instance,
}

impl Reason {
    /// malformed, algorithm, signature, expired, product or instance.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Malformed => "malformed",
            Reason::Algorithm => "algorithm",
            Reason::Signature => "signature",
            Reason::Expired => "expired",
            Reason::Product => "product",
            Reason::Instance => "instance",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a verified token says.
#[derive(Debug, Clone, PartialEq)]
pub struct Claims {
    pub key: String,
    pub product: String,
    pub instance: String,
    /// The plan's name, for display.
    pub plan: String,
    /// The features this license unlocks: gate features on these.
    pub entitlements: Vec<String>,
    /// When the license expires, for display. `None` = lifetime.
    pub expires_at: Option<i64>,
    /// When it stops working: `expires_at` plus the plan's grace period. `None` = never.
    pub exp: Option<i64>,
    pub iat: Option<i64>,
    /// Every claim as signed, including any not listed above.
    pub raw: Map<String, Value>,
}

impl Claims {
    fn from_map(raw: Map<String, Value>) -> Self {
        let text = |k: &str| {
            raw.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let number = |k: &str| raw.get(k).and_then(Value::as_f64).map(|n| n as i64);
        let entitlements = match raw.get("entitlements") {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect(),
            _ => Vec::new(),
        };
        Claims {
            key: text("key"),
            product: text("product"),
            instance: text("instance"),
            plan: text("plan"),
            entitlements,
            expires_at: number("expires_at"),
            exp: number("exp"),
            iat: number("iat"),
            raw,
        }
    }
}

/// A token that passed every check. `in_grace`: past `expires_at` but before `exp`, so the
/// license still works; show a renewal notice.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    pub claims: Claims,
    pub in_grace: bool,
}

/// Check a license token in the order the spec gives.
pub fn verify_token(
    token: &str,
    public_key: &PublicKey,
    product: &str,
    instance: &str,
) -> Result<Verified, Reason> {
    // 1. Three parts, or reject.
    let parts: Vec<&str> = token.split('.').collect();
    let &[head, body, sig] = parts.as_slice() else {
        return Err(Reason::Malformed);
    };

    // 2. Only EdDSA: never "none" or HMAC (the algorithm-confusion attack).
    let header = json_part(head).ok_or(Reason::Malformed)?;
    if header.get("alg").and_then(Value::as_str) != Some("EdDSA") {
        return Err(Reason::Algorithm);
    }

    // 3. The signature over the bytes as received, never re-encoded JSON. The verifier
    //    refuses a non-canonical S, so a signature can't be altered and still pass.
    let sig = b64url(sig)
        .and_then(|s| <[u8; 64]>::try_from(s.as_slice()).ok())
        .ok_or(Reason::Signature)?;
    let signed = &token[..head.len() + 1 + body.len()];
    public_key
        .0
        .verify(signed.as_bytes(), &Signature::from_bytes(&sig))
        .map_err(|_| Reason::Signature)?;
    let claims = json_part(body).ok_or(Reason::Malformed)?;

    // 4. exp absent = lifetime; exp passed = the license is over.
    let t = now();
    if claims
        .get("exp")
        .and_then(Value::as_f64)
        .is_some_and(|exp| t >= exp)
    {
        return Err(Reason::Expired);
    }

    // 5. Signed for this product and this site or machine.
    if claims.get("product").and_then(Value::as_str) != Some(product) {
        return Err(Reason::Product);
    }
    if claims.get("instance").and_then(Value::as_str) != Some(instance) {
        return Err(Reason::Instance);
    }

    let in_grace = claims
        .get("expires_at")
        .and_then(Value::as_f64)
        .is_some_and(|e| t > e);
    Ok(Verified {
        claims: Claims::from_map(claims),
        in_grace,
    })
}

/// base64url without padding, as JWS uses it.
fn b64url(s: &str) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn json_part(part: &str) -> Option<Map<String, Value>> {
    match serde_json::from_slice(&b64url(part)?).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

// --- what is licensed -------------------------------------------------------------------

/// What is being licensed: a site (`domain`) or an installed copy (`machine`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    kind: &'static str,
    id: String,
    label: Option<String>,
}

/// The server's own normalization, so the token's instance always equals ours.
fn host(d: &str) -> String {
    let mut d = d.trim().to_lowercase();
    for prefix in ["https://", "http://", "www."] {
        if let Some(rest) = d.strip_prefix(prefix) {
            d = rest.to_string();
        }
    }
    d.split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string()
}

impl Instance {
    /// `kind` is "domain" or "machine". A domain is reduced to its bare host.
    pub fn new(kind: &str, id: &str) -> Result<Self, SetupError> {
        let (kind, id) = match kind {
            "domain" => ("domain", host(id)),
            "machine" => ("machine", id.trim().to_string()),
            _ => return Err(SetupError("The instance type is \"domain\" or \"machine\"")),
        };
        if id.is_empty() {
            return Err(SetupError("The instance ID is empty"));
        }
        Ok(Instance {
            kind,
            id,
            label: None,
        })
    }

    /// A site, from its URL or host: `https://www.Shop.example.com/x` becomes
    /// `shop.example.com`. Pass the URL your app is configured with, never a request's
    /// `Host` header (the visitor controls it).
    pub fn domain(url_or_host: &str) -> Result<Self, SetupError> {
        Self::new("domain", url_or_host)
    }

    /// An installed copy: a random ID created on first run and kept in `id_file`, sent as
    /// its SHA-256. No hostnames, MAC addresses or serials. Losing the file makes a new
    /// machine, so deactivate on uninstall or sign-out.
    pub fn machine(id_file: impl AsRef<Path>) -> io::Result<Self> {
        let path = id_file.as_ref();
        let mut seed = fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if seed.is_empty() {
            seed = hex(&random::<16>()?);
            write_private(path, seed.as_bytes())?;
        }
        Ok(Instance {
            kind: "machine",
            id: hex(&Sha256::digest(seed.as_bytes())),
            label: None,
        })
    }

    /// Free text shown to the seller, such as "Office laptop".
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    pub fn kind(&self) -> &str {
        self.kind
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    fn to_json(&self) -> Value {
        let mut v = json!({"type": self.kind, "id": self.id});
        if let Some(label) = &self.label {
            v["label"] = json!(label);
        }
        v
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(b)
}

// --- where the license is kept ----------------------------------------------------------

/// Write to a temp file beside the target (mode 600 on Unix), then replace the target in
/// one step, so a reader never sees half a write.
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let mut folder = fs::DirBuilder::new();
    folder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut folder, 0o700);
    folder.create(&dir)?;

    let tmp = dir.join(format!(".signet-{}.tmp", hex(&random::<8>()?)));
    let mut file = fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
    let result = file
        .open(&tmp)
        .and_then(|mut f| f.write_all(data).and_then(|_| f.sync_all()))
        .and_then(|_| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// What is kept between runs: the key, its latest verified token, and when it was last
/// re-checked (`checked_at`) and last tried (`tried_at`), in Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub key: String,
    pub token: String,
    pub checked_at: i64,
    pub tried_at: i64,
}

impl Stored {
    /// The JSON `FileStorage` writes, the same format as the Python SDK's.
    pub fn to_json(&self) -> String {
        json!({"key": self.key, "token": self.token, "checked_at": self.checked_at,
               "tried_at": self.tried_at})
        .to_string()
    }

    /// `None` for anything that isn't a stored license: a damaged file reads as no license.
    pub fn from_json(text: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(text).ok()?;
        let time = |k: &str| v.get(k).and_then(Value::as_f64).unwrap_or(0.0) as i64;
        Some(Stored {
            key: v.get("key")?.as_str()?.to_string(),
            token: v.get("token")?.as_str()?.to_string(),
            checked_at: time("checked_at"),
            tried_at: time("tried_at"),
        })
    }
}

/// Where the license is kept. Any type with these three methods works (a database row,
/// the system keychain); `Stored::to_json` and `Stored::from_json` give the text to keep.
pub trait Storage: Send + Sync {
    fn get(&self) -> Option<Stored>;
    fn set(&self, value: &Stored) -> io::Result<()>;
    fn clear(&self) -> io::Result<()>;
}

/// The license as JSON in one file (mode 600 on Unix). It holds the license key: keep it
/// with the app's private data.
#[derive(Debug, Clone)]
pub struct FileStorage {
    path: PathBuf,
}

impl FileStorage {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        FileStorage { path: path.into() }
    }
}

impl Storage for FileStorage {
    fn get(&self) -> Option<Stored> {
        Stored::from_json(&fs::read_to_string(&self.path).ok()?)
    }

    fn set(&self, value: &Stored) -> io::Result<()> {
        write_private(&self.path, value.to_json().as_bytes())
    }

    fn clear(&self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

/// Keeps the license in memory only: for tests and one-off tools.
#[derive(Debug, Default)]
pub struct MemoryStorage(Mutex<Option<Stored>>);

impl MemoryStorage {
    pub fn new(value: Option<Stored>) -> Self {
        MemoryStorage(Mutex::new(value))
    }
}

impl Storage for MemoryStorage {
    fn get(&self) -> Option<Stored> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set(&self, value: &Stored) -> io::Result<()> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(value.clone());
        Ok(())
    }

    fn clear(&self) -> io::Result<()> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(())
    }
}

// --- the transport ----------------------------------------------------------------------

/// One HTTP request. `body` is JSON text for POST and `None` for GET. `headers` are extra
/// (name, value) request headers, often empty. Return the status and the body text, or
/// `None` when there was no answer (a network error). Any closure or function of this
/// shape is a transport.
pub trait Http: Send + Sync {
    fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
        headers: &[(&str, &str)],
        timeout: Duration,
    ) -> Option<(u16, String)>;
}

impl<F> Http for F
where
    F: Fn(&str, &str, Option<&str>, &[(&str, &str)], Duration) -> Option<(u16, String)>
        + Send
        + Sync,
{
    fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
        headers: &[(&str, &str)],
        timeout: Duration,
    ) -> Option<(u16, String)> {
        self(method, url, body, headers, timeout)
    }
}

#[cfg(feature = "ureq")]
fn ureq_http(
    method: &str,
    url: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
    timeout: Duration,
) -> Option<(u16, String)> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .https_only(url.starts_with("https://")) // no redirect down to plain http
        .timeout_global(Some(timeout))
        .user_agent(concat!("signet-license-rust/", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    let mut response = match (method, body) {
        ("POST", Some(data)) => {
            let mut req = agent
                .post(url)
                .header("Accept", "application/json")
                .content_type("application/json");
            for (name, value) in headers {
                req = req.header(*name, *value);
            }
            req.send(data)
        }
        _ => {
            let mut req = agent.get(url).header("Accept", "application/json");
            for (name, value) in headers {
                req = req.header(*name, *value);
            }
            req.call()
        }
    }
    .ok()?;
    let status = response.status().as_u16();
    Some((status, response.body_mut().read_to_string().ok()?))
}

/// Plain http only for localhost, as the spec's security checklist says.
fn check_url(url: &str) -> Result<(), SetupError> {
    let bad = SetupError("The server URL must use https (http is allowed for localhost only)");
    let (scheme, rest) = url.split_once("://").ok_or(bad.clone())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = match host_port.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host_port.split(':').next().unwrap_or(""),
    }
    .to_ascii_lowercase();
    let local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1");
    match scheme.to_ascii_lowercase().as_str() {
        _ if host.is_empty() => Err(bad),
        "https" => Ok(()),
        "http" if local => Ok(()),
        _ => Err(bad),
    }
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

// --- the client -------------------------------------------------------------------------

/// The license as checked offline. `Grace` still works: show a renewal notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Grace,
    Expired,
    Unlicensed,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Status {
    pub state: State,
    /// The verified claims when the state is `Active` or `Grace`.
    pub claims: Option<Claims>,
    /// Why a stored token was refused.
    pub reason: Option<Reason>,
}

/// What a re-check did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recheck {
    /// A verified token replaced the stored one (renewals and plan changes arrive this way).
    Replace,
    /// The stored license was kept: no answer that could be trusted (offline, an outage, a
    /// proxy or captive portal, a token that didn't verify).
    Keep,
    /// A definitive answer (revoked, refunded, deactivated elsewhere): the license was removed.
    Drop,
    /// No license is stored.
    NoLicense,
    /// From `revalidate_if_due`: not time yet.
    NotDue,
}

/// The re-check table from the spec as a pure function, so the kit's test vectors can drive
/// it. `status` `None` is a network error; `body` is the parsed JSON (a string when the body
/// wasn't JSON). Only definitive verdicts remove a license: an answer that can't be verified
/// is no answer.
pub fn decide_validate(
    status: Option<u16>,
    body: &Value,
    verify: impl Fn(&str) -> Result<Verified, Reason>,
) -> Recheck {
    match status {
        Some(200) if body.is_object() => match body.get("status").and_then(Value::as_str) {
            Some("revoked" | "refunded") => Recheck::Drop,
            Some("ok") => match body.get("token").and_then(Value::as_str) {
                Some(token) if verify(token).is_ok() => Recheck::Replace,
                _ => Recheck::Keep,
            },
            _ => Recheck::Keep,
        },
        Some(404)
            if body
                .get("detail")
                .and_then(Value::as_str)
                .is_some_and(|d| DROPPING.contains(&d)) =>
        {
            Recheck::Drop
        }
        _ => Recheck::Keep,
    }
}

/// The newest release, offered when it is newer than the running version.
#[derive(Debug, Clone, PartialEq)]
pub struct Update {
    pub latest: String,
    /// Absolute, and valid for 15 minutes: download right away.
    pub download_url: String,
    pub changelog: Option<String>,
    /// A platform build's own update signature (Tauri's `.sig`, Sparkle's `edSignature`):
    /// yours to verify before installing.
    pub signature: Option<String>,
    /// The whole answer, including metadata such as `mandatory` or `requires_os`.
    pub raw: Map<String, Value>,
}

/// `Ordering` of two versions. Numeric parts (1.10.0 > 1.9.2, 1.2 == 1.2.0), and a
/// pre-release below its release (2.0.0-beta < 2.0.0). A leading v and build metadata
/// (+...) are ignored.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    version_key(a).cmp(&version_key(b))
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum PreRelease {
    Number(u64), // sorts before text, as in semver
    Text(String),
}

fn version_key(v: &str) -> (Vec<u64>, bool, Vec<PreRelease>) {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let v = v.split('+').next().unwrap_or("");
    let (main, pre) = v.split_once('-').unwrap_or((v, ""));
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    let mut numbers: Vec<u64> = main
        .split('.')
        .map(|x| {
            if digits(x) {
                x.parse().unwrap_or(u64::MAX)
            } else {
                0
            }
        })
        .collect();
    while numbers.last() == Some(&0) {
        numbers.pop();
    }
    let mut parts = Vec::new();
    let mut rest = pre;
    while let Some(first) = rest.chars().next() {
        let is_digit = first.is_ascii_digit();
        let end = rest
            .find(|c: char| c.is_ascii_digit() != is_digit)
            .unwrap_or(rest.len());
        let (run, tail) = rest.split_at(end);
        parts.push(if is_digit {
            PreRelease::Number(run.parse().unwrap_or(u64::MAX))
        } else {
            PreRelease::Text(run.to_string())
        });
        rest = tail;
    }
    (numbers, pre.is_empty(), parts)
}

/// Activate, check offline, re-check, deactivate and find updates for one product on one
/// site or machine. Calls block: from async code (Tauri commands, tokio), run them with
/// `spawn_blocking`.
pub struct LicenseClient {
    base: String,
    product: String,
    public_key: PublicKey,
    instance: Instance,
    storage: Box<dyn Storage>,
    http: Box<dyn Http>,
    timeout: Duration,
}

impl LicenseClient {
    /// `server_url`: your account's server URL from the console, for example
    /// `https://api.example.com/t/acme` (append `/sandbox` while developing).
    /// `public_key`: the live public key, 64 hex characters, written into your code. Never
    /// fetch it at runtime, and never read it from a file or setting the user can edit.
    #[cfg(feature = "ureq")]
    pub fn new(
        server_url: &str,
        product: &str,
        public_key: &str,
        instance: Instance,
        storage: impl Storage + 'static,
    ) -> Result<Self, SetupError> {
        Self::with_http(
            server_url, product, public_key, instance, storage, ureq_http,
        )
    }

    /// As `new`, with your own transport (a proxy, your own certificates, reqwest).
    pub fn with_http(
        server_url: &str,
        product: &str,
        public_key: &str,
        instance: Instance,
        storage: impl Storage + 'static,
        http: impl Http + 'static,
    ) -> Result<Self, SetupError> {
        check_url(server_url)?;
        Ok(LicenseClient {
            // Appended to as given: resolving against the host would lose /t/<account>.
            base: server_url.trim_end_matches('/').to_string(),
            product: product.to_string(),
            public_key: PublicKey::from_hex(public_key)?,
            instance,
            storage: Box::new(storage),
            http: Box::new(http),
            timeout: Duration::from_secs(10),
        })
    }

    /// How long one request may take (10 seconds by default).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn storage(&self) -> &dyn Storage {
        &*self.storage
    }

    pub fn instance(&self) -> &Instance {
        &self.instance
    }

    /// Check a token against this client's key, product and instance.
    pub fn verify(&self, token: &str) -> Result<Verified, Reason> {
        verify_token(token, &self.public_key, &self.product, &self.instance.id)
    }

    /// Activate this site or machine and store the license. On refusal the error carries a
    /// sentence to show the user, and nothing is stored. Returns the verified claims.
    pub fn activate(&self, key: &str, email: Option<&str>) -> Result<Claims, LicenseError> {
        let key = key.trim();
        let (status, body) = self.call("POST", "/v1/activate", Some(self.body(key, email)), &[]);
        if status != Some(200) {
            return Err(refusal(status, &body));
        }
        let token = body
            .get("token")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let verified = self.verify(token).map_err(|_| {
            LicenseError::new(
                Some(200),
                "The server's answer couldn't be verified. Nothing was stored.",
            )
        })?;
        let t = now() as i64;
        let stored = Stored {
            key: key.to_string(),
            token: token.to_string(),
            checked_at: t,
            tried_at: t,
        };
        self.storage.set(&stored).map_err(unsaved)?;
        Ok(verified.claims)
    }

    /// The stored license, checked offline. Call it as often as you like: no network.
    pub fn status(&self) -> Status {
        let Some(s) = self.storage.get() else {
            return Status {
                state: State::Unlicensed,
                claims: None,
                reason: None,
            };
        };
        match self.verify(&s.token) {
            Ok(v) => Status {
                state: if v.in_grace {
                    State::Grace
                } else {
                    State::Active
                },
                claims: Some(v.claims),
                reason: None,
            },
            Err(r) => Status {
                state: if r == Reason::Expired {
                    State::Expired
                } else {
                    State::Unlicensed
                },
                claims: None,
                reason: Some(r),
            },
        }
    }

    /// Gate features on entitlements from a verified token, never on a flag the user can edit.
    pub fn has_entitlement(&self, name: &str) -> bool {
        self.status()
            .claims
            .is_some_and(|c| c.entitlements.iter().any(|e| e == name))
    }

    /// The background re-check: replaces the token, keeps it, or drops the license exactly as
    /// the spec's table says. Never fails on server trouble.
    pub fn revalidate(&self) -> Recheck {
        let Some(s) = self.storage.get() else {
            return Recheck::NoLicense;
        };
        let t = now() as i64;
        // ponytail: storage errors below are ignored; the stored license stays as it was and
        // the next re-check tries again. Claim the attempt first, so callers arriving during
        // a slow check don't all repeat it.
        let _ = self.storage.set(&Stored {
            tried_at: t,
            ..s.clone()
        });
        let (status, body) = self.call("POST", "/v1/validate", Some(self.body(&s.key, None)), &[]);
        let action = decide_validate(status, &body, |token| self.verify(token));
        match action {
            Recheck::Replace => {
                let token = body["token"].as_str().unwrap_or_default().to_string();
                let _ = self.storage.set(&Stored {
                    key: s.key,
                    token,
                    checked_at: t,
                    tried_at: t,
                });
            }
            Recheck::Drop => {
                let _ = self.storage.clear();
            }
            _ => {}
        }
        action
    }

    /// Call at startup or from a timer: re-checks once `every_days` have passed since the last
    /// success (the spec asks for 3 to 7), and retries a failed attempt after 6 hours. Cheap
    /// when nothing is due.
    pub fn revalidate_if_due(&self, every_days: u32) -> Recheck {
        let Some(s) = self.storage.get() else {
            return Recheck::NoLicense;
        };
        let t = now();
        if t - (s.checked_at as f64) < f64::from(every_days) * DAY
            || t - (s.tried_at as f64) < RETRY
        {
            return Recheck::NotDue;
        }
        self.revalidate()
    }

    /// Free this seat. The local license is removed when the server confirms (or says it
    /// wasn't active); on a network failure the error is returned and the license kept, so
    /// the user can retry.
    pub fn deactivate(&self) -> Result<(), LicenseError> {
        let Some(s) = self.storage.get() else {
            return Ok(());
        };
        let (status, body) =
            self.call("POST", "/v1/deactivate", Some(self.body(&s.key, None)), &[]);
        if !matches!(status, Some(200 | 404)) {
            return Err(refusal(status, &body));
        }
        self.storage.clear().map_err(unsaved)
    }

    /// The newest release when it is newer than `current_version`, else `None`. `channel` is
    /// usually "stable". Pass `target` (for example "windows-x86_64") for that platform's
    /// build and its `signature`. Fails when the license can't get updates (expired,
    /// revoked, refunded): show the error's `detail`.
    pub fn check_for_update(
        &self,
        current_version: &str,
        channel: &str,
        target: Option<&str>,
    ) -> Result<Option<Update>, LicenseError> {
        let Some(s) = self.storage.get() else {
            return Ok(None);
        };
        let mut query = format!(
            "product={}&version={}&channel={}",
            encode(&self.product),
            encode(current_version),
            encode(channel)
        );
        if let Some(t) = target {
            query += &format!("&target={}", encode(t));
        }
        // The key goes in a header: query strings end up in proxy and access logs.
        let (status, body) = self.call(
            "GET",
            &format!("/v1/update?{query}"),
            None,
            &[("X-License-Key", &s.key)],
        );
        match status {
            Some(404) => return Ok(None), // nothing published yet, or no build for this platform
            Some(200) => {}
            _ => return Err(refusal(status, &body)),
        }
        let Value::Object(mut raw) = body else {
            return Ok(None);
        };
        let text = |k: &str| raw.get(k).and_then(Value::as_str).map(String::from);
        let (Some(latest), Some(url)) = (text("latest"), text("download_url")) else {
            return Ok(None);
        };
        if compare_versions(&latest, current_version) != Ordering::Greater {
            return Ok(None);
        }
        let lower = url.to_ascii_lowercase();
        // Relative to the account URL: appended like every path here, never resolved
        // against the host.
        let download_url = if lower.starts_with("https://") || lower.starts_with("http://") {
            url
        } else {
            format!("{}{}", self.base, url)
        };
        let (changelog, signature) = (text("changelog"), text("signature"));
        raw.insert("download_url".into(), json!(download_url));
        Ok(Some(Update {
            latest,
            download_url,
            changelog,
            signature,
            raw,
        }))
    }

    fn body(&self, key: &str, email: Option<&str>) -> Value {
        let mut body = json!({"license_key": key, "product": self.product, "instance": self.instance.to_json()});
        if let Some(email) = email.filter(|e| !e.is_empty()) {
            body["email"] = json!(email);
        }
        body
    }

    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> (Option<u16>, Value) {
        let data = body.map(|b| b.to_string());
        let url = format!("{}{}", self.base, path);
        match self
            .http
            .request(method, &url, data.as_deref(), headers, self.timeout)
        {
            None => (None, Value::Null),
            Some((status, text)) => (
                Some(status),
                serde_json::from_str(&text).unwrap_or(Value::String(text)),
            ),
        }
    }
}

fn refusal(status: Option<u16>, body: &Value) -> LicenseError {
    let detail = body
        .get("detail")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let or = |fallback: String| {
        if detail.is_empty() {
            fallback
        } else {
            detail.to_string()
        }
    };
    match status {
        None => LicenseError::new(None, "Couldn't reach the license server. Try again later."),
        Some(429) => LicenseError::new(
            Some(429),
            or("Too many attempts. Wait a minute and try again.".into()),
        ),
        Some(s) if s >= 500 => LicenseError::new(
            Some(s),
            "The license server is having trouble. Try again later.",
        ),
        Some(s) => LicenseError::new(Some(s), or(format!("The license server refused ({s})."))),
    }
}

fn unsaved(e: io::Error) -> LicenseError {
    LicenseError::new(None, format!("The license file couldn't be written ({e})."))
}
