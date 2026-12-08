# Signet Rust SDK

[Signet](https://signetzero.com/) licensing for Rust apps: Tauri and other desktop apps, CLI tools, and servers. Activate
a key, check it offline whenever you like, re-check it in the background, free the
seat, and find updates.

Setup, from the console to the first check, is in the [Rust SDK guide](https://signetzero.com/docs/sdks/rust-sdk/) on
[signetzero.com](https://signetzero.com/).

It implements the [client spec](https://signetzero.com/docs/sdks/client-spec/) (`<server>/kit/spec.md`) exactly, and its tests run every
case in the kit's test vectors. Tokens are verified with `ed25519-dalek`; the built-in
HTTPS client is `ureq` with rustls. No async runtime and no OpenSSL.

## Install

Add the crate as a git dependency:

```toml
[dependencies]
signet-license = { git = "https://github.com/signetzero/signet-rust", tag = "v1.0.0" }
```

To bring your own HTTP client instead of `ureq`, add `default-features = false` and
create the client with `LicenseClient::with_http` (see [Transport](#transport)).

## Quick start (a CLI or desktop app)

```rust
use std::path::Path;
use signet_license::{FileStorage, Instance, LicenseClient, State};

// In your code, never in a file or setting the user can edit.
const LICENSE_PUBLIC_KEY: &str = "<64 hex characters>";

// `data` is your app's private data folder.
fn license(data: &Path) -> Result<LicenseClient, Box<dyn std::error::Error>> {
    Ok(LicenseClient::new(
        "https://api.example.com/t/your-account", // from the console (Settings)
        "my-app",                                 // the product's ID
        LICENSE_PUBLIC_KEY,
        Instance::machine(data.join("install-id"))?, // a random ID kept in that file
        FileStorage::new(data.join("license.json")),
    )?)
}

fn run(license: &LicenseClient, key: &str) {
    // Activation (a command, a dialog)
    if let Err(e) = license.activate(key, None) {
        eprintln!("{e}"); // a sentence written for the user
    }

    // Whenever you need it: offline, instant
    let status = license.status(); // Active, Grace, Expired or Unlicensed
    if license.has_entitlement("pro") {
        // premium features
    }
    if status.state == State::Grace {
        // show a renewal notice
    }

    // At startup or on a timer: only calls the server when a re-check is due
    license.revalidate_if_due(5);
}
```

`Instance::machine` creates a random ID on first run and sends its SHA-256: no
hostnames, MAC addresses or serials. A reinstall that loses the file counts as a new
machine, so call `license.deactivate()` from your uninstall or "sign out" command.
For something served on a domain, use `Instance::domain(configured_url)`: it reduces
the URL to the bare host the same way the server does. Pass the URL your app is
configured with, never a request's `Host` header (the visitor controls it).

## Tauri, and other async code

The client's calls block (a network call at most, and only in `activate`, `revalidate`,
`deactivate` and `check_for_update`). `LicenseClient` is `Send + Sync`: keep one in an
`Arc` in your app's state and run those calls with `spawn_blocking`. `status()` and
`has_entitlement()` never touch the network, so they are fine anywhere.

```rust,ignore
use std::sync::Arc;
use signet_license::LicenseClient;

// in setup: app.manage(Arc::new(license(&data_dir)?));

#[tauri::command]
async fn activate(license: tauri::State<'_, Arc<LicenseClient>>, key: String)
    -> Result<Vec<String>, String> {
    let license = license.inner().clone();
    tauri::async_runtime::spawn_blocking(move || license.activate(&key, None))
        .await
        .map_err(|e| e.to_string())?
        .map(|claims| claims.entitlements)
        .map_err(|e| e.detail) // a sentence for the user
}
```

## A web app (axum, actix-web, Rocket)

```rust
use signet_license::{FileStorage, Instance, LicenseClient};

fn license(site_url: &str, public_key: &str) -> Result<LicenseClient, Box<dyn std::error::Error>> {
    Ok(LicenseClient::new(
        "https://api.example.com/t/your-account",
        "my-app",
        public_key,
        Instance::domain(site_url)?, // the configured URL, never a request's Host header
        FileStorage::new("var/license.json"),
    )?)
}

fn gate(license: &LicenseClient) -> bool {
    // in a middleware or extractor: offline, instant
    license.has_entitlement("pro") // false: answer 402, or hide the feature
}

fn scheduled(license: &LicenseClient) {
    // a background task, off the request path
    license.revalidate_if_due(5);
}
```

## What it handles for you

- **Verification in the spec's order:** three parts, EdDSA only (no `none`, no HMAC),
  the signature over the bytes as received, `exp`, then product and instance.
  `status().reason` says which step failed.
- **Re-check rules:** a verified token replaces the stored one; only `revoked`,
  `refunded`, `Instance not activated` and `Unknown license key` remove a license.
  Outages, proxies, captive portals and bad signatures keep it, and a failed attempt is
  retried after 6 hours. The attempt is recorded before the call, so several processes
  starting during a slow re-check don't all repeat it.
- **HTTPS only**, with plain HTTP allowed for `localhost` while developing. The built-in
  client won't follow a redirect from HTTPS down to HTTP.
- **Paths are appended to your account URL**, never resolved against the host, so
  `/t/<account>` is kept. The same goes for update download links.
- **No malleable signatures:** a signature with a non-canonical `S` is refused.

## Updates

Publishing a release in the console is covered in [Ship an update](https://signetzero.com/docs/releases/ship-an-update/).

```rust
use signet_license::LicenseClient;

fn update(license: &LicenseClient) {
    match license.check_for_update(env!("CARGO_PKG_VERSION"), "stable", None) {
        Ok(Some(update)) => {
            // update.download_url is valid for 15 minutes: download right away
        }
        Ok(None) => {} // up to date, or nothing published yet
        Err(e) => eprintln!("{e}"), // the license can't get updates (expired, revoked)
    }
}
```

Versions compare numerically (1.10.0 is newer than 1.9.2) and a pre-release sorts below
its release (2.0.0-beta is older than 2.0.0). A platform build is asked for with
`target`, for example `check_for_update(version, "stable", Some("linux-x86_64"))`; its
`signature` is yours to verify before installing. A Tauri app can use Tauri's own
updater instead: the spec's Updates section has the endpoint to give it.

## Where to keep the license

`FileStorage` writes JSON (mode 600 on Unix) and replaces the file in one step, so a
reader never sees half a write. It holds the license key, so keep it with the app's
private data. The file has the same format as the Python SDK's. To keep it elsewhere
(a database row, the system keychain), implement `Storage` (`get`, `set`, `clear`);
`Stored::to_json` and `Stored::from_json` give the text to keep.

## Transport

The default transport is `ureq` with rustls and the Mozilla root certificates. To use
`reqwest`, a proxy or your own certificates, pass `LicenseClient::with_http` any
function or closure of this shape:

```rust
use std::time::Duration;
use signet_license::{Instance, LicenseClient, MemoryStorage};

fn client(public_key: &str) -> Result<LicenseClient, Box<dyn std::error::Error>> {
    // (method, url, JSON body for POST, extra headers as (name, value) pairs, timeout)
    // -> Some((status, body text)), or None on a network error
    let http = |_method: &str, _url: &str, _body: Option<&str>, _headers: &[(&str, &str)],
                _timeout: Duration|
     -> Option<(u16, String)> {
        None // call reqwest::blocking, a proxy, your own certificates...
    };
    Ok(LicenseClient::with_http(
        "https://api.example.com/t/your-account",
        "my-app",
        public_key,
        Instance::new("machine", "an-install-id")?,
        MemoryStorage::default(),
        http,
    )?)
}
```

## A note on native code

A compiled binary is harder to change than a script, but a user who patches it can
still remove any check. What this stops is the common case: a key shared between
machines, a refunded copy that keeps working, a copy installed past its seats. Keep the
public key in your code (not in a config file or setting the user can change), so
nobody can swap in their own and sign their own tokens.

## Developing against the sandbox

Test without real customers first: the [sandbox guide](https://signetzero.com/docs/getting-started/sandbox-testing/) explains the setup.

Point the server URL at `<your server URL>/sandbox` and use the sandbox public key from
`<server>/kit/keys.json`. The test keys `TEST-VALID`, `TEST-LIFETIME`, `TEST-EXPIRED`,
`TEST-REVOKED`, `TEST-SEATS-FULL` and `TEST-SERVER-DOWN` behave as the spec lists. The
sandbox key must never ship in your app: switch to the live key and server URL for
release builds.

## Development

```text
cargo test
```

The tests run the kit's vectors (`testdata/test-vectors.json`, a copy of the kit's vectors),
check that an altered signature is refused, then drive the client against a scripted
server. Tested with Rust 1.92 on Windows, and end to end against a running server: the
sandbox test keys, then a live license through update, download and revocation.

## Other languages

Signet has SDKs for ten languages, all built on the same client spec: see
[Signet SDKs](https://signetzero.com/docs/sdks/).
