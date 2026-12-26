//! Refreshing against a local HTTPS host that serves catalogs signed with keys made for the test.

use std::io::Cursor;

use httpmock::MockServer;
use httpmock::server::DEFAULT_CA_CERTIFICATE;
use minisign::{KeyAlgorithm, KeyPair};
use serde_json::json;

use super::*;
use crate::core::app_list::AppList;
use crate::package::http::TrustRoots;

struct Publisher {
    key: KeyPair,
}

impl Publisher {
    fn new() -> Self {
        Self {
            key: KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).expect("key pair"),
        }
    }

    fn public_key(&self) -> PublicKey {
        PublicKey::from_base64(&self.key.pk.to_base64()).expect("public key")
    }

    fn sign(&self, catalog: &str) -> Value {
        let signature =
            minisign::sign(None, &self.key.sk, Cursor::new(catalog), None, None).expect("signature");
        json!({ "catalog": catalog, "signature": String::from(signature) })
    }
}

fn catalog(published: u64, apps: Value) -> String {
    json!({ "format": 1, "published": published, "apps": apps }).to_string()
}

fn entry(name: &str) -> Value {
    json!({
        "name": name, "target_dir": name, "executable": "app.exe",
        "version_check": {"type": "github_release", "repo": "o/r"}, "package": {"type": "zip"}
    })
}

/// A set-up root whose `apps.json` holds `own`.
fn root_with(own: Value) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("temp root");
    let path = PortableLayout::new(root.path()).own_apps();
    fs::create_dir_all(path.parent().expect("parent")).expect(".ppm");
    fs::write(path, own.to_string()).expect("apps.json");
    root
}

fn clients() -> HttpClients {
    let authority = reqwest::Certificate::from_pem(DEFAULT_CA_CERTIFICATE.as_bytes())
        .expect("httpmock's CA certificate is valid PEM");
    HttpClients::new(&TrustRoots::Only(vec![authority])).expect("build HTTP clients")
}

/// Refreshes `root` from a host that serves `file`, trusting `key`.
fn refresh_from(root: &Path, file: &Value, key: PublicKey) -> Result<()> {
    let server = MockServer::start();
    let served = server.mock(|when, then| {
        when.method("GET").path("/catalog-v1.json");
        then.status(200).json_body(file.clone());
    });
    let source = CatalogSource::new(server.url("/catalog-v1.json"), vec![key]);
    let outcome = refresh(&clients(), root, &source);
    served.assert_calls(1);
    outcome
}

fn names(root: &Path) -> Vec<String> {
    let list = AppList::read(root).expect("readable list");
    list.manifests.apps.into_values().map(|app| app.name).collect()
}

#[test]
fn a_published_application_reaches_a_root_and_a_later_catalog_replaces_it() {
    let publisher = Publisher::new();
    let root = root_with(json!({"apps": {"mine": entry("Mine")}}));

    let first = publisher.sign(&catalog(100, json!({"a": entry("A")})));
    refresh_from(root.path(), &first, publisher.public_key()).expect("first catalog");
    assert_eq!(names(root.path()), ["A", "Mine"]);

    let second = publisher.sign(&catalog(200, json!({"a": entry("Better A"), "b": entry("B")})));
    refresh_from(root.path(), &second, publisher.public_key()).expect("second catalog");
    assert_eq!(names(root.path()), ["Better A", "B", "Mine"]);
}

#[test]
fn a_catalog_that_is_changed_signed_by_another_or_older_is_refused() {
    let publisher = Publisher::new();
    let root = root_with(json!({"apps": {}}));
    let good = publisher.sign(&catalog(200, json!({"a": entry("A")})));
    refresh_from(root.path(), &good, publisher.public_key()).expect("good catalog");

    let evil = catalog(300, json!({"a": entry("Evil")}));
    let mut changed = good;
    changed["catalog"] = json!(evil);
    let refused = [
        (changed, "signature is not valid"),
        (Publisher::new().sign(&evil), "signature is not valid"),
        (
            json!({"catalog": evil, "signature": ""}),
            "signature is not readable",
        ),
        (json!({"catalog": evil}), "not a signed catalog"),
        (
            publisher.sign(&catalog(199, json!({"a": entry("Old")}))),
            "published before",
        ),
        (
            publisher.sign(&json!({"format": 2, "published": 300, "apps": {}}).to_string()),
            "format 2",
        ),
    ];
    for (file, reason) in refused {
        let error = refresh_from(root.path(), &file, publisher.public_key()).expect_err(reason);
        assert!(format!("{error:#}").contains(reason), "{reason}: {error:#}");
        assert_eq!(names(root.path()), ["A"], "{reason}");
    }
}

#[test]
fn any_of_the_trusted_keys_may_have_signed() {
    let (active, reserve) = (Publisher::new(), Publisher::new());
    let signed: SignedCatalog =
        serde_json::from_value(reserve.sign(&catalog(1, json!({})))).expect("signed catalog");

    assert!(signed.open(&[active.public_key(), reserve.public_key()]).is_ok());
    assert!(signed.open(&[active.public_key()]).is_err());
}

#[test]
fn the_official_source_is_usable() {
    assert_eq!(CatalogSource::official().trusted_keys.len(), TRUSTED_KEYS.len());
}

/// Before the catalog was separate, `ppm init` wrote every application into `apps.json`.
#[test]
fn entries_an_earlier_ppm_wrote_move_to_the_catalog_and_changed_ones_stay() {
    let publisher = Publisher::new();
    let mut own: Value = serde_json::from_str(SHIPPED_LISTS[1]).expect("shipped list");
    own["apps"]["vlc"]["default_args"] = json!(["--fullscreen"]);
    own["apps"]["mine"] = entry("Mine");
    let root = root_with(own);

    // The catalog does not offer PuTTY, so the root's entry stays the only one.
    let file = publisher.sign(&catalog(
        1,
        json!({"firefox": entry("Firefox"), "vlc": entry("VLC"), "webview2": entry("WebView2")}),
    ));
    refresh_from(root.path(), &file, publisher.public_key()).expect("refresh");

    let path = PortableLayout::new(root.path()).own_apps();
    let left: Value = serde_json::from_slice(&fs::read(path).expect("apps.json")).expect("JSON");
    assert_eq!(left["apps"].get("firefox"), None);
    assert_eq!(left["apps"].get("webview2"), None);
    assert_eq!(left["apps"]["vlc"]["default_args"], json!(["--fullscreen"]));
    assert_eq!(left["apps"]["mine"], entry("Mine"));
    assert_eq!(left["apps"]["putty"]["name"], "PuTTY");
    assert_eq!(left["$schema"], "./apps.schema.json");

    let list = AppList::read(root.path()).expect("list");
    assert_eq!(list.manifests.apps["firefox"].target_dir.as_str(), "Firefox");
    assert!(list.manifests.apps["vlc"].default_args.is_some());
}

#[test]
fn an_unreachable_catalog_leaves_the_root_as_it_is() {
    let publisher = Publisher::new();
    let root = root_with(json!({"apps": {}}));
    let good = publisher.sign(&catalog(1, json!({"a": entry("A")})));
    refresh_from(root.path(), &good, publisher.public_key()).expect("good catalog");

    let server = MockServer::start();
    server.mock(|when, then| {
        when.any_request();
        then.status(503);
    });
    let source = CatalogSource::new(server.url("/catalog-v1.json"), vec![publisher.public_key()]);
    let error = refresh(&clients(), root.path(), &source).expect_err("unreachable");
    assert!(format!("{error:#}").contains("503"), "{error:#}");
    refresh_or_keep(&clients(), root.path(), &source);
    assert_eq!(names(root.path()), ["A"]);
}
