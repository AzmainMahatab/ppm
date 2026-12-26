//! Bringing a root's copy of the application catalog up to date.
//!
//! The catalog is maintained and published apart from `ppm`, in its own repository, so that a new
//! or corrected application reaches everyone without a new `ppm`. Its entries say what is
//! downloaded and run, so a catalog counts only with a valid signature (ADR-010).

use anyhow::{Context, Result, bail};
use minisign_verify::{PublicKey, Signature};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::core::app_list::{HeldCatalog, replace_json};
use crate::core::layout::PortableLayout;
use crate::package::http::HttpClients;

/// Where GitHub serves the catalog's latest release. It is a plain download, which GitHub does not
/// count against its hourly limit of API requests.
const CATALOG_URL: &str =
    "https://github.com/AzmainMahatab/ppm-catalog/releases/latest/download/catalog-v1.json";

/// The format of the catalog this `ppm` reads. An incompatible one is published under another
/// name, beside this one.
const FORMAT: u32 = 1;

/// The keys a catalog may be signed with.
///
/// # Why two
/// The catalog's repository signs with the first. The second is kept offline and used only if the
/// first is lost or stolen: `ppm` versions already in use then accept the catalogs signed with it,
/// while a new version drops the first.
const TRUSTED_KEYS: [&str; 2] = [
    "RWQ5WyXzFTG9Sf4lvBLv2ygWasF6faN8xms9bbJF/tNrJ+nj59twBdse",
    "RWTE021wnawp4AkQHf8XH2jSBccgnStnNzt6NuTFl+WHybvK7QLBlOhY",
];

/// The application lists `ppm` wrote into a root's `apps.json` before the catalog was separate.
const SHIPPED_LISTS: [&str; 2] = [
    include_str!("catalog/shipped/0.1.json"),
    include_str!("catalog/shipped/0.2.json"),
];

/// Where a catalog comes from and whose signature it must carry.
#[derive(Debug, Clone)]
pub struct CatalogSource {
    url: String,
    trusted_keys: Vec<PublicKey>,
}

impl CatalogSource {
    /// The catalog maintained with `ppm`.
    pub fn official() -> Self {
        let trusted_keys = TRUSTED_KEYS
            .iter()
            .map(|key| PublicKey::from_base64(key).expect("invariant: the embedded keys are valid"))
            .collect();
        Self::new(CATALOG_URL, trusted_keys)
    }

    pub fn new(url: impl Into<String>, trusted_keys: Vec<PublicKey>) -> Self {
        Self {
            url: url.into(),
            trusted_keys,
        }
    }
}

/// The published file: the catalog as text, and the signature over exactly that text.
///
/// # Why one file
/// Two files are two requests, and a catalog published between them pairs a list with the
/// signature of another.
#[derive(Deserialize)]
struct SignedCatalog {
    catalog: String,
    signature: String,
}

/// The catalog inside. Fields this version does not know are ignored; each entry is judged on its
/// own by [`HeldCatalog`].
#[derive(Deserialize)]
struct PublishedCatalog {
    format: u32,
    published: u64,
    apps: BTreeMap<String, Value>,
}

/// Downloads the catalog into `root`. On an error the root keeps the catalog it has.
pub fn refresh(clients: &HttpClients, root: &Path, source: &CatalogSource) -> Result<()> {
    let published = download(clients, source).context("The application catalog could not be updated")?;
    let held = HeldCatalog::read(root)?.unwrap_or_default();
    if published.published < held.published {
        bail!(
            "The application catalog was not updated: the one offered was published before the one \
             this folder has"
        );
    }

    let next = held.succeeded_by(published.published, published.apps);
    if next != held {
        next.write(root)?;
        tracing::info!("✓ Updated the application catalog");
    }
    hand_over_shipped_entries(root, &next)
}

/// Like [`refresh`], for a command that can do its work with the catalog at hand.
pub fn refresh_or_keep(clients: &HttpClients, root: &Path, source: &CatalogSource) {
    if let Err(error) = refresh(clients, root, source) {
        tracing::warn!("{error:#}. Continuing with the list this folder has.");
    }
}

fn download(clients: &HttpClients, source: &CatalogSource) -> Result<PublishedCatalog> {
    let signed: SignedCatalog = clients
        .metadata()
        .get(&source.url)
        .send()
        .and_then(|response| response.error_for_status())
        .with_context(|| format!("Failed to download '{}'", source.url))?
        .json()
        .with_context(|| format!("'{}' is not a signed catalog", source.url))?;
    signed.open(&source.trusted_keys)
}

impl SignedCatalog {
    /// The catalog inside, once its signature has been checked.
    fn open(&self, trusted_keys: &[PublicKey]) -> Result<PublishedCatalog> {
        let signature = Signature::decode(&self.signature).context("Its signature is not readable")?;
        let is_trusted = trusted_keys
            .iter()
            .any(|key| key.verify(self.catalog.as_bytes(), &signature, false).is_ok());
        if !is_trusted {
            bail!("Its signature is not valid, so it was refused");
        }
        let catalog: PublishedCatalog =
            serde_json::from_str(&self.catalog).context("The signed catalog is not readable")?;
        if catalog.format != FORMAT {
            bail!("It has format {}, not {FORMAT}", catalog.format);
        }
        Ok(catalog)
    }
}

/// Takes the entries an earlier `ppm` wrote into `apps.json`, and nobody changed, out of it: they
/// would hide the catalog's own, newer ones.
///
/// # Why on every refresh
/// Interrupted after the catalog was written, the next refresh finishes the work.
fn hand_over_shipped_entries(root: &Path, catalog: &HeldCatalog) -> Result<()> {
    let path = PortableLayout::new(root).own_apps();
    let content = match fs::read(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("Failed to read '{}'", path.display())),
    };
    let mut own: Value = serde_json::from_slice(&content)
        .with_context(|| format!("Failed to parse manifest '{}'", path.display()))?;
    // What else may be wrong with the file is reported where it is read as a manifest.
    let Some(apps) = own.get_mut("apps").and_then(Value::as_object_mut) else {
        return Ok(());
    };

    let shipped: Vec<Value> = SHIPPED_LISTS
        .iter()
        .map(|list| serde_json::from_str(list).expect("invariant: the shipped lists are JSON"))
        .collect();
    let before = apps.len();
    apps.retain(|id, entry| {
        let is_unchanged = shipped.iter().any(|list| list["apps"].get(id) == Some(&*entry));
        !(is_unchanged && catalog.offers(id))
    });
    if apps.len() < before {
        replace_json(&path, &own)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
