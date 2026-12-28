use crate::core::arch::CpuArch;
use crate::core::config::{
    AppDefinition, ElectronManifestCheck, GitHubReleaseCheck, JsonApiCheck, RegexUrlCheck, VersionCheckConfig,
};
use crate::package::http::{GITHUB_TOKEN_VARIABLE, HttpClients};
use crate::package::pe_info::{get_electron_package_version, get_pe_product_version};
use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;
use reqwest::StatusCode;
use reqwest::blocking::Response;
use reqwest::header::AUTHORIZATION;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

pub struct RemoteRelease {
    pub version: String,
    pub download_url: String,
}

/// The version of an installed application, or `None` when it is absent or names no version.
///
/// The release it was installed from is reported while the executable is still the one that
/// install put there; after that, for example once the application updated itself, the
/// executable's own version is.
pub fn detect_local_version(root: &Path, app_def: &AppDefinition, arch: CpuArch) -> Option<String> {
    if !app_def.is_installed_for_arch(root, arch) {
        return None;
    }

    let own_version = own_version(root, app_def, arch);
    match ReleaseRecord::read(&app_def.app_dir_for_arch(root, arch)) {
        Ok(Some(record)) if record.executable_version == own_version => Some(record.release),
        Ok(_) => own_version,
        Err(error) => {
            tracing::warn!("{error:#}; using the executable's own version");
            own_version
        }
    }
}

fn own_version(root: &Path, app_def: &AppDefinition, arch: CpuArch) -> Option<String> {
    let exe_path = app_def.executable_for_arch(root, arch)?;
    get_pe_product_version(&exe_path).or_else(|| get_electron_package_version(&exe_path))
}

/// Which release an installation came from, kept in the application's own folder so that it is
/// replaced and removed together with it.
///
/// # Why the executable's version is not enough
/// Publishers write the two differently, so an application that was current looked outdated and
/// was downloaded again by every update.
///
/// # Ex
/// 7-Zip releases `26.06`, and its executable says `26.6.0`; GitHub CLI's says `0.0.0`
#[derive(Debug, Serialize, Deserialize)]
pub struct ReleaseRecord {
    release: String,
    /// What the executable said at install time.
    executable_version: Option<String>,
}

impl ReleaseRecord {
    const FILE_NAME: &str = ".ppm-release.json";

    /// Records that the application now in place was installed from `release`.
    pub fn write(root: &Path, app_def: &AppDefinition, arch: CpuArch, release: &str) -> Result<()> {
        let record = Self {
            release: release.to_string(),
            executable_version: own_version(root, app_def, arch),
        };
        let path = app_def.app_dir_for_arch(root, arch).join(Self::FILE_NAME);
        fs::write(&path, serde_json::to_vec(&record)?)
            .with_context(|| format!("Failed to write '{}'", path.display()))
    }

    fn read(app_dir: &Path) -> Result<Option<Self>> {
        let path = app_dir.join(Self::FILE_NAME);
        let content = match fs::read(&path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("Failed to read '{}'", path.display()));
            }
        };
        serde_json::from_slice(&content)
            .map(Some)
            .with_context(|| format!("Failed to parse '{}'", path.display()))
    }
}

/// Substitutes the release-template placeholders a `url_template` may carry.
///
/// # Why one expander
/// Three of the four strategies spelled out the same two `replace` calls, so a new placeholder
/// had to be added in three places or the strategies would diverge.
fn expand_release_template(template: &str, version: &str, arch: CpuArch) -> String {
    template
        .replace("{version}", version)
        .replace("{arch}", arch.as_str())
}

/// Resolves a file reference from an Electron update manifest against the manifest's own URL.
///
/// # Why `Url::join` rather than splitting on the last `/`
/// A reference may be absolute, relative, or root-relative, and the manifest URL may carry a
/// query string; standard URL resolution handles each, where string splitting kept the query
/// and mis-joined root-relative paths.
///
/// # Ex
/// `https://h/m/latest.yml?x=1` + `App 1.0.exe` -> `https://h/m/App%201.0.exe`
fn resolve_manifest_reference(manifest_url: &str, reference: &str) -> Result<String> {
    let base = reqwest::Url::parse(manifest_url)
        .map_err(|error| anyhow!("Malformed Electron manifest URL '{manifest_url}': {error}"))?;
    let resolved = base
        .join(reference)
        .map_err(|error| anyhow!("Cannot resolve '{reference}' against '{manifest_url}': {error}"))?;
    Ok(resolved.into())
}

/// Fetches the latest upstream version and resolved download URL for a specific CPU architecture.
pub fn check_remote_version(
    clients: &HttpClients,
    config: &VersionCheckConfig,
    arch: CpuArch,
) -> Result<RemoteRelease> {
    let release = fetch_release(clients, config, arch)?;
    check_version_text(&release.version)?;
    Ok(release)
}

/// Rejects a remote version string that is not plain version text.
///
/// # Why
/// The version comes from a server response and becomes part of the cached archive's file name
/// and of what `ppm check` prints. A value carrying a path separator, a drive colon or a control
/// character would turn that file name into a different path; real version strings never need
/// anything beyond the characters allowed here.
///
/// # Ex
/// `1.2.3`, `2024.10.1-beta+7`, `1.0_rc1` -> accepted; `../x`, `1.0\evil`, `` -> rejected
fn check_version_text(version: &str) -> Result<()> {
    let is_version_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_');
    if version.is_empty() || !version.chars().all(is_version_char) || version.chars().all(|c| c == '.') {
        bail!("Remote release reported an unusable version string {version:?}");
    }
    Ok(())
}

/// Requests a release-metadata document, accepting only a successful response.
///
/// # Why the status is checked before the body is read
/// An error page is still a body: a 404 or 503 carrying JSON or HTML used to be parsed as the
/// release document, surfacing as a missing-key error - or, when the error body happened to hold
/// the expected keys, as a release that was never published.
fn fetch_metadata(clients: &HttpClients, url: &str) -> Result<Response> {
    let response = clients
        .metadata()
        .get(url)
        .send()
        .with_context(|| format!("Failed to request release metadata from '{url}'"))?;
    response
        .error_for_status()
        .with_context(|| format!("Release endpoint '{url}' did not serve its document"))
}

/// Requests a document from GitHub's API, signed with the user's token where there is one.
///
/// # Why
/// GitHub allows 60 requests an hour without a token, counted per network address. People behind
/// one address, as in an office or on a hosted build machine, use that up together.
fn fetch_github_metadata(clients: &HttpClients, url: &str) -> Result<Response> {
    let mut request = clients.metadata().get(url);
    if let Some(authorization) = clients.github_authorization() {
        request = request.header(AUTHORIZATION, authorization);
    }
    let response = request
        .send()
        .with_context(|| format!("Failed to request release metadata from '{url}'"))?;
    if is_rate_limited(&response) {
        bail!(
            "GitHub's hourly request limit is used up, so '{url}' was refused ({}). \
             Try again later, or set {GITHUB_TOKEN_VARIABLE} to a GitHub access token for a higher limit",
            response.status()
        );
    }
    response
        .error_for_status()
        .with_context(|| format!("Release endpoint '{url}' did not serve its document"))
}

/// Tells GitHub's limit from its other refusals, which carry the same status.
fn is_rate_limited(response: &Response) -> bool {
    let refused = matches!(
        response.status(),
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
    );
    refused
        && response
            .headers()
            .get("x-ratelimit-remaining")
            .is_some_and(|remaining| remaining == "0")
}

fn fetch_release(clients: &HttpClients, config: &VersionCheckConfig, arch: CpuArch) -> Result<RemoteRelease> {
    match config {
        VersionCheckConfig::ElectronManifest(ElectronManifestCheck {
            url,
            version_key,
            url_template,
        }) => {
            let manifest_url = url
                .resolve(arch)
                .ok_or_else(|| anyhow!("No manifest URL configured for arch '{}'", arch.as_str()))?;

            let response = fetch_metadata(clients, &manifest_url)?;
            let text = response.text()?;

            let yaml: Value = serde_saphyr::from_str(&text)
                .with_context(|| format!("Electron update manifest '{manifest_url}' is not valid YAML"))?;

            let key_name = version_key.as_deref().unwrap_or("version");
            let version_val = yaml
                .get(key_name)
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Key '{key_name}' not found in YAML manifest"))?
                .to_string();

            let download_url = if let Some(tpl) = url_template {
                let resolved_tpl = tpl
                    .resolve(arch)
                    .ok_or_else(|| anyhow!("No URL template configured for arch '{}'", arch.as_str()))?;
                expand_release_template(&resolved_tpl, &version_val, arch)
            } else if let Some(files) = yaml.get("files").and_then(|f| f.as_array()) {
                let first_file = files
                    .first()
                    .and_then(|f| f.get("url"))
                    .and_then(|u| u.as_str())
                    .ok_or_else(|| anyhow!("No file URL found in Electron manifest files array"))?;
                resolve_manifest_reference(&manifest_url, first_file)?
            } else if let Some(path) = yaml.get("path").and_then(|p| p.as_str()) {
                resolve_manifest_reference(&manifest_url, path)?
            } else {
                bail!("Could not resolve download URL from Electron manifest");
            };

            Ok(RemoteRelease {
                version: version_val,
                download_url,
            })
        }

        VersionCheckConfig::GitHubRelease(GitHubReleaseCheck { repo, asset_pattern }) => {
            let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
            let resp = fetch_github_metadata(clients, &api_url)?;
            let json: Value = resp.json()?;

            let tag_name = json
                .get("tag_name")
                .and_then(|t| t.as_str())
                .ok_or_else(|| anyhow!("Missing tag_name in GitHub release"))?;

            let version = tag_name.strip_prefix('v').unwrap_or(tag_name).to_string();

            let assets = json
                .get("assets")
                .and_then(|a| a.as_array())
                .ok_or_else(|| anyhow!("Missing assets array in GitHub release"))?;

            let pattern_str = match asset_pattern {
                Some(p) => p
                    .resolve(arch)
                    .ok_or_else(|| anyhow!("No asset pattern defined for arch '{}'", arch.as_str()))?,
                None => format!(".*{}.*\\.zip", arch.as_str()),
            };

            let re = Regex::new(&pattern_str)?;

            let mut matched_url = None;
            for asset in assets {
                let name = asset.get("name").and_then(|n| n.as_str()).unwrap_or("");
                if re.is_match(name)
                    && let Some(dl_url) = asset.get("browser_download_url").and_then(|u| u.as_str())
                {
                    matched_url = Some(dl_url.to_string());
                    break;
                }
            }

            let download_url = matched_url.ok_or_else(|| {
                anyhow!(
                    "No asset matching pattern '{}' found in GitHub release {} for arch '{}'",
                    pattern_str,
                    tag_name,
                    arch.as_str()
                )
            })?;

            Ok(RemoteRelease {
                version,
                download_url,
            })
        }

        VersionCheckConfig::JsonApi(JsonApiCheck {
            url,
            version_key,
            url_key,
            url_template,
        }) => {
            let api_url = url
                .resolve(arch)
                .ok_or_else(|| anyhow!("No JSON API URL configured for arch '{}'", arch.as_str()))?;

            let v_key = version_key
                .resolve(arch)
                .ok_or_else(|| anyhow!("No version_key configured for arch '{}'", arch.as_str()))?;

            let resp = fetch_metadata(clients, &api_url)?;
            let json: Value = resp.json()?;

            let version = resolve_json_query(&json, &v_key)?
                .as_str()
                .ok_or_else(|| anyhow!("Value at '{v_key}' is not a string in JSON"))?
                .to_string();

            let download_url = if let Some(tpl) = url_template {
                let resolved_tpl = tpl
                    .resolve(arch)
                    .ok_or_else(|| anyhow!("No URL template configured for arch '{}'", arch.as_str()))?;
                expand_release_template(&resolved_tpl, &version, arch)
            } else if let Some(uk) = url_key {
                let resolved_uk = uk
                    .resolve(arch)
                    .ok_or_else(|| anyhow!("No url_key configured for arch '{}'", arch.as_str()))?;
                resolve_json_query(&json, &resolved_uk)?
                    .as_str()
                    .ok_or_else(|| anyhow!("Value at '{resolved_uk}' is not a string in JSON"))?
                    .to_string()
            } else {
                bail!("Either url_key or url_template must be provided for json_api");
            };

            Ok(RemoteRelease {
                version,
                download_url,
            })
        }

        VersionCheckConfig::RegexUrl(RegexUrlCheck {
            url,
            regex,
            url_template,
        }) => {
            let scrape_url = url
                .resolve(arch)
                .ok_or_else(|| anyhow!("No scrape URL configured for arch '{}'", arch.as_str()))?;

            let regex_str = regex
                .resolve(arch)
                .ok_or_else(|| anyhow!("No regex configured for arch '{}'", arch.as_str()))?;

            let tpl_str = url_template
                .resolve(arch)
                .ok_or_else(|| anyhow!("No URL template configured for arch '{}'", arch.as_str()))?;

            let resp = fetch_metadata(clients, &scrape_url)?;
            let body = resp.text()?;

            let re = Regex::new(&regex_str)?;

            let caps = re
                .captures(&body)
                .ok_or_else(|| anyhow!("Regex '{regex_str}' did not match body of '{scrape_url}'"))?;

            let matched_url = caps
                .get(0)
                .expect("invariant: capture group 0 (the whole match) is always present")
                .as_str()
                .replace(r"\u002F", "/");

            let version = caps
                .get(1)
                .map(|m| m.as_str().to_string())
                .ok_or_else(|| anyhow!("Regex did not capture group 1 for version"))?;

            let download_url = if tpl_str.contains("{url}") || tpl_str == "{0}" {
                tpl_str
                    .replace("{url}", &matched_url)
                    .replace("{0}", &matched_url)
            } else {
                expand_release_template(&tpl_str, &version, arch)
            };

            Ok(RemoteRelease {
                version,
                download_url,
            })
        }
    }
}

/// Resolves a JSON pointer / query string supporting predicates (e.g. `/0/Releases[Platform=Windows,Architecture=x64]/ProductVersion`).
fn resolve_json_query<'a>(mut current: &'a Value, query: &str) -> Result<&'a Value> {
    let parts = query.trim_start_matches('/').split('/');

    for part in parts {
        if part.is_empty() {
            continue;
        }

        if let Some((array_name, predicate_str)) = part.split_once('[') {
            let predicate = predicate_str.trim_end_matches(']');
            if !array_name.is_empty() {
                current = current
                    .get(array_name)
                    .ok_or_else(|| anyhow!("Key '{array_name}' not found in JSON object"))?;
            }

            let array = current
                .as_array()
                .ok_or_else(|| anyhow!("Expected array at '{part}' but found other JSON type"))?;

            let mut matched = None;
            let conditions: Vec<(&str, &str)> = predicate
                .split(',')
                .filter_map(|cond| cond.split_once('='))
                .collect();

            for item in array {
                let mut all_match = true;
                for &(key, expected_val) in &conditions {
                    let actual = item.get(key).and_then(|v| v.as_str()).unwrap_or("");
                    if !actual.eq_ignore_ascii_case(expected_val) {
                        all_match = false;
                        break;
                    }
                }
                if all_match {
                    matched = Some(item);
                    break;
                }
            }

            current = matched
                .ok_or_else(|| anyhow!("No element matching predicate '[{predicate}]' found in array"))?;
        } else if let Ok(idx) = part.parse::<usize>() {
            current = current
                .get(idx)
                .ok_or_else(|| anyhow!("Index {idx} out of bounds in JSON array"))?;
        } else {
            current = current
                .get(part)
                .ok_or_else(|| anyhow!("Key '{part}' not found in JSON object"))?;
        }
    }

    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: an application whose executable words its version differently from its release
    /// was never recognised as current.
    #[test]
    fn the_installed_release_is_reported_until_the_executable_changes() {
        let root = tempfile::tempdir().expect("tempdir");
        let app: AppDefinition = serde_json::from_value(serde_json::json!({
            "name": "Demo", "target_dir": "Demo", "executable": "demo.exe",
            "version_check": {"type": "github_release", "repo": "owner/repo"},
            "package": {"type": "zip"}
        }))
        .expect("invariant: test definition is schema-valid");
        let exe = app.app_dir_for_arch(root.path(), CpuArch::X64).join("demo.exe");
        fs::create_dir_all(exe.parent().expect("app dir")).expect("create app dir");
        fs::write(&exe, b"an executable naming no version").expect("write executable");
        let detected = || detect_local_version(root.path(), &app, CpuArch::X64);

        assert_eq!(detected(), None);
        ReleaseRecord::write(root.path(), &app, CpuArch::X64, "26.06").expect("record");
        assert_eq!(detected().as_deref(), Some("26.06"));

        // The application updated itself to a build that names its version.
        fs::copy(r"C:\Windows\System32\kernel32.dll", &exe).expect("replace executable");
        let own = detected().expect("the new executable's version");
        assert_ne!(own, "26.06");
    }
    use crate::package::http::TrustRoots;
    use serde_json::json;

    fn clients_trusting_the_mock() -> HttpClients {
        let authority = reqwest::Certificate::from_pem(httpmock::server::DEFAULT_CA_CERTIFICATE.as_bytes())
            .expect("httpmock's CA certificate is valid PEM");
        HttpClients::new(&TrustRoots::Only(vec![authority])).expect("clients")
    }

    #[test]
    fn the_github_token_goes_to_github_only() {
        let server = httpmock::MockServer::start();
        let signed = server.mock(|when, then| {
            when.path("/github")
                .header("authorization", "Bearer secret-token");
            then.status(200);
        });
        let elsewhere = server.mock(|when, then| {
            when.path("/other").header_missing("authorization");
            then.status(200);
        });
        let clients = clients_trusting_the_mock()
            .with_github_token("secret-token")
            .expect("a valid token");

        fetch_github_metadata(&clients, &server.url("/github")).expect("the signed request");
        fetch_metadata(&clients, &server.url("/other")).expect("the request without the token");
        signed.assert();
        elsewhere.assert();
        assert!(!format!("{clients:?}").contains("secret-token"));
    }

    #[test]
    fn only_a_used_up_limit_is_reported_as_one() {
        let server = httpmock::MockServer::start();
        server.mock(|when, then| {
            when.path("/limited");
            then.status(403).header("x-ratelimit-remaining", "0");
        });
        server.mock(|when, then| {
            when.path("/forbidden");
            then.status(403).header("x-ratelimit-remaining", "57");
        });
        let clients = clients_trusting_the_mock();
        let refusal = |path: &str| {
            let error = fetch_github_metadata(&clients, &server.url(path)).expect_err("a refusal");
            format!("{error:#}")
        };

        assert!(refusal("/limited").contains("GITHUB_TOKEN"));
        let forbidden = refusal("/forbidden");
        assert!(
            forbidden.contains("403") && !forbidden.contains("limit"),
            "{forbidden}"
        );
    }

    #[test]
    fn an_error_status_from_a_release_endpoint_is_reported_not_parsed() {
        let server = httpmock::MockServer::start();
        // Why a well-formed release document as the error body: it is exactly what a parser
        // would accept, so only the status can tell this response apart from a real release.
        server.mock(|when, then| {
            when.path("/latest.json");
            then.status(503)
                .json_body(json!({ "tag": "9.9.9", "url": "https://h/App.zip" }));
        });
        let config: VersionCheckConfig = serde_json::from_value(json!({
            "type": "json_api",
            "url": server.url("/latest.json"),
            "version_key": "/tag",
            "url_key": "/url"
        }))
        .expect("schema-valid check");
        let clients = clients_trusting_the_mock();

        let error = match check_remote_version(&clients, &config, CpuArch::X64) {
            Ok(release) => panic!("a 503 was taken as release {}", release.version),
            Err(error) => format!("{error:#}"),
        };
        assert!(error.contains("503"), "{error}");
    }

    #[test]
    fn only_plain_version_text_is_accepted_from_a_remote() {
        for accepted in ["1.2.3", "2024.10.1-beta+7", "1.0_rc1", "138.0.3351.83"] {
            assert!(check_version_text(accepted).is_ok(), "{accepted}");
        }
        for rejected in [
            "",
            "..",
            "../x",
            r"1.0\evil",
            "1.0/evil",
            "C:1",
            "1.0 beta",
            "1\n2",
        ] {
            assert!(check_version_text(rejected).is_err(), "{rejected:?}");
        }
    }

    #[test]
    fn electron_file_references_resolve_against_the_manifest_url() {
        let manifest = "https://updates.example.com/win/latest.yml?channel=stable";
        assert_eq!(
            resolve_manifest_reference(manifest, "App Setup 1.0.exe").unwrap(),
            "https://updates.example.com/win/App%20Setup%201.0.exe"
        );
        assert_eq!(
            resolve_manifest_reference(manifest, "/dl/App.exe").unwrap(),
            "https://updates.example.com/dl/App.exe"
        );
        assert_eq!(
            resolve_manifest_reference(manifest, "https://cdn.example.com/App.exe").unwrap(),
            "https://cdn.example.com/App.exe"
        );
    }

    #[test]
    fn resolves_nested_keys_and_array_indices() {
        let value = json!({"a": {"b": [10, 20]}});
        assert_eq!(resolve_json_query(&value, "/a/b/1").unwrap(), &json!(20));
    }

    #[test]
    fn resolves_predicate_selected_array_element() {
        let value = json!({"Releases": [
            {"Platform": "win32", "Architecture": "x64", "ProductVersion": "1.2.3"},
            {"Platform": "win32", "Architecture": "arm64", "ProductVersion": "2.0.0"}
        ]});

        let selected = resolve_json_query(
            &value,
            "/Releases[Platform=win32,Architecture=x64]/ProductVersion",
        )
        .unwrap();
        assert_eq!(selected.as_str().unwrap(), "1.2.3");
    }

    #[test]
    fn missing_key_and_unmatched_predicate_are_errors() {
        let value = json!({"a": 1});
        assert!(resolve_json_query(&value, "/missing").is_err());

        let array = json!({"Releases": [{"Platform": "linux"}]});
        assert!(resolve_json_query(&array, "/Releases[Platform=win32]/X").is_err());
    }
}
