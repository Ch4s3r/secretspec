use crate::provider::{Provider, ProviderUrl};
use crate::{Result, SecretSpecError};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Command;
use std::sync::OnceLock;

/// Represents the login sub-object of a Bitwarden item.
#[derive(Debug, Deserialize)]
struct BitwardenLogin {
    password: Option<String>,
}

/// Represents a Bitwarden item retrieved from the CLI.
///
/// Deserializes the relevant fields from the JSON output of `bw list items`.
/// Secrets are stored as Login items where the secret value is held in the
/// `login.password` field, consistent with how LastPass stores them.
#[derive(Debug, Deserialize)]
struct BitwardenItem {
    /// UUID of the item, used for edit/delete operations.
    id: String,
    /// The item name, formatted as the full secret path.
    name: String,
    /// The login sub-object containing the password field.
    login: Option<BitwardenLogin>,
}

/// Represents a Bitwarden folder retrieved from the CLI.
#[derive(Debug, Deserialize)]
struct BitwardenFolder {
    id: String,
    name: String,
}

/// Configuration for the Bitwarden provider.
///
/// This struct contains the configuration options for interacting with Bitwarden
/// through the `bw` CLI tool.
///
/// # Examples
///
/// ```ignore
/// use secretspec::provider::bitwarden::BitwardenConfig;
///
/// // Create a default configuration
/// let config = BitwardenConfig::default();
///
/// // Create a configuration with a custom path prefix
/// let config = BitwardenConfig {
///     folder_prefix: Some("myteam/{project}/{profile}/{key}".to_string()),
///     ..Default::default()
/// };
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitwardenConfig {
    /// Optional item name format string for organizing secrets in Bitwarden.
    ///
    /// Supports placeholders: {project}, {profile}, and {key}.
    /// Defaults to "secretspec/{project}/{profile}/{key}" if not specified.
    pub folder_prefix: Option<String>,
    /// Name of the Bitwarden folder to store secrets in.
    ///
    /// The folder is created automatically if it does not exist.
    /// Defaults to "SecretSpec" if not specified.
    pub folder: Option<String>,
}

impl Default for BitwardenConfig {
    /// Creates a default BitwardenConfig with no folder prefix and no custom folder name.
    fn default() -> Self {
        Self {
            folder_prefix: None,
            folder: None,
        }
    }
}

impl TryFrom<&ProviderUrl> for BitwardenConfig {
    type Error = SecretSpecError;

    fn try_from(url: &ProviderUrl) -> std::result::Result<Self, Self::Error> {
        if url.scheme() != "bitwarden" {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "Invalid scheme '{}' for bitwarden provider",
                url.scheme()
            )));
        }

        let mut config = Self::default();

        if let Some(host) = url.host() {
            config.folder_prefix = Some(format!("{}{}", host, url.path()));
        }

        Ok(config)
    }
}

/// Bitwarden provider implementation for SecretSpec.
///
/// This provider integrates with the Bitwarden password manager through the `bw` CLI tool.
/// Secrets are stored as **Login items** with the secret value in the `login.password` field,
/// using a configurable item name format that defaults to: `secretspec/{project}/{profile}/{key}`.
/// This is consistent with how the LastPass provider stores secrets (`--password` flag).
///
/// # Session Management
///
/// The provider reads the `BW_SESSION` environment variable, which must be set before use:
///
/// ```sh
/// export BW_SESSION=$(bw unlock --raw)
/// ```
///
/// # Requirements
///
/// The Bitwarden CLI (`bw`) must be installed and the user must be logged in:
/// - macOS: `brew install bitwarden-cli`
/// - npm: `npm install -g @bitwarden/cli`
///
/// Authentication steps:
/// 1. `bw login` — authenticate with your Bitwarden account
/// 2. `export BW_SESSION=$(bw unlock --raw)` — unlock the vault and export the session key
///
/// # Examples
///
/// ```ignore
/// use secretspec::provider::bitwarden::{BitwardenProvider, BitwardenConfig};
///
/// // Create provider with default config
/// let provider = BitwardenProvider::default();
///
/// // Create provider with custom item name prefix
/// let config = BitwardenConfig {
///     folder_prefix: Some("acme/{project}/{profile}/{key}".to_string()),
/// };
/// let provider = BitwardenProvider::new(config);
/// ```
pub struct BitwardenProvider {
    config: BitwardenConfig,
    /// Cached authentication status to avoid repeated `bw status` calls.
    auth_verified: OnceLock<bool>,
    /// Cached SecretSpec folder UUID to avoid repeated `bw list folders` calls.
    folder_id_cache: OnceLock<String>,
}

crate::register_provider! {
    struct: BitwardenProvider,
    config: BitwardenConfig,
    name: "bitwarden",
    description: "Bitwarden password manager",
    schemes: ["bitwarden"],
    examples: ["bitwarden://", "bitwarden://my-prefix"],
}

impl BitwardenProvider {
    /// Creates a new BitwardenProvider with the given configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - The Bitwarden configuration to use
    pub fn new(config: BitwardenConfig) -> Self {
        Self {
            config,
            auth_verified: OnceLock::new(),
            folder_id_cache: OnceLock::new(),
        }
    }

    /// Resolves a valid Bitwarden session key.
    ///
    /// Looks for the `BW_SESSION` environment variable, which is set by running:
    /// `export BW_SESSION=$(bw unlock --raw)`
    ///
    /// # Errors
    ///
    /// Returns an error with setup instructions if `BW_SESSION` is not set.
    fn get_session(&self) -> Result<String> {
        if let Ok(session) = std::env::var("BW_SESSION")
            && !session.trim().is_empty()
        {
            return Ok(session.trim().to_string());
        }

        Err(SecretSpecError::ProviderOperationFailed(
            "Bitwarden vault is locked. Set the BW_SESSION environment variable to unlock:\n\n  \
              export BW_SESSION=$(bw unlock --raw)\n\n\
            Then re-run your command."
                .to_string(),
        ))
    }

    /// Executes a `bw` CLI command and returns its output.
    ///
    /// This is the core method for interacting with the Bitwarden CLI. It handles
    /// command execution, error detection, and provides helpful error messages
    /// for common issues like a missing CLI installation or a locked vault.
    ///
    /// # Arguments
    ///
    /// * `args` - Command line arguments to pass to `bw`
    /// * `session` - The Bitwarden session key (value of `BW_SESSION`)
    ///
    /// # Returns
    ///
    /// Returns the command's stdout as a `String` on success, or an error with
    /// detailed information about what went wrong.
    ///
    /// # Errors
    ///
    /// - Returns an error if the `bw` CLI is not installed
    /// - Returns an error if the vault is locked or the session key is invalid
    /// - Returns an error if the command fails for any other reason
    fn execute_bw(&self, args: &[&str], session: &str) -> Result<String> {
        let mut cmd = Command::new("bw");
        cmd.args(args);
        cmd.args(["--session", session]);

        let output = match cmd.output() {
            Ok(output) => output,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SecretSpecError::ProviderOperationFailed(
                    "Bitwarden CLI (bw) is not installed.\n\nTo install it:\n  \
                      - macOS: brew install bitwarden-cli\n  \
                      - npm:   npm install -g @bitwarden/cli\n\n\
                    After installation, run 'bw login' to authenticate."
                        .to_string(),
                ));
            }
            Err(e) => return Err(e.into()),
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            if stderr.contains("Vault is locked") || stderr.contains("not logged in") {
                return Err(SecretSpecError::ProviderOperationFailed(
                    "Bitwarden vault is locked. Run 'export BW_SESSION=$(bw unlock --raw)' to unlock.".to_string(),
                ));
            }
            return Err(SecretSpecError::ProviderOperationFailed(stderr));
        }

        String::from_utf8(output.stdout)
            .map_err(|e| SecretSpecError::ProviderOperationFailed(e.to_string()))
    }

    /// Checks the current Bitwarden login status (uncached).
    ///
    /// Runs `bw status` and inspects the JSON response.
    ///
    /// # Returns
    ///
    /// * `Ok(true)` - User is authenticated
    /// * `Ok(false)` - User is not authenticated
    /// * `Err(_)` - `bw` is not installed or the command failed
    fn is_logged_in(&self) -> Result<bool> {
        let output = match Command::new("bw").args(["status"]).output() {
            Ok(output) => output,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SecretSpecError::ProviderOperationFailed(
                    "Bitwarden CLI (bw) is not installed.\n\nTo install it:\n  \
                      - macOS: brew install bitwarden-cli\n  \
                      - npm:   npm install -g @bitwarden/cli\n\n\
                    After installation, run 'bw login' to authenticate."
                        .to_string(),
                ));
            }
            Err(e) => return Err(e.into()),
        };

        // `bw status` always exits 0; the status is in stdout JSON
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(!stdout.contains("\"unauthenticated\""))
    }

    /// Ensures the user is authenticated, caching the result for subsequent calls.
    ///
    /// This method only calls `bw status` once per provider instance, significantly
    /// improving performance when checking multiple secrets.
    ///
    /// # Returns
    ///
    /// * `Ok(())` - User is authenticated
    /// * `Err(_)` - User is not authenticated or command failed
    fn ensure_authenticated(&self) -> Result<()> {
        let is_auth = match self.auth_verified.get() {
            Some(v) => *v,
            None => {
                let v = self.is_logged_in()?;
                let _ = self.auth_verified.set(v);
                v
            }
        };
        if is_auth {
            Ok(())
        } else {
            Err(SecretSpecError::ProviderOperationFailed(
                "Not logged in to Bitwarden. Run 'bw login' to authenticate.".to_string(),
            ))
        }
    }

    /// Formats the item name for storage in Bitwarden.
    ///
    /// Creates a hierarchical path for organizing secrets within Bitwarden.
    /// Uses `folder_prefix` as a format string with `{project}`, `{profile}`, and
    /// `{key}` placeholders. Defaults to `"secretspec/{project}/{profile}/{key}"`
    /// if not configured.
    ///
    /// # Arguments
    ///
    /// * `project` - The project name
    /// * `key` - The secret key name
    /// * `profile` - The profile name (e.g., "default", "production", "staging")
    ///
    /// # Returns
    ///
    /// A formatted string representing the full item name in Bitwarden.
    fn format_item_name(&self, project: &str, key: &str, profile: &str) -> String {
        let fmt = self
            .config
            .folder_prefix
            .as_deref()
            .unwrap_or("secretspec/{project}/{profile}/{key}");

        fmt.replace("{project}", project)
            .replace("{profile}", profile)
            .replace("{key}", key)
    }

    /// Returns the item-name prefix shared by all secrets for a given project/profile.
    ///
    /// This is the format string with `{project}` and `{profile}` substituted and
    /// `{key}` removed. It is used as the `--search` term in `get_batch` so that a
    /// single `bw list items` call can fetch all relevant items at once.
    fn item_name_prefix(&self, project: &str, profile: &str) -> String {
        let fmt = self
            .config
            .folder_prefix
            .as_deref()
            .unwrap_or("secretspec/{project}/{profile}/{key}");

        fmt.replace("{project}", project)
            .replace("{profile}", profile)
            .replace("{key}", "")
    }

    /// Finds an existing Bitwarden item by its exact name, optionally within a folder.
    ///
    /// Uses `bw list items --search` with an optional `--folderid` filter and
    /// performs an exact-match on the item name to avoid false positives from
    /// Bitwarden's substring search.
    ///
    /// # Arguments
    ///
    /// * `name` - The exact item name to look for
    /// * `session` - The Bitwarden session key
    /// * `folder_id` - If provided, restricts the search to this folder UUID
    ///
    /// # Returns
    ///
    /// - `Ok(Some(item))` if a matching item is found.
    /// - `Ok(None)` if no item with that exact name exists.
    fn find_item(
        &self,
        name: &str,
        session: &str,
        folder_id: Option<&str>,
    ) -> Result<Option<BitwardenItem>> {
        let mut args = vec!["list", "items", "--search", name];
        // folderid args need owned strings; keep them alive
        let folderid_args;
        if let Some(fid) = folder_id {
            folderid_args = ["--folderid", fid];
            args.extend_from_slice(&folderid_args);
        }

        let output = self.execute_bw(&args, session)?;
        let trimmed = output.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let items: Vec<BitwardenItem> = serde_json::from_str(trimmed).map_err(|e| {
            SecretSpecError::ProviderOperationFailed(format!(
                "Failed to parse Bitwarden items JSON: {}",
                e
            ))
        })?;

        Ok(items.into_iter().find(|item| item.name == name))
    }

    /// Returns the folder name to use (default: "SecretSpec").
    fn folder_name(&self) -> &str {
        self.config.folder.as_deref().unwrap_or("SecretSpec")
    }

    /// Finds an existing Bitwarden folder by exact name.
    fn find_folder(&self, name: &str, session: &str) -> Result<Option<BitwardenFolder>> {
        let output = self.execute_bw(&["list", "folders", "--search", name], session)?;
        let trimmed = output.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let folders: Vec<BitwardenFolder> = serde_json::from_str(trimmed).map_err(|e| {
            SecretSpecError::ProviderOperationFailed(format!(
                "Failed to parse Bitwarden folders JSON: {}",
                e
            ))
        })?;

        Ok(folders.into_iter().find(|f| f.name == name))
    }

    /// Resolves or creates the SecretSpec folder and returns its UUID.
    ///
    /// The result is cached in `folder_id_cache` so that subsequent calls within
    /// the same provider instance (e.g., during `get_batch`) avoid redundant
    /// `bw list folders` invocations.
    ///
    /// # Returns
    ///
    /// The Bitwarden UUID of the configured folder.
    fn get_or_create_folder(&self, session: &str) -> Result<String> {
        if let Some(cached) = self.folder_id_cache.get() {
            return Ok(cached.clone());
        }

        let id = self.resolve_folder(session)?;
        // Cache for future calls; ignore the error if another thread beat us to it.
        let _ = self.folder_id_cache.set(id.clone());
        Ok(id)
    }

    /// Internal: looks up or creates the folder without consulting the cache.
    fn resolve_folder(&self, session: &str) -> Result<String> {
        let name = self.folder_name();

        if let Some(folder) = self.find_folder(name, session)? {
            return Ok(folder.id);
        }

        // Folder does not exist — create it.
        // `bw create folder` sometimes returns empty stdout (output goes to stderr
        // or is swallowed by the desktop app), so we re-query after creation
        // rather than parsing the create output directly.
        let payload = data_encoding::BASE64
            .encode(serde_json::json!({ "name": name }).to_string().as_bytes());
        let create_output = self.execute_bw(&["create", "folder", &payload], session)?;

        // Try to parse stdout first; fall back to a re-query if stdout was empty.
        let trimmed = create_output.trim();
        if !trimmed.is_empty()
            && let Ok(folder) = serde_json::from_str::<BitwardenFolder>(trimmed)
        {
            return Ok(folder.id);
        }

        // Re-query to get the ID of the folder we just created.
        self.find_folder(name, session)?
            .map(|f| f.id)
            .ok_or_else(|| {
                SecretSpecError::ProviderOperationFailed(format!(
                    "Created Bitwarden folder '{}' but could not find it afterwards",
                    name
                ))
            })
    }

    /// Base64-encodes a JSON payload for use with `bw create` / `bw edit`.
    ///
    /// Creates a Login item (type=1) with the secret value in `login.password`,
    /// consistent with `bw get password <name>` and the LastPass implementation.
    /// If `folder_id` is provided the item will be placed in that folder.
    fn encode_item_payload(name: &str, password: &str, folder_id: Option<&str>) -> String {
        let mut json = serde_json::json!({
            "type": 1,
            "name": name,
            "login": {
                "password": password
            }
        });
        if let Some(fid) = folder_id {
            json["folderId"] = serde_json::Value::String(fid.to_string());
        }
        data_encoding::BASE64.encode(json.to_string().as_bytes())
    }
}

impl Provider for BitwardenProvider {
    fn name(&self) -> &'static str {
        Self::PROVIDER_NAME
    }

    fn uri(&self) -> String {
        // Bitwarden can be "bitwarden" (default) or "bitwarden://prefix" where the
        // host component represents the leading segment of the item-name format string.
        if let Some(ref prefix) = self.config.folder_prefix
            && let Some(first) = prefix.split('/').next()
        {
            // Use the leading path segment as the URI authority component
            if !first.is_empty() && first != "secretspec" {
                return format!("bitwarden://{}", first);
            }
        }
        "bitwarden".to_string()
    }

    /// Retrieves a secret from Bitwarden.
    ///
    /// Fetches the `login.password` field of the Login item whose name matches the
    /// path determined by the `folder_prefix` format string. This is equivalent to
    /// running `bw get password "<name>"` on the command line.
    ///
    /// # Arguments
    ///
    /// * `project` - The project name
    /// * `key` - The secret key to retrieve
    /// * `profile` - The profile name
    ///
    /// # Returns
    ///
    /// - `Ok(Some(value))` if the secret exists and has a non-empty password
    /// - `Ok(None)` if the secret doesn't exist or has an empty password
    /// - `Err` if there's an error accessing Bitwarden
    ///
    /// # Errors
    ///
    /// - Returns an error if not logged in to Bitwarden
    /// - Returns an error if `BW_SESSION` is not set
    /// - Returns an error if the Bitwarden CLI fails
    fn get(&self, project: &str, key: &str, profile: &str) -> Result<Option<SecretString>> {
        self.ensure_authenticated()?;
        let session = self.get_session()?;
        let name = self.format_item_name(project, key, profile);
        let folder_id = self.get_or_create_folder(&session)?;

        match self.find_item(&name, &session, Some(&folder_id))? {
            Some(item) => {
                let password = item.login.and_then(|l| l.password).unwrap_or_default();
                if password.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(SecretString::new(password.into())))
                }
            }
            None => Ok(None),
        }
    }

    /// Stores a secret in Bitwarden.
    ///
    /// Creates or updates a Login item in Bitwarden in the configured folder
    /// (`SecretSpec` by default, created automatically if it does not exist).
    /// The method first checks if the item exists to determine whether to use
    /// `bw edit item` (for updates) or `bw create item` (for new items).
    ///
    /// # Arguments
    ///
    /// * `project` - The project name
    /// * `key` - The secret key to store
    /// * `value` - The secret value to store
    /// * `profile` - The profile name
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` on success, or an error if the operation fails.
    ///
    /// # Errors
    ///
    /// - Returns an error if not logged in to Bitwarden
    /// - Returns an error if `BW_SESSION` is not set
    /// - Returns an error if the Bitwarden CLI command fails
    ///
    /// # Implementation Details
    ///
    /// The secret value is embedded in a BASE64-encoded JSON payload passed as
    /// a positional argument to `bw create`/`bw edit` so that it is never
    /// exposed in the process argument list. The resulting item can also be
    /// retrieved with `bw get password "<name>"`.
    fn set(&self, project: &str, key: &str, value: &SecretString, profile: &str) -> Result<()> {
        self.ensure_authenticated()?;
        let session = self.get_session()?;
        let name = self.format_item_name(project, key, profile);
        let folder_id = self.get_or_create_folder(&session)?;
        let payload = Self::encode_item_payload(&name, value.expose_secret(), Some(&folder_id));

        if let Some(existing) = self.find_item(&name, &session, Some(&folder_id))? {
            // Update the existing item
            self.execute_bw(&["edit", "item", &existing.id, &payload], &session)?;
        } else {
            // Create a new item
            self.execute_bw(&["create", "item", &payload], &session)?;
        }

        Ok(())
    }

    /// Retrieves multiple secrets from Bitwarden in a single batch operation.
    ///
    /// Issues exactly **one** `bw list items --search <prefix>` subprocess for the
    /// entire batch, skipping the `bw status` and `bw list folders` round-trips
    /// that `get()` requires. This makes `secretspec check` as fast as a single
    /// `bw get password` call regardless of how many secrets are declared.
    ///
    /// Authentication errors are surfaced naturally by `execute_bw` when the
    /// session key is missing or invalid — no separate `bw status` call needed.
    fn get_batch(
        &self,
        project: &str,
        keys: &[&str],
        profile: &str,
    ) -> Result<HashMap<String, SecretString>> {
        if keys.is_empty() {
            return Ok(HashMap::new());
        }

        let session = self.get_session()?;

        // Derive the shared name prefix for this project/profile, e.g.
        // "secretspec/myapp/development/".  Bitwarden's --search does a
        // substring match so this returns every item we care about in one call.
        let prefix = self.item_name_prefix(project, profile);

        let output = self.execute_bw(&["list", "items", "--search", &prefix], &session)?;
        let trimmed = output.trim();
        if trimmed.is_empty() {
            return Ok(HashMap::new());
        }

        let items: Vec<BitwardenItem> = serde_json::from_str(trimmed).map_err(|e| {
            SecretSpecError::ProviderOperationFailed(format!(
                "Failed to parse Bitwarden items JSON: {}",
                e
            ))
        })?;

        // Build an exact-name lookup map from the results.
        let item_map: HashMap<String, String> = items
            .into_iter()
            .filter_map(|item| {
                let password = item.login?.password.filter(|p| !p.is_empty())?;
                Some((item.name, password))
            })
            .collect();

        let mut results = HashMap::new();
        for key in keys {
            let name = self.format_item_name(project, key, profile);
            if let Some(password) = item_map.get(&name) {
                results.insert(
                    (*key).to_string(),
                    SecretString::new(password.clone().into()),
                );
            }
        }
        Ok(results)
    }
}

impl Default for BitwardenProvider {
    /// Creates a BitwardenProvider with default configuration.
    ///
    /// This is equivalent to calling `BitwardenProvider::new(BitwardenConfig::default())`.
    fn default() -> Self {
        Self::new(BitwardenConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::Provider;
    use std::convert::TryFrom;
    use url::Url;

    fn purl(s: &str) -> ProviderUrl {
        ProviderUrl::new(Url::parse(s).unwrap())
    }

    // ── Config / URL parsing ──────────────────────────────────────────────────

    #[test]
    fn test_config_default() {
        let config = BitwardenConfig::default();
        assert!(config.folder_prefix.is_none());
    }

    #[test]
    fn test_config_from_bare_url() {
        let url = purl("bitwarden://");
        let config = BitwardenConfig::try_from(&url).unwrap();
        assert!(config.folder_prefix.is_none());
    }

    #[test]
    fn test_config_from_url_with_prefix() {
        let url = purl("bitwarden://myteam");
        let config = BitwardenConfig::try_from(&url).unwrap();
        assert_eq!(config.folder_prefix.as_deref(), Some("myteam"));
    }

    #[test]
    fn test_config_rejects_wrong_scheme() {
        let url = purl("keyring://");
        assert!(BitwardenConfig::try_from(&url).is_err());
    }

    // ── Item name formatting ──────────────────────────────────────────────────

    #[test]
    fn test_format_item_name_default() {
        let provider = BitwardenProvider::default();
        assert_eq!(
            provider.format_item_name("myapp", "API_KEY", "production"),
            "secretspec/myapp/production/API_KEY"
        );
    }

    #[test]
    fn test_format_item_name_custom_prefix() {
        let provider = BitwardenProvider::new(BitwardenConfig {
            folder_prefix: Some("acme/{project}/{profile}/{key}".to_string()),
            folder: None,
        });
        assert_eq!(
            provider.format_item_name("myapp", "DB_PASS", "staging"),
            "acme/myapp/staging/DB_PASS"
        );
    }

    #[test]
    fn test_format_item_name_profile_isolation() {
        let provider = BitwardenProvider::default();
        let dev = provider.format_item_name("proj", "KEY", "dev");
        let prod = provider.format_item_name("proj", "KEY", "prod");
        assert_ne!(dev, prod);
    }

    #[test]
    fn test_item_name_prefix_default() {
        let provider = BitwardenProvider::default();
        // The prefix is the format string with {key} replaced by "" —
        // used as the --search term in get_batch to fetch all project items at once.
        assert_eq!(
            provider.item_name_prefix("myapp", "production"),
            "secretspec/myapp/production/"
        );
    }

    #[test]
    fn test_item_name_prefix_custom() {
        let provider = BitwardenProvider::new(BitwardenConfig {
            folder_prefix: Some("acme/{project}/{profile}/{key}".to_string()),
            folder: None,
        });
        assert_eq!(
            provider.item_name_prefix("myapp", "staging"),
            "acme/myapp/staging/"
        );
    }

    // ── URI roundtrip ─────────────────────────────────────────────────────────

    #[test]
    fn test_uri_default() {
        let provider = BitwardenProvider::default();
        assert_eq!(provider.uri(), "bitwarden");
    }

    #[test]
    fn test_uri_with_custom_prefix() {
        let provider = BitwardenProvider::new(BitwardenConfig {
            folder_prefix: Some("myteam/{project}/{profile}/{key}".to_string()),
            folder: None,
        });
        assert_eq!(provider.uri(), "bitwarden://myteam");
    }

    #[test]
    fn test_uri_secretspec_prefix_returns_bare() {
        // The default "secretspec/..." prefix should not leak into the URI
        let provider = BitwardenProvider::new(BitwardenConfig {
            folder_prefix: Some("secretspec/{project}/{profile}/{key}".to_string()),
            folder: None,
        });
        assert_eq!(provider.uri(), "bitwarden");
    }

    // ── Provider trait basics ─────────────────────────────────────────────────

    #[test]
    fn test_name() {
        assert_eq!(BitwardenProvider::default().name(), "bitwarden");
    }

    #[test]
    fn test_allows_set() {
        assert!(BitwardenProvider::default().allows_set());
    }

    // ── Provider registry (TryFrom<&str>) ─────────────────────────────────────

    #[test]
    fn test_provider_from_bare_name() {
        let p = Box::<dyn Provider>::try_from("bitwarden").unwrap();
        assert_eq!(p.name(), "bitwarden");
    }

    #[test]
    fn test_provider_from_bare_uri() {
        let p = Box::<dyn Provider>::try_from("bitwarden://").unwrap();
        assert_eq!(p.name(), "bitwarden");
    }

    #[test]
    fn test_provider_from_uri_with_prefix() {
        let p = Box::<dyn Provider>::try_from("bitwarden://myteam").unwrap();
        assert_eq!(p.name(), "bitwarden");
        assert_eq!(p.uri(), "bitwarden://myteam");
    }

    #[test]
    fn test_provider_from_uri_folder() {
        // "bitwarden://folder" — "folder" is treated as the item-name prefix host
        let p = Box::<dyn Provider>::try_from("bitwarden://folder").unwrap();
        assert_eq!(p.name(), "bitwarden");
        // URI roundtrip must reproduce the original URI
        assert_eq!(p.uri(), "bitwarden://folder");
    }

    // ── Payload encoding ──────────────────────────────────────────────────────

    #[test]
    fn test_encode_item_payload_is_valid_base64_json() {
        let encoded = BitwardenProvider::encode_item_payload("my/item", "s3cr3t", None);
        let decoded = data_encoding::BASE64.decode(encoded.as_bytes()).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(json["type"], 1);
        assert_eq!(json["name"], "my/item");
        assert_eq!(json["login"]["password"], "s3cr3t");
        assert!(json.get("folderId").is_none());
    }

    #[test]
    fn test_encode_item_payload_with_folder_id() {
        let encoded =
            BitwardenProvider::encode_item_payload("my/item", "s3cr3t", Some("folder-uuid-123"));
        let decoded = data_encoding::BASE64.decode(encoded.as_bytes()).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(json["folderId"], "folder-uuid-123");
    }

    #[test]
    fn test_folder_name_default() {
        assert_eq!(BitwardenProvider::default().folder_name(), "SecretSpec");
    }

    #[test]
    fn test_folder_name_custom() {
        let p = BitwardenProvider::new(BitwardenConfig {
            folder_prefix: None,
            folder: Some("MyFolder".to_string()),
        });
        assert_eq!(p.folder_name(), "MyFolder");
    }
}
