use std::time::{Duration, Instant};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::error::Error;

/// Buffer subtracted from token expiry to trigger proactive refresh.
const TOKEN_REFRESH_BUFFER: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Wire types (serde)
// ---------------------------------------------------------------------------

/// A Zitadel project, as returned by the management API.
#[derive(Debug, Clone, Deserialize)]
pub struct ZitadelProject {
    pub id: String,
    pub name: String,
}

/// A Zitadel organization, as returned by the admin API.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZitadelOrg {
    pub id: String,
    pub name: String,
    /// The organization's primary domain, e.g. `fida.finance`. Used as the
    /// organization's DNS zone unless org metadata overrides it.
    #[serde(default)]
    pub primary_domain: Option<String>,
}

/// A Zitadel OIDC application, as returned by the management API.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZitadelApp {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub oidc_config: Option<OidcConfig>,
}

impl ZitadelApp {
    /// Extract the client ID from the embedded OIDC config, if present.
    #[must_use]
    pub fn client_id(&self) -> Option<&str> {
        self.oidc_config.as_ref().map(|c| c.client_id.as_str())
    }

    /// Extract redirect URIs from the embedded OIDC config, if present.
    #[must_use]
    pub fn redirect_uris(&self) -> &[String] {
        match self.oidc_config {
            Some(ref cfg) => &cfg.redirect_uris,
            None => &[],
        }
    }
}

/// OIDC configuration nested inside a Zitadel app response.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcConfig {
    pub client_id: String,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
}

// -- Search responses (paginated envelope) --

#[derive(Debug, Deserialize)]
struct ProjectSearchResponse {
    #[serde(default)]
    result: Vec<ZitadelProject>,
}

#[derive(Debug, Deserialize)]
struct OrgSearchResponse {
    #[serde(default)]
    result: Vec<ZitadelOrg>,
}

/// One org-metadata key/value pair. Values are base64-encoded on the wire.
#[derive(Debug, Deserialize)]
struct OrgMetadata {
    key: String,
    #[serde(default)]
    value: Option<String>,
}

/// `POST /v2/organizations` response. The field is `organizationId` on v4.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateOrgResponse {
    organization_id: String,
}

/// `POST /management/v1/projects` response.
#[derive(Debug, Deserialize)]
struct CreateProjectResponse {
    id: String,
}

/// `POST /v2/organizations/{id}/metadata/search` response.
#[derive(Debug, Deserialize)]
struct OrgMetadataSearchResponse {
    #[serde(default)]
    metadata: Vec<OrgMetadata>,
}

#[derive(Debug, Deserialize)]
struct AppSearchResponse {
    #[serde(default)]
    result: Vec<ZitadelApp>,
}

// -- Create OIDC app response --

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateOidcAppResponse {
    app_id: String,
    client_id: String,
}

// -- JWT claims for the bearer grant --

#[derive(Debug, Serialize)]
struct JwtClaims {
    iss: String,
    sub: String,
    aud: String,
    iat: u64,
    exp: u64,
}

// -- Token endpoint response --

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: u64,
}

fn default_expires_in() -> u64 {
    300
}

// -- OIDC app request bodies --

/// Common OIDC configuration fields shared between create and update requests.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct OidcConfigFields {
    redirect_uris: Vec<String>,
    response_types: Vec<String>,
    grant_types: Vec<String>,
    app_type: String,
    auth_method_type: String,
    post_logout_redirect_uris: Vec<String>,
    dev_mode: bool,
    access_token_type: String,
    id_token_role_assertion: bool,
    id_token_userinfo_assertion: bool,
}

impl OidcConfigFields {
    fn new(redirect_uris: Vec<String>) -> Self {
        Self {
            redirect_uris,
            response_types: vec!["OIDC_RESPONSE_TYPE_CODE".to_owned()],
            grant_types: vec!["OIDC_GRANT_TYPE_AUTHORIZATION_CODE".to_owned()],
            app_type: "OIDC_APP_TYPE_WEB".to_owned(),
            auth_method_type: "OIDC_AUTH_METHOD_TYPE_NONE".to_owned(),
            post_logout_redirect_uris: Vec::new(),
            dev_mode: false,
            access_token_type: "OIDC_TOKEN_TYPE_BEARER".to_owned(),
            id_token_role_assertion: false,
            id_token_userinfo_assertion: true,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateOidcAppRequest {
    name: String,
    #[serde(flatten)]
    config: OidcConfigFields,
}

// ---------------------------------------------------------------------------
// Cached token
// ---------------------------------------------------------------------------

struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Async client for the Zitadel Management API v1.
///
/// Authenticates via the JWT bearer grant flow: builds a signed JWT from an
/// RSA private key and exchanges it for a short-lived access token, which is
/// cached and refreshed transparently.
pub struct ZitadelClient {
    client: Client,
    base_url: String,
    key_id: String,
    user_id: String,
    encoding_key: jsonwebtoken::EncodingKey,
    token: Mutex<Option<CachedToken>>,
}

impl ZitadelClient {
    /// Create a new Zitadel API client.
    ///
    /// `private_key_pem` must be a PEM-encoded RSA private key.
    /// TLS verification is disabled because the cluster Zitadel instance
    /// uses a self-signed certificate.
    pub fn new(
        url: &str,
        key_id: &str,
        user_id: &str,
        private_key_pem: &str,
    ) -> Result<Self, Error> {
        let encoding_key = jsonwebtoken::EncodingKey::from_rsa_pem(private_key_pem.as_bytes())
            .map_err(|e| Error::Zitadel(format!("failed to parse RSA private key: {e}")))?;

        let client = super::http_client_builder(Duration::from_secs(30))
            .danger_accept_invalid_certs(true)
            .build()
            .map_err(Error::Reqwest)?;

        Ok(Self {
            client,
            base_url: url.trim_end_matches('/').to_owned(),
            key_id: key_id.to_owned(),
            user_id: user_id.to_owned(),
            encoding_key,
            token: Mutex::new(None),
        })
    }

    // -----------------------------------------------------------------------
    // Authentication
    // -----------------------------------------------------------------------

    /// Build a signed JWT assertion for the bearer grant.
    fn build_assertion(&self) -> Result<String, Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| Error::Zitadel(format!("system clock is before the UNIX epoch: {e}")))?
            .as_secs();

        let claims = JwtClaims {
            iss: self.user_id.clone(),
            sub: self.user_id.clone(),
            aud: self.base_url.clone(),
            iat: now,
            exp: now + 3600,
        };

        let header = jsonwebtoken::Header {
            alg: jsonwebtoken::Algorithm::RS256,
            kid: Some(self.key_id.clone()),
            ..Default::default()
        };

        jsonwebtoken::encode(&header, &claims, &self.encoding_key)
            .map_err(|e| Error::Zitadel(format!("failed to sign JWT assertion: {e}")))
    }

    /// Exchange a JWT assertion for an access token via the token endpoint.
    async fn fetch_token(&self) -> Result<CachedToken, Error> {
        let assertion = self.build_assertion()?;

        let req = self
            .client
            .post(format!("{}/oauth/v2/token", self.base_url))
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("scope", "openid urn:zitadel:iam:org:project:id:zitadel:aud"),
                ("assertion", &assertion),
            ]);
        let resp = self.send_and_check(req, "token exchange").await?;

        let token_resp: TokenResponse = resp.json().await?;

        let expires_at =
            Instant::now() + Duration::from_secs(token_resp.expires_in) - TOKEN_REFRESH_BUFFER;

        info!(
            expires_in_secs = token_resp.expires_in,
            "acquired Zitadel access token"
        );

        Ok(CachedToken {
            access_token: token_resp.access_token,
            expires_at,
        })
    }

    /// Return a valid access token, refreshing if expired or absent.
    async fn access_token(&self) -> Result<String, Error> {
        let mut guard = self.token.lock().await;

        if let Some(cached) = guard.as_ref() {
            if Instant::now() < cached.expires_at {
                return Ok(cached.access_token.clone());
            }
            warn!("Zitadel access token expired, refreshing");
        }

        let fresh = self.fetch_token().await?;
        let token = fresh.access_token.clone();
        *guard = Some(fresh);
        Ok(token)
    }

    // -----------------------------------------------------------------------
    // Request helpers
    // -----------------------------------------------------------------------

    /// Build an authenticated request with the given HTTP method, scoped to an
    /// organization when one is given.
    ///
    /// `org_id` of `None` targets the service account's own default
    /// organization, which is how every call behaved before organizations
    /// existed — so omitting it preserves the original behaviour exactly.
    async fn authed_request(
        &self,
        method: reqwest::Method,
        path: &str,
        org_id: Option<&str>,
    ) -> Result<reqwest::RequestBuilder, Error> {
        let token = self.access_token().await?;
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.base_url))
            .bearer_auth(token);
        if let Some(org) = org_id {
            req = req.header("x-zitadel-orgid", org);
        }
        Ok(req)
    }

    /// Send a request, verify the status is successful, and return the response.
    ///
    /// All API-facing helpers funnel through this so there is a single
    /// error-checking site for non-2xx responses.
    async fn send_and_check(
        &self,
        req: reqwest::RequestBuilder,
        operation: &str,
    ) -> Result<reqwest::Response, Error> {
        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::Zitadel(format!(
                "{operation} returned {status}: {body}"
            )));
        }
        Ok(resp)
    }

    /// Fire-and-forget variant of [`Self::send_and_check`] that discards the
    /// response body after verifying success.
    async fn send_checked(&self, req: reqwest::RequestBuilder, op: &str) -> Result<(), Error> {
        self.send_and_check(req, op).await.map(|_| ())
    }

    /// Send an authenticated POST with a JSON body, check status, deserialize.
    async fn post_json<B: Serialize, R: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        operation: &str,
        org_id: Option<&str>,
    ) -> Result<R, Error> {
        let req = self
            .authed_request(reqwest::Method::POST, path, org_id)
            .await?
            .json(body);
        let resp = self.send_and_check(req, operation).await?;
        Ok(resp.json().await?)
    }

    // -----------------------------------------------------------------------
    // Project operations
    // -----------------------------------------------------------------------

    /// List all projects visible to the service user in an organization.
    pub async fn list_projects(&self, org_id: Option<&str>) -> Result<Vec<ZitadelProject>, Error> {
        let resp: ProjectSearchResponse = self
            .post_json(
                "/management/v1/projects/_search",
                &serde_json::json!({}),
                "list_projects",
                org_id,
            )
            .await?;

        info!(count = resp.result.len(), "listed Zitadel projects");
        Ok(resp.result)
    }

    /// Find a project by exact name within an organization, returning its ID.
    pub async fn find_project_by_name(
        &self,
        name: &str,
        org_id: Option<&str>,
    ) -> Result<Option<String>, Error> {
        let projects = self.list_projects(org_id).await?;
        let found = projects.into_iter().find(|p| p.name == name).map(|p| p.id);
        Ok(found)
    }

    /// Create a project in an organization, returning its new ID.
    ///
    /// Requires `project.create` in that organization (IAM_ORG_MANAGER
    /// carries it instance-wide).
    pub async fn create_project(&self, name: &str, org_id: Option<&str>) -> Result<String, Error> {
        let resp: CreateProjectResponse = self
            .post_json(
                "/management/v1/projects",
                &serde_json::json!({ "name": name }),
                "create_project",
                org_id,
            )
            .await?;
        info!(project_id = %resp.id, name, "created Zitadel project");
        Ok(resp.id)
    }

    // -----------------------------------------------------------------------
    // Organization operations
    // -----------------------------------------------------------------------

    /// List every organization the service account can see.
    ///
    /// Requires instance-level organization read permission. A service account
    /// holding only project-scoped grants gets `403 No matching permissions
    /// found`, so callers treat any failure as "only the default organization
    /// exists" rather than fatal.
    pub async fn list_orgs(&self) -> Result<Vec<ZitadelOrg>, Error> {
        let resp: OrgSearchResponse = self
            .post_json(
                "/v2/organizations/_search",
                &serde_json::json!({}),
                "list_orgs",
                None,
            )
            .await?;

        info!(count = resp.result.len(), "listed Zitadel organizations");
        Ok(resp.result)
    }

    /// Create an organization, returning its new ID.
    ///
    /// Requires an instance-level role carrying `org.create`
    /// (e.g. IAM_ORG_MANAGER).
    pub async fn create_org(&self, name: &str) -> Result<String, Error> {
        let resp: CreateOrgResponse = self
            .post_json(
                "/v2/organizations",
                &serde_json::json!({ "name": name }),
                "create_org",
                None,
            )
            .await?;
        Ok(resp.organization_id)
    }

    /// Set one org-metadata value, base64-encoding it for the wire.
    pub async fn set_org_metadata(
        &self,
        org_id: &str,
        key: &str,
        value: &str,
    ) -> Result<(), Error> {
        let encoded =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, value.as_bytes());
        let path = format!("/v2/organizations/{org_id}/metadata");
        let body = serde_json::json!({ "metadata": [{ "key": key, "value": encoded }] });

        let req = self
            .authed_request(reqwest::Method::POST, &path, None)
            .await?
            .json(&body);
        self.send_checked(req, "set_org_metadata").await
    }

    /// Read one org-metadata value, decoding it from base64.
    ///
    /// Used for the `dnsZone` key, which lets an organization declare a DNS
    /// zone that differs from its Zitadel primary domain.
    pub async fn org_metadata(&self, org_id: &str, key: &str) -> Result<Option<String>, Error> {
        let path = format!("/v2/organizations/{org_id}/metadata/search");
        let resp: OrgMetadataSearchResponse = self
            .post_json(&path, &serde_json::json!({}), "org_metadata", None)
            .await?;

        let Some(raw) = resp
            .metadata
            .into_iter()
            .find(|m| m.key == key)
            .and_then(|m| m.value)
        else {
            return Ok(None);
        };

        // Zitadel base64-encodes metadata values on the wire.
        let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &raw)
            .map_err(|e| Error::Zitadel(format!("org metadata {key} is not valid base64: {e}")))?;
        let value = String::from_utf8(decoded)
            .map_err(|e| Error::Zitadel(format!("org metadata {key} is not valid UTF-8: {e}")))?;

        Ok(Some(value.trim().to_owned()))
    }

    // -----------------------------------------------------------------------
    // Application operations
    // -----------------------------------------------------------------------

    /// List all applications in a project.
    pub async fn list_apps(
        &self,
        project_id: &str,
        org_id: Option<&str>,
    ) -> Result<Vec<ZitadelApp>, Error> {
        let path = format!("/management/v1/projects/{project_id}/apps/_search");
        let resp: AppSearchResponse = self
            .post_json(&path, &serde_json::json!({}), "list_apps", org_id)
            .await?;

        info!(project_id, count = resp.result.len(), "listed Zitadel apps");
        Ok(resp.result)
    }

    /// Create an OIDC application in a project.
    ///
    /// Returns `(app_id, client_id)`.
    pub async fn create_oidc_app(
        &self,
        project_id: &str,
        name: &str,
        redirect_uris: &[String],
        org_id: Option<&str>,
    ) -> Result<(String, String), Error> {
        let path = format!("/management/v1/projects/{project_id}/apps/oidc");

        let body = CreateOidcAppRequest {
            name: name.to_owned(),
            config: OidcConfigFields::new(redirect_uris.to_vec()),
        };

        let resp: CreateOidcAppResponse = self
            .post_json(&path, &body, "create_oidc_app", org_id)
            .await?;

        info!(
            project_id,
            app_id = %resp.app_id,
            client_id = %resp.client_id,
            name,
            "created Zitadel OIDC app"
        );

        Ok((resp.app_id, resp.client_id))
    }

    /// Update the OIDC configuration of an existing application.
    pub async fn update_oidc_config(
        &self,
        project_id: &str,
        app_id: &str,
        redirect_uris: &[String],
        org_id: Option<&str>,
    ) -> Result<(), Error> {
        let path = format!("/management/v1/projects/{project_id}/apps/{app_id}/oidc_config");

        let body = OidcConfigFields::new(redirect_uris.to_vec());

        let req = self
            .authed_request(reqwest::Method::PUT, &path, org_id)
            .await?
            .json(&body);
        self.send_checked(req, "update_oidc_config").await?;

        info!(project_id, app_id, "updated Zitadel OIDC config");
        Ok(())
    }

    /// Delete an application from a project.
    pub async fn delete_app(
        &self,
        project_id: &str,
        app_id: &str,
        org_id: Option<&str>,
    ) -> Result<(), Error> {
        let path = format!("/management/v1/projects/{project_id}/apps/{app_id}");

        let req = self
            .authed_request(reqwest::Method::DELETE, &path, org_id)
            .await?;
        self.send_checked(req, "delete_app").await?;

        info!(project_id, app_id, "deleted Zitadel app");
        Ok(())
    }
}
