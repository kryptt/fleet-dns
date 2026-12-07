#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("kube error: {0}")]
    Kube(#[source] kube::Error),

    #[error("reqwest error: {0}")]
    Reqwest(#[source] reqwest::Error),

    #[error("serde_json error: {0}")]
    SerdeJson(#[source] serde_json::Error),

    #[error("config error: {0}")]
    Config(String),

    #[error("opnsense error: {0}")]
    OpnSense(String),

    #[error("cloudflare error: {0}")]
    Cloudflare(String),

    #[error("zitadel error: {0}")]
    Zitadel(String),

    #[error("mail error: {0}")]
    Mail(String),

    /// A pass was refused by policy: writing it would be unsafe (see the
    /// deletion blast-radius guard in `config::DeleteGuard`).
    #[error("policy error: {0}")]
    Policy(String),
}

impl Error {
    /// Short label suitable for Prometheus metric labels.
    #[must_use]
    pub fn metric_label(&self) -> &str {
        match self {
            Error::Kube(_) => "kube",
            Error::Reqwest(_) => "reqwest",
            Error::SerdeJson(_) => "serde_json",
            Error::Config(_) => "config",
            Error::OpnSense(_) => "opnsense",
            Error::Cloudflare(_) => "cloudflare",
            Error::Zitadel(_) => "zitadel",
            Error::Mail(_) => "mail",
            Error::Policy(_) => "policy",
        }
    }
}

impl From<kube::Error> for Error {
    fn from(e: kube::Error) -> Self {
        Error::Kube(e)
    }
}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Error::Reqwest(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::SerdeJson(e)
    }
}

impl From<ldap3::LdapError> for Error {
    fn from(e: ldap3::LdapError) -> Self {
        Error::Mail(e.to_string())
    }
}
