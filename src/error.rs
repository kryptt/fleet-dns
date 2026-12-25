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
    /// The `source=` label for this error, as one of the sources
    /// [`crate::metrics::ErrorSource`] declares and [`crate::metrics::Metrics::new`]
    /// seeds at 0.
    ///
    /// Returning the enum (not a `&str`) makes a new variant a compile error
    /// until it names a seeded source.
    #[must_use]
    pub fn metric_label(&self) -> crate::metrics::ErrorSource {
        use crate::metrics::ErrorSource as Src;
        match self {
            Error::Kube(_) => Src::Kube,
            Error::Reqwest(_) => Src::Reqwest,
            Error::SerdeJson(_) => Src::SerdeJson,
            Error::Config(_) => Src::Config,
            Error::OpnSense(_) => Src::OpnSense,
            Error::Cloudflare(_) => Src::Cloudflare,
            Error::Zitadel(_) => Src::Zitadel,
            Error::Mail(_) => Src::Mail,
            Error::Policy(_) => Src::Policy,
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
