use std::time::Duration;

pub mod cloudflare;
pub mod coredns;
pub mod opnsense;
pub mod zitadel;

/// The reqwest builder for every target API.
///
/// reqwest has no timeouts by default: one silent peer would stop the
/// reconcile loop for good. A timeout is an `Err`, never an empty answer.
fn http_client_builder(total: Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(total)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Address of a server that accepts connections and never answers.
    pub(crate) async fn silent_server() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                open.push(socket);
            }
        });
        addr
    }

    /// `call` must give up by itself, with an error. For use with a paused
    /// clock, which jumps to the next timer while everything is idle.
    pub(crate) async fn assert_gives_up<T, E>(call: impl Future<Output = Result<T, E>>) {
        let result = tokio::time::timeout(Duration::from_secs(200), call).await;
        assert!(result.expect("no time limit").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn opnsense_calls_are_bounded() {
        let url = format!("http://{}", silent_server().await);
        let client = opnsense::OpnSenseClient::new(&url, "k", "s").unwrap();
        assert_gives_up(client.published_records()).await;
    }
}
