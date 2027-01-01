//! Answering the CA's question "is this domain yours?" (HTTP-01): it fetches
//! `http://<domain>/.well-known/acme-challenge/<token>` on port 80 and expects
//! the text the order gave us.
//!
//! The panel takes port 80 only for the minute an order is open. When something
//! else holds it, that something may still hand the path to the panel — the
//! panel itself listening on 80, or a proxy in front of it — so the route is
//! also mounted on the panel's own listener, and [`answered_by_another`] finds
//! out.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::LazyLock,
    time::Duration,
};

use axum::{
    Router,
    extract::Path,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use parking_lot::RwLock;
use socket2::{Domain, Socket, Type};
use tokio::{net::TcpListener, task::JoinHandle};

const PATH: &str = "/.well-known/acme-challenge";

/// What the open orders expect to be answered, by token.
static OFFERED: LazyLock<RwLock<HashMap<String, String>>> = LazyLock::new(Default::default);

/// One token being answered, for as long as this is held.
pub struct Offer(String);

pub fn offer(token: &str, answer: &str) -> Offer {
    OFFERED.write().insert(token.to_owned(), answer.to_owned());
    Offer(token.to_owned())
}

impl Drop for Offer {
    fn drop(&mut self) {
        OFFERED.write().remove(&self.0);
    }
}

/// The public route. Everything it gives out is meant for the CA to read, and
/// an unknown token is an ordinary 404.
pub fn routes<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new().route(&format!("{PATH}/{{token}}"), get(answer))
}

async fn answer(Path(token): Path<String>) -> Response {
    let found = OFFERED.read().get(&token).cloned();
    found.map_or_else(
        || StatusCode::NOT_FOUND.into_response(),
        |text| ([(header::CONTENT_TYPE, "application/octet-stream")], text).into_response(),
    )
}

/// The port held open for the CA, on every address. Released by [`Self::close`];
/// dropping it releases the port too, a moment later.
pub struct Listener(Vec<JoinHandle<()>>);

impl Listener {
    pub fn open(port: u16) -> std::io::Result<Self> {
        let mut tasks = vec![serve(bind((Ipv4Addr::UNSPECIFIED, port).into())?)];
        // The CA tries a domain's IPv6 address first when it has one. A host
        // without IPv6 refuses the bind, and then nothing is lost.
        match bind((Ipv6Addr::UNSPECIFIED, port).into()) {
            Ok(v6) => tasks.push(serve(v6)),
            Err(e) => tracing::debug!("acme: no IPv6 listener on port {port}: {e}"),
        }
        Ok(Self(tasks))
    }

    /// Returns once the port is free again.
    pub async fn close(mut self) {
        for task in std::mem::take(&mut self.0) {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    if addr.is_ipv6() {
        // Linux would otherwise claim the IPv4 side as well and collide with
        // the listener already there.
        socket.set_only_v6(true)?;
    }
    // Connections of the previous order still closing must not block this one.
    // On Windows the same option means "share a port in use" — not wanted.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(64)?;
    TcpListener::from_std(socket.into())
}

fn serve(listener: TcpListener) -> JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, routes::<()>()).await {
            tracing::warn!("acme: challenge listener stopped: {e}");
        }
    })
}

/// Whether whatever holds port 80 on this host passes the CA's requests for
/// `domain` on to the panel. Asked the way the CA asks: redirects are followed
/// and the certificate behind them is not checked.
pub async fn answered_by_another(domain: &str) -> bool {
    let token = format!("check-{}", uuid::Uuid::new_v4().simple());
    let answer = uuid::Uuid::new_v4().simple().to_string();
    let _offer = offer(&token, &answer);
    let client = crate::trust_store::http_client()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(5))
        // Port 0: the URL's own, so a redirect to https is asked of this host too.
        .resolve(domain, (Ipv4Addr::LOCALHOST, 0).into())
        .build();
    let Ok(client) = client else {
        return false;
    };
    let got = async {
        client
            .get(format!("http://{domain}{PATH}/{token}"))
            .send()
            .await?
            .text()
            .await
    };
    got.await.is_ok_and(|text| text == answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn get(url: String) -> (StatusCode, String) {
        let r = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(url)
            .send()
            .await
            .unwrap();
        (r.status(), r.text().await.unwrap())
    }

    #[tokio::test]
    async fn answers_while_offered_and_frees_the_port() {
        // A port the OS says is free, rather than a fixed one.
        let port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let listener = Listener::open(port).unwrap();
        assert!(Listener::open(port).is_err(), "the port is taken");

        let url = format!("http://127.0.0.1:{port}{PATH}/tok-1");
        let offer = offer("tok-1", "tok-1.thumb");
        assert_eq!(
            get(url.clone()).await,
            (StatusCode::OK, "tok-1.thumb".into())
        );
        drop(offer);
        assert_eq!(get(url).await.0, StatusCode::NOT_FOUND);

        listener.close().await;
        Listener::open(port).expect("free again").close().await;
    }
}
