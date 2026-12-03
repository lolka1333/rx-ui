//! A count of the changes made through the API, handed back on every answer.
//!
//! An open page reads most lists on a timer or only when it is shown, so a
//! change made by someone else stayed out of sight until a reload: the main
//! panel acting on this one as its node, or the same admin in a second tab.
//! Every `/api` answer now carries `x-data-rev`; a page that sees the count
//! move past its own writes reads its data again. The polls it runs anyway
//! carry the header, so this asks nothing extra of the panel.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use axum::{
    extract::{Request, State},
    http::{HeaderValue, Method},
    middleware::Next,
    response::Response,
};

pub const HEADER: &str = "x-data-rev";

/// A node's own count, on an answer passed through from it (`HEADER` there is
/// this panel's). A page here showing a node's settings learns from it of a
/// change made on the node itself.
pub const NODE_HEADER: &str = "x-node-data-rev";

/// The count and the run it belongs to. Cheap to clone; every clone shares the
/// one count, so a router rebuilt for a new URL prefix keeps counting on.
#[derive(Clone)]
pub struct DataRev {
    /// Tells this run's count from the last one's: a restarted panel counts
    /// from zero again, which a page must not take for "nothing changed".
    boot: Arc<str>,
    count: Arc<AtomicU64>,
}

impl Default for DataRev {
    fn default() -> Self {
        Self::new()
    }
}

impl DataRev {
    #[must_use]
    pub fn new() -> Self {
        let id = uuid::Uuid::new_v4().simple().to_string();
        Self {
            boot: Arc::from(&id[..12]),
            count: Arc::new(AtomicU64::new(0)),
        }
    }

    fn bump(&self) {
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// `<run>.<count>`: the page compares the run for equality and the count
    /// by size.
    fn header(&self) -> String {
        format!("{}.{}", self.boot, self.count.load(Ordering::Relaxed))
    }
}

/// Whether a call like this one, when it succeeds, changes what the pages show.
///
/// Reads do not, and neither do the writes that only compute an answer: signing
/// in, making keys, looking inside a backup, registering with WARP (the result
/// goes to the form, not the database) and testing an outbound. Counting those
/// would only make the other open pages read everything again for nothing.
/// A call passed through to a node is judged by what it asks of the node.
fn changes_data(method: &Method, path: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    let path = path
        .strip_prefix("/api/nodes/")
        .and_then(|rest| rest.split_once('/'))
        .and_then(|(_, tail)| tail.strip_prefix("api/"))
        .map_or_else(|| path.strip_prefix("/api/").unwrap_or(path), |tail| tail);
    !(path.starts_with("auth/")
        || path.starts_with("keygen/")
        || path == "backup/inspect"
        || path == "outbounds/warp"
        || path.ends_with("/test"))
}

/// Counts every successful change and stamps the count on every `/api` answer.
pub async fn track(State(rev): State<DataRev>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if !path.starts_with("/api/") {
        return next.run(req).await;
    }
    let counts = changes_data(req.method(), path);
    let mut resp = next.run(req).await;
    if counts && resp.status().is_success() {
        rev.bump();
    }
    if let Ok(value) = HeaderValue::from_str(&rev.header()) {
        resp.headers_mut().insert(HEADER, value);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_do_not_count() {
        for m in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(!changes_data(&m, "/api/inbounds"));
        }
    }

    #[test]
    fn writes_count() {
        assert!(changes_data(&Method::POST, "/api/inbounds"));
        assert!(changes_data(&Method::PATCH, "/api/inbounds/abc"));
        assert!(changes_data(&Method::DELETE, "/api/clients/abc"));
        assert!(changes_data(&Method::PUT, "/api/settings/panel"));
        assert!(changes_data(&Method::PUT, "/api/outbounds"));
        assert!(changes_data(
            &Method::POST,
            "/api/inbounds/abc/rotate-reality-keypair"
        ));
        assert!(changes_data(&Method::POST, "/api/xray/restart"));
    }

    #[test]
    fn writes_that_only_compute_do_not_count() {
        assert!(!changes_data(&Method::POST, "/api/auth/login"));
        assert!(!changes_data(&Method::POST, "/api/keygen/reality-keypair"));
        assert!(!changes_data(&Method::POST, "/api/backup/inspect"));
        assert!(!changes_data(&Method::POST, "/api/outbounds/warp"));
        assert!(!changes_data(&Method::POST, "/api/outbounds/abc/test"));
        assert!(!changes_data(
            &Method::POST,
            "/api/outbounds/builtin/direct/test"
        ));
    }

    #[test]
    fn a_call_through_to_a_node_is_judged_by_its_tail() {
        assert!(changes_data(&Method::POST, "/api/nodes/n1/api/inbounds"));
        assert!(changes_data(
            &Method::PATCH,
            "/api/nodes/n1/api/inbounds/abc"
        ));
        assert!(!changes_data(&Method::GET, "/api/nodes/n1/api/inbounds"));
        assert!(!changes_data(&Method::POST, "/api/nodes/n1/api/keygen/ech"));
        assert!(!changes_data(
            &Method::POST,
            "/api/nodes/n1/api/outbounds/abc/test"
        ));
        // The nodes' own list is this panel's data.
        assert!(changes_data(&Method::POST, "/api/nodes"));
        assert!(changes_data(&Method::DELETE, "/api/nodes/n1"));
    }

    #[test]
    fn clones_share_the_count_and_the_run() {
        let a = DataRev::new();
        let b = a.clone();
        let before = a.header();
        b.bump();
        let after = a.header();
        assert_ne!(before, after);
        let (run_before, n_before) = before.split_once('.').unwrap();
        let (run_after, n_after) = after.split_once('.').unwrap();
        assert_eq!(run_before, run_after);
        assert_eq!(n_before, "0");
        assert_eq!(n_after, "1");
    }

    #[test]
    fn each_run_has_its_own_id() {
        let a = DataRev::new().header();
        let b = DataRev::new().header();
        assert_ne!(a.split_once('.').unwrap().0, b.split_once('.').unwrap().0);
    }
}
