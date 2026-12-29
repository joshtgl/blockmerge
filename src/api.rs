//! Read-only HTTP API of the daemon.
//!
//! It shares a process with the refreshes, so connections are limited in number and duration:
//! clients must not be able to use up the file descriptors that downloads need.

use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::http::header::RETRY_AFTER;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tower_http::services::ServeFile;

use crate::config::{ApiAddress, Config};
use crate::generation::SourceRefreshOutcome;
use crate::lists::ListName;
use crate::lookup::{SourceKind, lookup};
use crate::output::INDEX_FILE;
use crate::status::{Status, StatusBoard};

const SOCKET_MODE: u32 = 0o660;
/// Lookups that may wait while one runs.
const MAX_WAITING_LOOKUPS: usize = 8;

#[derive(Debug, Clone, Copy)]
struct Limits {
    connections: usize,
    /// How long a client may take to send a request's headers, also on a kept connection.
    headers: Duration,
    /// How long a connection may last in total.
    connection: Duration,
}

const LIMITS: Limits = Limits {
    connections: 64,
    headers: Duration::from_secs(10),
    connection: Duration::from_secs(600),
};

/// The running listeners. Dropping it closes them and removes their sockets.
#[derive(Debug)]
pub struct Api {
    _listeners: JoinSet<()>,
    _sockets: Vec<SocketFile>,
}

#[derive(Debug)]
struct SocketFile(PathBuf);

impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}

struct ApiState {
    config: Arc<Config>,
    directory: PathBuf,
    cache_dir: PathBuf,
    status: Arc<StatusBoard>,
    /// The lookup that runs, and those that wait for it.
    lookups: Arc<Semaphore>,
    running_lookup: Arc<Semaphore>,
}

/// Listen on every address in `[api]`. Must be called within a Tokio runtime.
pub fn start(
    config: Arc<Config>,
    directory: &Path,
    cache_dir: &Path,
    status: Arc<StatusBoard>,
) -> Result<Api, Box<dyn std::error::Error>> {
    let mut listeners = JoinSet::new();
    let mut sockets = Vec::new();
    if let Some(api) = config.api.clone() {
        let files = file_routes(&config.output.lists, directory);
        let full = files.clone().merge(query_routes(ApiState {
            config: Arc::clone(&config),
            directory: directory.to_path_buf(),
            cache_dir: cache_dir.to_path_buf(),
            status,
            lookups: Arc::new(Semaphore::new(1 + MAX_WAITING_LOOKUPS)),
            running_lookup: Arc::new(Semaphore::new(1)),
        }));
        // Bind everything before serving anything.
        let mut bound = Vec::new();
        for (addresses, routes, offer) in [
            (&api.lists, files, "lists only"),
            (&api.full, full, "lists, lookups and status"),
        ] {
            for address in addresses {
                let listener = bind(address)
                    .map_err(|error| format!("cannot listen on {address}: {error}"))?;
                if let ApiAddress::Unix(path) = address {
                    sockets.push(SocketFile(path.clone()));
                }
                println!("Listening on {address} ({offer})");
                bound.push((listener, routes.clone()));
            }
        }
        for address in &api.full {
            if let ApiAddress::Tcp(address) = address
                && !address.ip().is_loopback()
            {
                eprintln!(
                    "Warning: {address} has no login; everyone who can reach it can see the names and state of your sources"
                );
            }
        }
        for (listener, routes) in bound {
            listeners.spawn(serve(listener, routes, LIMITS));
        }
    }
    Ok(Api {
        _listeners: listeners,
        _sockets: sockets,
    })
}

fn bind(address: &ApiAddress) -> io::Result<Listener> {
    match address {
        ApiAddress::Tcp(address) => bind_tcp(*address).map(Listener::Tcp),
        ApiAddress::Unix(path) => bind_unix(path).map(Listener::Unix),
    }
}

fn bind_tcp(address: SocketAddr) -> io::Result<TcpListener> {
    use socket2::{Domain, Socket, Type};

    let socket = Socket::new(Domain::for_address(address), Type::STREAM, None)?;
    if address.is_ipv6() {
        // Otherwise [::] would also take IPv4, and could not be combined with 0.0.0.0.
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(128)?;
    TcpListener::from_std(socket.into())
}

fn bind_unix(path: &Path) -> io::Result<UnixListener> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_socket() => {
            return Err(io::Error::other(
                "a file that is not a socket is in the way",
            ));
        }
        Ok(_) => match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
            // Nobody listens any more, so an earlier process left it.
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                fs::remove_file(path)?;
            }
            Err(error) => return Err(error),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(SOCKET_MODE))?;
    Ok(listener)
}

async fn serve(listener: Listener, routes: Router, limits: Limits) {
    let slots = Arc::new(Semaphore::new(limits.connections));
    let mut connections = JoinSet::new();
    loop {
        let Ok(slot) = Arc::clone(&slots).acquire_owned().await else {
            return;
        };
        while connections.try_join_next().is_some() {}
        let routes = routes.clone();
        let accepted = match &listener {
            Listener::Tcp(listener) => listener.accept().await.map(|(stream, _)| {
                connections.spawn(async move {
                    serve_connection(stream, routes, limits).await;
                    drop(slot);
                });
            }),
            Listener::Unix(listener) => listener.accept().await.map(|(stream, _)| {
                connections.spawn(async move {
                    serve_connection(stream, routes, limits).await;
                    drop(slot);
                });
            }),
        };
        if let Err(error) = accepted {
            eprintln!("Cannot accept API connection: {error}");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

async fn serve_connection<S>(stream: S, routes: Router, limits: Limits)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.headers)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(routes));
    // Disconnects and timeouts are the client's business.
    let _ = tokio::time::timeout(limits.connection, connection).await;
}

/// Serve only the declared lists, not whatever else is in the directory.
fn file_routes(lists: &[ListName], directory: &Path) -> Router {
    lists
        .iter()
        .map(ListName::file_name)
        .chain([INDEX_FILE.to_string()])
        .fold(Router::new(), |routes, file| {
            routes.route_service(&format!("/{file}"), ServeFile::new(directory.join(file)))
        })
}

fn query_routes(state: ApiState) -> Router {
    Router::new()
        .route("/v1/lookup", get(lookup_address))
        .route("/v1/sources", get(sources))
        .route("/v1/health", get(health))
        .with_state(Arc::new(state))
}

fn failure(status: StatusCode, message: impl Into<String>) -> Response {
    let body = serde_json::json!({ "error": message.into() });
    (status, Json(body)).into_response()
}

#[derive(Deserialize)]
struct LookupQuery {
    ip: Option<String>,
}

async fn lookup_address(
    State(state): State<Arc<ApiState>>,
    Query(query): Query<LookupQuery>,
) -> Response {
    let Some(address) = query.ip.and_then(|ip| ip.parse::<IpAddr>().ok()) else {
        return failure(StatusCode::BAD_REQUEST, "set ip to one IP address");
    };
    let Ok(place) = Arc::clone(&state.lookups).try_acquire_owned() else {
        let busy = failure(StatusCode::SERVICE_UNAVAILABLE, "too many lookups");
        return ([(RETRY_AFTER, "1")], busy).into_response();
    };
    let Ok(turn) = Arc::clone(&state.running_lookup).acquire_owned().await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let result = tokio::task::spawn_blocking(move || {
        // The search goes on when the client leaves, so its place must stay taken until it ends.
        let _permits = (place, turn);
        lookup(
            &state.config,
            &state.directory,
            &state.cache_dir,
            &state.status.current().refreshed,
            // An IPv4 address in IPv6 notation is matched against IPv4 entries.
            address.to_canonical(),
        )
    })
    .await;
    match result {
        Ok(Ok(found)) => Json(found).into_response(),
        Ok(Err(error)) => failure(StatusCode::SERVICE_UNAVAILABLE, error),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Has no URLs or error texts, because both can contain access tokens.
#[derive(Debug, Serialize)]
struct SourceReport<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    kind: SourceKind,
    enabled: bool,
    lists: Vec<ListName>,
    /// `null` until the first refresh of this process.
    outcome: Option<&'static str>,
    last_attempt_at: Option<&'a str>,
    last_success_at: Option<&'a str>,
    consecutive_failures: u32,
    /// Whether the last download failed.
    failing: bool,
    /// Whether an older copy stands in for the failed download.
    using_cached_copy: bool,
}

fn source_reports<'a>(config: &'a Config, status: &'a Status) -> Vec<SourceReport<'a>> {
    use SourceRefreshOutcome::{Cached, Expired, Stale, Unavailable};

    let report = |name: &'a str, kind, enabled, lists: Option<Vec<ListName>>| {
        let refreshed = &status.refreshed;
        let known = refreshed.sources.get(name).filter(|_| enabled);
        let outcome = refreshed
            .outcomes
            .iter()
            .find(|outcome| outcome.name() == name);
        let failures = known.map_or(0, |known| known.consecutive_failures);
        let failing = failures > 0
            || matches!(
                outcome,
                Some(Stale { .. } | Unavailable { .. } | Expired { .. })
            );
        SourceReport {
            name,
            kind,
            enabled,
            lists: lists.unwrap_or_else(|| config.output.lists.clone()),
            outcome: outcome.map(SourceRefreshOutcome::label),
            last_attempt_at: known.and_then(|known| known.last_attempt_at.as_deref()),
            last_success_at: known.and_then(|known| known.last_success_at.as_deref()),
            consecutive_failures: failures,
            failing,
            using_cached_copy: failing && matches!(outcome, Some(Stale { .. } | Cached { .. })),
        }
    };
    let mut reports: Vec<_> = config
        .sources()
        .map(|source| {
            let kind = source.list_type.into();
            report(&source.name, kind, source.enabled, source.lists.clone())
        })
        .collect();
    if let Some(geoip) = &config.geoip {
        let kind = SourceKind::Country;
        reports.push(report(&geoip.name, kind, geoip.enabled, geoip.all_lists()));
    }
    reports
}

async fn sources(State(state): State<Arc<ApiState>>) -> Response {
    let status = state.status.current();
    let sources = source_reports(&state.config, &status);
    Json(serde_json::json!({ "sources": sources })).into_response()
}

#[derive(Debug, Serialize)]
struct Health<'a> {
    healthy: bool,
    problems: Vec<&'static str>,
    generated_at: Option<&'a str>,
    last_refresh_at: Option<&'a str>,
    refresh_running_since: Option<&'a str>,
    failing_sources: Vec<&'a str>,
}

async fn health(State(state): State<Arc<ApiState>>) -> Response {
    let status = state.status.current();
    let generation = status.refreshed.last_generation.as_ref();
    let problems: Vec<_> = [
        (generation.is_none(), "no lists have been written yet"),
        (status.schedule_failed, "the last scheduled refresh failed"),
        (status.dns_failed, "the last DNS refresh failed"),
    ]
    .into_iter()
    .filter_map(|(present, problem)| present.then_some(problem))
    .collect();
    let health = Health {
        healthy: problems.is_empty(),
        problems,
        generated_at: generation.map(|generation| generation.generated_at.as_str()),
        last_refresh_at: status.finished_at.as_deref(),
        refresh_running_since: status.running_since.as_deref(),
        failing_sources: source_reports(&state.config, &status)
            .into_iter()
            .filter(|source| source.failing)
            .map(|source| source.name)
            .collect(),
    };
    let code = if health.healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(health)).into_response()
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use reqwest::Client;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UnixStream};

    use super::*;
    use crate::config::{ApiConfig, ResilienceConfig};
    use crate::generation::RefreshContext;
    use crate::output::{RefreshTrigger, refresh};
    use crate::source::ListType;
    use crate::state::StateFile;
    use crate::test_support::{inline_source, source_config, test_source};

    fn free_address() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    /// A daemon's parts, with the lists `inbound` and `outbound` in `directory`.
    struct Daemon {
        directory: tempfile::TempDir,
        config: Arc<Config>,
        context: RefreshContext,
        board: Arc<StatusBoard>,
        lists: SocketAddr,
        full: SocketAddr,
        _api: Api,
    }

    impl Daemon {
        fn start(mut config: Config) -> Self {
            let directory = tempfile::tempdir().unwrap();
            let (lists, full) = (free_address(), free_address());
            config.api = Some(ApiConfig {
                lists: vec![ApiAddress::Tcp(lists)],
                full: vec![ApiAddress::Tcp(full)],
            });
            let config = Arc::new(config);
            let cache = directory.path().join("cache");
            let policy = ResilienceConfig::default().policy().unwrap();
            let context = RefreshContext::new(policy, StateFile::default(), cache.clone());
            let board = Arc::new(StatusBoard::new(&context));
            let path = directory.path();
            let api = start(Arc::clone(&config), path, &cache, Arc::clone(&board)).unwrap();
            Self {
                directory,
                config,
                context,
                board,
                lists,
                full,
                _api: api,
            }
        }

        async fn refresh(&mut self, directory: &Path) -> bool {
            self.board.started();
            let state_file = self.directory.path().join("state.json");
            let trigger = RefreshTrigger::Schedule;
            let result = refresh(
                &Client::new(),
                &self.config,
                directory,
                &mut self.context,
                &state_file,
                trigger,
            )
            .await;
            self.board.finished(trigger, &result, &self.context);
            result.is_ok()
        }
    }

    fn inline_config() -> Config {
        let feed = inline_source("feed", ListType::Blocklist, vec!["192.0.2.0/24"]);
        source_config(vec![feed], vec![])
    }

    async fn get(address: SocketAddr, path: &str) -> (u16, String) {
        let response = reqwest::get(format!("http://{address}{path}"))
            .await
            .unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    async fn get_json(address: SocketAddr, path: &str) -> (u16, Value) {
        let (code, body) = get(address, path).await;
        (code, serde_json::from_str(&body).expect(&body))
    }

    #[tokio::test]
    async fn serves_declared_files_and_reports_only_where_allowed() {
        let mut daemon = Daemon::start(inline_config());
        let directory = daemon.directory.path().to_path_buf();
        fs::write(directory.join("removed.txt"), "192.0.2.1\n").unwrap();
        assert_eq!(get(daemon.lists, "/inbound.txt").await.0, 404);
        assert_eq!(get_json(daemon.full, "/v1/health").await.0, 503);
        assert_eq!(get(daemon.full, "/v1/lookup?ip=192.0.2.1").await.0, 503);

        assert!(daemon.refresh(&directory).await);

        for address in [daemon.lists, daemon.full] {
            let (code, body) = get(address, "/inbound.txt").await;
            assert_eq!(code, 200);
            assert!(body.ends_with("\n192.0.2.0/24\n"));
            assert_eq!(get_json(address, "/lists.json").await.1["version"], 1);
            for path in ["/removed.txt", "/state.json", "/", "/%2e%2e/state.json"] {
                assert_eq!(get(address, path).await.0, 404, "{path}");
            }
        }
        for path in ["/v1/lookup?ip=192.0.2.1", "/v1/sources", "/v1/health"] {
            assert_eq!(get(daemon.lists, path).await.0, 404, "{path}");
            assert_eq!(get(daemon.full, path).await.0, 200, "{path}");
        }

        for query in ["", "?ip=", "?ip=host", "?ip=192.0.2.0/24"] {
            let path = format!("/v1/lookup{query}");
            assert_eq!(get(daemon.full, &path).await.0, 400, "{query}");
        }
        let (_, found) = get_json(daemon.full, "/v1/lookup?ip=::ffff:192.0.2.1").await;
        assert_eq!(found["address"], "192.0.2.1");
        assert_eq!(found["lists"][0]["entry"], "192.0.2.0/24");
        assert_eq!(found["matches"][0]["type"], "blocklist");

        let client = Client::new();
        let url = format!("http://{}/inbound.txt", daemon.lists);
        let first = client.get(&url).send().await.unwrap();
        let since = first.headers()["last-modified"].clone();
        let again = client.get(&url).header("if-modified-since", since);
        assert_eq!(again.send().await.unwrap().status(), 304);
        assert_eq!(client.post(&url).send().await.unwrap().status(), 405);
    }

    #[tokio::test]
    async fn reports_failures_without_urls_or_error_texts() {
        let mut server = mockito::Server::new_async().await;
        let path = mockito::Matcher::Any;
        let working = server.mock("GET", path.clone()).with_body("192.0.2.1\n");
        let working = working.create_async().await;
        let mut feed = test_source(format!("{}/list?token=secret", server.url()));
        feed.name = "feed".to_string();
        let mut daemon = Daemon::start(source_config(vec![feed], vec![]));
        let directory = daemon.directory.path().to_path_buf();
        assert!(daemon.refresh(&directory).await);
        let (_, body) = get_json(daemon.full, "/v1/sources").await;
        assert_eq!(body["sources"][0]["outcome"], "fresh");
        assert_eq!(body["sources"][0]["failing"], false);

        working.remove_async().await;
        let broken = server.mock("GET", path).with_status(500);
        let _broken = broken.create_async().await;
        assert!(daemon.refresh(&directory).await);
        let (_, body) = get_json(daemon.full, "/v1/sources").await;
        let source = &body["sources"][0];
        assert_eq!(source["outcome"], "stale");
        assert_eq!(source["failing"], true);
        assert_eq!(source["using_cached_copy"], true);
        assert_eq!(source["consecutive_failures"], 1);
        let (code, health) = get_json(daemon.full, "/v1/health").await;
        assert_eq!(code, 200, "one failing source does not stop the others");
        assert_eq!(health["failing_sources"][0], "feed");

        // A file where the directory should be makes writing fail.
        let blocked = directory.join("state.json");
        assert!(!daemon.refresh(&blocked).await);
        let (code, health) = get_json(daemon.full, "/v1/health").await;
        assert_eq!(code, 503);
        assert_eq!(health["problems"][0], "the last scheduled refresh failed");

        for path in ["/v1/sources", "/v1/health", "/v1/lookup?ip=192.0.2.1"] {
            let (_, body) = get(daemon.full, path).await;
            assert!(!body.contains("secret") && !body.contains("http"), "{body}");
        }
    }

    #[tokio::test]
    async fn answers_while_a_refresh_waits_for_a_download() {
        // Accepts the download and never answers it.
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut feed = test_source(format!("http://{}/", server.local_addr().unwrap()));
        feed.name = "feed".to_string();
        let mut daemon = Daemon::start(source_config(vec![feed], vec![]));
        let full = daemon.full;
        let directory = daemon.directory.path().to_path_buf();
        fs::write(directory.join("inbound.txt"), "192.0.2.0/24\n").unwrap();
        tokio::select! {
            _ = daemon.refresh(&directory) => panic!("the download cannot finish"),
            () = async {
                let _download = server.accept().await.unwrap();
                let (_, health) = get_json(full, "/v1/health").await;
                assert!(health["refresh_running_since"].is_string());
                assert_eq!(get(full, "/inbound.txt").await.0, 200);
                assert_eq!(get(full, "/v1/sources").await.0, 200);
            } => {}
        }
    }

    #[tokio::test]
    async fn limits_connections_and_drops_slow_ones() {
        let address = free_address();
        let limits = Limits {
            connections: 2,
            headers: Duration::from_millis(300),
            connection: Duration::from_millis(900),
        };
        let routes = Router::new().route("/", get_route());
        let listener = Listener::Tcp(bind_tcp(address).unwrap());
        let _server = JoinSet::from_iter([serve(listener, routes, limits)]);

        // Two clients that send nothing take every slot, and lose them again.
        let started = Instant::now();
        let mut idle = TcpStream::connect(address).await.unwrap();
        let _other = TcpStream::connect(address).await.unwrap();
        assert_eq!(get(address, "/").await.0, 200);
        assert!(started.elapsed() >= Duration::from_millis(250));
        assert_eq!(idle.read(&mut [0; 1]).await.unwrap(), 0);

        // One that keeps sending requests is cut off as well.
        let mut busy = TcpStream::connect(address).await.unwrap();
        let started = Instant::now();
        let mut answer = [0; 4096];
        loop {
            let request = b"GET / HTTP/1.1\r\nhost: x\r\n\r\n";
            if busy.write_all(request).await.is_err()
                || !matches!(busy.read(&mut answer).await, Ok(1..))
            {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(started.elapsed() >= Duration::from_millis(800));
    }

    fn get_route() -> axum::routing::MethodRouter {
        axum::routing::get(|| async { "ok" })
    }

    #[tokio::test]
    async fn looks_up_one_address_at_a_time() {
        let directory = tempfile::tempdir().unwrap();
        let policy = ResilienceConfig::default().policy().unwrap();
        let context = RefreshContext::new(policy, StateFile::default(), "cache".into());
        let running = Arc::new(Semaphore::new(1));
        let state = Arc::new(ApiState {
            config: Arc::new(inline_config()),
            directory: directory.path().to_path_buf(),
            cache_dir: directory.path().to_path_buf(),
            status: Arc::new(StatusBoard::new(&context)),
            lookups: Arc::new(Semaphore::new(2)),
            running_lookup: Arc::clone(&running),
        });
        let ask = || {
            let ip = Some("192.0.2.1".to_string());
            lookup_address(State(Arc::clone(&state)), Query(LookupQuery { ip }))
        };
        let turn = running.acquire().await.unwrap();
        let mut waiting = JoinSet::from_iter([ask(), ask()]);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let refused = ask().await;
        assert_eq!(refused.status(), 503);
        assert_eq!(refused.headers()[RETRY_AFTER], "1");
        drop(turn);
        while let Some(answer) = waiting.join_next().await {
            assert!(!answer.unwrap().headers().contains_key(RETRY_AFTER));
        }
        assert!(!ask().await.headers().contains_key(RETRY_AFTER));
    }

    #[tokio::test]
    async fn listens_on_a_socket_that_only_the_group_can_use() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("api.sock");
        let mut config = inline_config();
        config.api = Some(ApiConfig {
            lists: Vec::new(),
            full: vec![ApiAddress::Unix(path.clone())],
        });
        let config = Arc::new(config);
        let start = || {
            let policy = ResilienceConfig::default().policy().unwrap();
            let context = RefreshContext::new(policy, StateFile::default(), "cache".into());
            let board = Arc::new(StatusBoard::new(&context));
            start(
                Arc::clone(&config),
                directory.path(),
                "cache".as_ref(),
                board,
            )
        };

        // Dropping a standard listener leaves its socket behind.
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let api = start().unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o660);
        let mut stream = UnixStream::connect(&path).await.unwrap();
        let request = b"GET /v1/health HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
        stream.write_all(request).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");

        let in_use = start().unwrap_err().to_string();
        assert!(in_use.contains("api.sock"), "{in_use}");
        assert!(path.exists(), "a socket in use stays");
        drop(api);
        assert!(!path.exists());

        fs::write(&path, "data").unwrap();
        assert!(start().is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "data");
    }

    #[tokio::test]
    async fn ipv4_and_ipv6_wildcards_can_share_a_port() {
        let port = free_address().port();
        let _ipv4 = bind_tcp(SocketAddr::new("0.0.0.0".parse().unwrap(), port)).unwrap();
        let _ipv6 = bind_tcp(SocketAddr::new("::".parse().unwrap(), port)).unwrap();
        assert!(bind_tcp(SocketAddr::new("0.0.0.0".parse().unwrap(), port)).is_err());
    }
}
