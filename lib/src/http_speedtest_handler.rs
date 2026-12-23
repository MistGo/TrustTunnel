use crate::http_codec::HttpCodec;
use crate::shutdown::Shutdown;
use crate::{http_codec, log_id, log_utils, pipe};
use bytes::Bytes;
use std::borrow::Cow;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_DOWNLOAD_MB: u32 = 100;
const MAX_UPLOAD_MB: u32 = 120;
const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Default)]
struct SpeedtestManager {
    running_tests_num: AtomicUsize,
}

enum Speedtest {
    Download(u32),
    Upload(u32),
}

pub(crate) async fn listen(
    shutdown: Arc<Mutex<Shutdown>>,
    mut codec: Box<dyn HttpCodec>,
    timeout: Duration,
    base_path: Option<String>,
    log_id: log_utils::IdChain<u64>,
) {
    let (mut shutdown_notification, _shutdown_completion) = {
        let shutdown = shutdown.lock().unwrap();
        (shutdown.notification_handler(), shutdown.completion_guard())
    };

    tokio::select! {
        x = shutdown_notification.wait() => {
            match x {
                Ok(_) => (),
                Err(e) => log_id!(debug, log_id, "Shutdown notification failure: {}", e),
            }
        },
        _ = listen_inner(codec.as_mut(), timeout, base_path.as_deref(), &log_id) => (),
    }

    if let Err(e) = codec.graceful_shutdown().await {
        log_id!(debug, log_id, "Failed to shutdown HTTP session: {}", e);
    }
}

struct ActiveTestGuard {
    manager: Arc<SpeedtestManager>,
    active_changed: Arc<tokio::sync::Notify>,
}

impl ActiveTestGuard {
    fn new(manager: Arc<SpeedtestManager>, active_changed: Arc<tokio::sync::Notify>) -> Self {
        manager.running_tests_num.fetch_add(1, Ordering::AcqRel);
        Self {
            manager,
            active_changed,
        }
    }
}

impl Drop for ActiveTestGuard {
    fn drop(&mut self) {
        self.manager
            .running_tests_num
            .fetch_sub(1, Ordering::AcqRel);
        self.active_changed.notify_one();
    }
}

async fn listen_inner(
    codec: &mut dyn HttpCodec,
    timeout: Duration,
    base_path: Option<&str>,
    log_id: &log_utils::IdChain<u64>,
) {
    let manager = Arc::new(SpeedtestManager::default());
    let active_changed = Arc::new(tokio::sync::Notify::new());
    loop {
        let listen_result = {
            let listen = codec.listen();
            tokio::pin!(listen);
            loop {
                tokio::select! {
                    r = &mut listen => break Some(r),
                    _ = active_changed.notified(),
                        if manager.running_tests_num.load(Ordering::Acquire) > 0 => continue,
                    _ = tokio::time::sleep(timeout),
                        if manager.running_tests_num.load(Ordering::Acquire) == 0 => break None,
                }
            }
        };
        let Some(result) = listen_result else {
            log_id!(debug, log_id, "Closing due to timeout");
            if let Err(e) = codec.graceful_shutdown().await {
                log_id!(debug, log_id, "Failed to shut down session: {}", e);
            }
            break;
        };
        match result {
            Ok(Some(x)) => {
                let request_headers = x.request().request();
                log_id!(trace, x.id(), "Received request: {:?}", request_headers);
                match prepare_speedtest(request_headers, base_path) {
                    Ok(Speedtest::Download(n)) => {
                        let guard = ActiveTestGuard::new(manager.clone(), active_changed.clone());
                        tokio::spawn({
                            async move {
                                let _guard = guard;
                                run_download_test(x, n, timeout).await;
                            }
                        });
                    }
                    Ok(Speedtest::Upload(n)) => {
                        let guard = ActiveTestGuard::new(manager.clone(), active_changed.clone());
                        tokio::spawn({
                            async move {
                                let _guard = guard;
                                run_upload_test(x, n, timeout).await;
                            }
                        });
                    }
                    Err(description) => {
                        let log_id = x.id();
                        log_id!(debug, log_id, "Invalid request: {}", description);
                        if let Err(e) = x
                            .split()
                            .1
                            .send_bad_response(http::StatusCode::BAD_REQUEST, Default::default())
                        {
                            log_id!(debug, log_id, "Failed to send bad response: {}", e);
                        }
                    }
                }
            }
            Ok(None) => {
                log_id!(trace, log_id, "Connection closed");
                break;
            }
            Err(ref e) if e.kind() == ErrorKind::UnexpectedEof => {
                log_id!(trace, log_id, "Connection closed");
                break;
            }
            Err(e) => {
                log_id!(debug, log_id, "Session error: {}", e);
                break;
            }
        }
    }
}

fn prepare_speedtest(
    request: &http_codec::RequestHeaders,
    base_path: Option<&str>,
) -> Result<Speedtest, String> {
    let original_path = request.uri.path();
    let path = if let Some(base_path) = base_path {
        let base = base_path.trim_end_matches('/');
        if original_path == base {
            Cow::Borrowed("/")
        } else if let Some(x) = original_path
            .strip_prefix(base)
            .filter(|x| x.starts_with('/'))
        {
            Cow::Borrowed(x)
        } else {
            Cow::Borrowed(original_path)
        }
    } else {
        Cow::Borrowed(original_path)
    };

    match request.method {
        http::Method::GET => path
            .strip_prefix('/')
            .and_then(|x| x.strip_suffix("mb.bin"))
            .and_then(|x| x.parse::<u32>().ok())
            .and_then(|x| (0 < x && x <= MAX_DOWNLOAD_MB).then_some(x))
            .map(|x| Speedtest::Download(x * 1024 * 1024))
            .ok_or_else(|| "Unexpected path".to_string()),
        http::Method::POST => {
            if path != "/upload.html" {
                return Err("Unexpected path".to_string());
            }

            request
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|x| x.to_str().ok())
                .and_then(|x| x.parse::<u32>().ok())
                .and_then(|x| (0 < x && x <= MAX_UPLOAD_MB * 1024 * 1024).then_some(x))
                .map(Speedtest::Upload)
                .ok_or_else(|| format!("Unexpected {} header value", http::header::CONTENT_LENGTH))
        }
        _ => Err("Unexpected method".to_string()),
    }
}

async fn run_download_test(stream: Box<dyn http_codec::Stream>, n: u32, timeout: Duration) {
    let log_id = stream.id();
    log_id!(trace, log_id, "Running download test");

    let response = http::Response::builder()
        .status(http::StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .header(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(())
        .unwrap()
        .into_parts()
        .0;

    // @fixme: when running over HTTP/3 response sending fails with `TransportError(FinalSize)`
    let mut sink = match stream.split().1.send_response(response, false) {
        Ok(x) => x.into_pipe_sink(),
        Err(e) => {
            log_id!(debug, log_id, "Failed to respond request: {}", e);
            return;
        }
    };

    static CHUNK: Bytes = Bytes::from_static(&[0; CHUNK_SIZE]);

    let mut n = n as usize;
    while n > 0 {
        let chunk_length = std::cmp::min(CHUNK.len(), n);
        let mut chunk = CHUNK.slice(..chunk_length);

        while !chunk.is_empty() {
            let current_len = chunk.len();
            let unsent = match sink.write(chunk) {
                Ok(unsent) => unsent,
                Err(e) => {
                    log_id!(
                        debug,
                        log_id,
                        "Failed to send chunk: error='{}', remaining unsent {} bytes",
                        e,
                        n
                    );
                    return;
                }
            };
            let sent = current_len - unsent.len();
            n = n.saturating_sub(sent);
            chunk = unsent;

            if !chunk.is_empty() {
                match tokio::time::timeout(timeout, sink.wait_writable()).await {
                    Ok(Ok(())) => (),
                    Ok(Err(e)) => {
                        log_id!(
                            debug,
                            log_id,
                            "Error on stream: error='{}', remaining unsent {} bytes",
                            e,
                            n + chunk.len()
                        );
                        return;
                    }
                    Err(_) => {
                        log_id!(debug, log_id, "Download test timed out");
                        return;
                    }
                }
            }
        }
    }

    if let Err(e) = sink.eof() {
        log_id!(debug, log_id, "Failed to close stream gracefully: {}", e);
    }
}

async fn run_upload_test(stream: Box<dyn http_codec::Stream>, n: u32, timeout: Duration) {
    let log_id = stream.id();
    log_id!(trace, log_id, "Running upload test");
    let (request, respond) = stream.split();

    let mut source = request.finalize();
    let mut n = n as usize;
    while n > 0 {
        let read_result = match tokio::time::timeout(timeout, source.read()).await {
            Ok(result) => result,
            Err(_) => {
                log_id!(debug, log_id, "Upload test timed out");
                return;
            }
        };
        match read_result {
            Ok(pipe::Data::Chunk(x)) => {
                n = n.saturating_sub(x.len());
                if let Err(e) = source.consume(x.len()) {
                    log_id!(
                        debug,
                        log_id,
                        "Failed to consume: error='{}', remaining unreceived {} bytes",
                        e,
                        n
                    );
                    return;
                }
            }
            Ok(pipe::Data::Eof) => {
                log_id!(
                    debug,
                    log_id,
                    "Stream closed, remaining unreceived {} bytes",
                    n
                );
                break;
            }
            Err(e) => {
                log_id!(
                    debug,
                    log_id,
                    "Error on stream: error='{}', remaining unreceived {} bytes",
                    e,
                    n
                );
                return;
            }
        }
    }

    if let Err(e) = respond.send_ok_response(true) {
        log_id!(debug, log_id, "Failed to respond request: {}", e);
    }
}
