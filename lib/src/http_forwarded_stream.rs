use crate::http_codec::{RequestHeaders, ResponseHeaders};
use crate::{http_codec, log_id, log_utils, pipe};
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::collections::{HashSet, VecDeque};
use std::io;
use std::io::ErrorKind;

const INITIAL_RESPONSE_HEADERS_BUFFER_SIZE: usize = 32;
const MAX_RESPONSE_HEADERS_NUM: usize = 128;
const MAX_RESPONSE_HEADERS_SIZE: usize = 64 * 1024;
const MAX_CHUNK_SIZE_LINE: usize = 1024;
const MAX_TRAILER_SIZE: usize = 64 * 1024;
const ENCODED_CHUNK_SUFFIX: &str = "\r\n";

/// Wrap the `stream` with a non-CONNECT request into a wrapper which forwards the request
/// to a peer as a plain HTTP/1 one
pub(crate) fn into_forwarded(
    stream: Box<dyn http_codec::Stream>,
) -> io::Result<(Box<dyn pipe::Source>, Box<dyn pipe::Sink>)> {
    let (request, respond) = stream.split();
    let method = request.request().method.clone();
    let version = request.request().version;

    let (serialized_request, body_length) = match serialize_request(request.request()) {
        Ok(x) => x,
        Err(e) => {
            let _ = respond.send_bad_response(http::StatusCode::BAD_REQUEST, vec![]);
            return Err(e);
        }
    };

    let id = request.id();

    Ok((
        Box::new(ForwardedStreamSource {
            state: SourceState::WantSendRequest(SourceWantSendRequest {
                request,
                serialized_request,
                body_length,
            }),
            skip_consume_bytes: 0,
            id: id.clone(),
        }),
        Box::new(ForwardedStreamSink {
            state: SinkState::WaitingResponse(SinkWaitingResponse {
                headers_buffer: BytesMut::new(),
                request_method: method,
                request_version: version,
                respond,
            }),
            fake_unsent: false,
            id,
        }),
    ))
}

struct ForwardedStreamSource {
    state: SourceState,
    /// Needed to not over-consume bytes sent as part of HTTP/1-specifics (like request headers and
    /// chunk markers)
    skip_consume_bytes: usize,
    id: log_utils::IdChain<u64>,
}

#[derive(Debug)]
enum BodyLength {
    Determined(u64),
    Chunked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestBodyLength {
    Determined(u64),
    /// HTTP/1.1 chunked body received as raw chunked bytes; parse it to find
    /// the end and re-encode payload chunks upstream.
    ChunkedEncoded,
    /// Unframed HTTP/2/3 body without Content-Length; encode chunks upstream.
    Chunked,
}

struct SourceWantSendRequest {
    request: Box<dyn http_codec::PendingRequest>,
    serialized_request: Bytes,
    body_length: RequestBodyLength,
}

struct SourceTransferringBody {
    source: Box<dyn pipe::Source>,
    body_length: RequestBodyLength,
    sent_bytes: u64,
    chunk_decoder: Option<ChunkedRequestDecoder>,
    pending_output: VecDeque<Bytes>,
}

enum SourceState {
    WantSendRequest(SourceWantSendRequest),
    TransferringBody(SourceTransferringBody),
    Done,
}

struct ForwardedStreamSink {
    state: SinkState,
    fake_unsent: bool,
    id: log_utils::IdChain<u64>,
}

struct SinkWaitingResponse {
    headers_buffer: BytesMut,
    request_method: http::Method,
    request_version: http::Version,
    respond: Box<dyn http_codec::PendingRespond>,
}

struct SinkTransferringBodyNonEncoded {
    sink: Box<dyn pipe::Sink>,
    body_length: Option<u64>,
    sent_bytes: u64,
}

struct SinkWaitingChunkPrefix {
    buffer: BytesMut,
    sink: Box<dyn pipe::Sink>,
}

struct SinkTransferringBodyChunked {
    sink: Box<dyn pipe::Sink>,
    remaining_chunk_size: Option<u64>,
}

struct SinkWaitingChunkSuffix {
    buffer: BytesMut,
    terminating_chunk: bool,
    sink: Box<dyn pipe::Sink>,
}

enum SinkState {
    Idle,
    WaitingResponse(SinkWaitingResponse),
    TransferringBodyNonEncoded(SinkTransferringBodyNonEncoded),
    WaitingChunkPrefix(SinkWaitingChunkPrefix),
    TransferringBodyChunked(SinkTransferringBodyChunked),
    WaitingChunkSuffix(SinkWaitingChunkSuffix),
}

#[async_trait]
impl pipe::Source for ForwardedStreamSource {
    fn id(&self) -> log_utils::IdChain<u64> {
        self.id.clone()
    }

    async fn read(&mut self) -> io::Result<pipe::Data> {
        match &self.state {
            SourceState::WantSendRequest(_) => return self.on_read_request(),
            // workaround to please the compiler, as it does not allow to `await` since
            // the reference to the state is dropped later
            // @todo: make it better
            SourceState::TransferringBody(_) => (),
            SourceState::Done => return Ok(pipe::Data::Eof),
        }

        assert!(matches!(self.state, SourceState::TransferringBody(_)));
        self.read_body().await
    }

    fn consume(&mut self, mut size: usize) -> io::Result<()> {
        if self.skip_consume_bytes > 0 {
            let to_sub = std::cmp::min(self.skip_consume_bytes, size);
            self.skip_consume_bytes -= to_sub;
            size -= to_sub;
            if size == 0 {
                return Ok(());
            }
        }

        match &mut self.state {
            SourceState::TransferringBody(x) => x.source.consume(size),
            _ => Ok(()),
        }
    }
}

impl ForwardedStreamSource {
    fn on_read_request(&mut self) -> io::Result<pipe::Data> {
        let state = match std::mem::replace(&mut self.state, SourceState::Done) {
            SourceState::WantSendRequest(x) => x,
            _ => unreachable!(),
        };

        self.skip_consume_bytes = state.serialized_request.len();
        self.state = match state.body_length {
            RequestBodyLength::Determined(0) => SourceState::Done,
            body_length => SourceState::TransferringBody(SourceTransferringBody {
                source: state.request.finalize(),
                body_length,
                sent_bytes: 0,
                chunk_decoder: matches!(body_length, RequestBodyLength::ChunkedEncoded)
                    .then(ChunkedRequestDecoder::new),
                pending_output: VecDeque::new(),
            }),
        };

        Ok(pipe::Data::Chunk(state.serialized_request))
    }

    async fn read_body(&mut self) -> io::Result<pipe::Data> {
        loop {
            let mut state = match std::mem::replace(&mut self.state, SourceState::Done) {
                SourceState::TransferringBody(x) => x,
                _ => unreachable!(),
            };

            if let Some(chunk) = state.pending_output.pop_front() {
                self.state = SourceState::TransferringBody(state);
                return Ok(pipe::Data::Chunk(chunk));
            }

            match state.body_length {
                RequestBodyLength::Determined(n) => {
                    if state.sent_bytes >= n {
                        self.state = SourceState::Done;
                        return Ok(pipe::Data::Eof);
                    }
                    let data = state.source.read().await?;
                    match data {
                        pipe::Data::Chunk(mut bytes) => {
                            let remaining = n - state.sent_bytes;
                            let to_send = std::cmp::min(bytes.len() as u64, remaining) as usize;
                            if to_send == 0 {
                                self.state = SourceState::TransferringBody(state);
                                continue;
                            }
                            state.sent_bytes += to_send as u64;
                            let out = bytes.split_to(to_send);
                            self.state = SourceState::TransferringBody(state);
                            return Ok(pipe::Data::Chunk(out));
                        }
                        pipe::Data::Eof => {
                            return Err(io::Error::new(
                                ErrorKind::UnexpectedEof,
                                "request body ended before Content-Length bytes",
                            ));
                        }
                    }
                }
                RequestBodyLength::Chunked => match state.source.read().await? {
                    pipe::Data::Chunk(bytes) if bytes.is_empty() => {
                        self.state = SourceState::TransferringBody(state);
                        continue;
                    }
                    pipe::Data::Chunk(bytes) => {
                        let out = encode_chunk(bytes);
                        self.state = SourceState::TransferringBody(state);
                        return Ok(pipe::Data::Chunk(out));
                    }
                    pipe::Data::Eof => {
                        self.state = SourceState::Done;
                        return Ok(pipe::Data::Chunk(Bytes::from_static(b"0\r\n\r\n")));
                    }
                },
                RequestBodyLength::ChunkedEncoded => {
                    if state
                        .chunk_decoder
                        .as_ref()
                        .is_some_and(|decoder| decoder.done)
                    {
                        self.state = SourceState::Done;
                        return Ok(pipe::Data::Chunk(Bytes::from_static(b"0\r\n\r\n")));
                    }
                    match state.source.read().await? {
                        pipe::Data::Chunk(bytes) => {
                            if let Some(decoder) = state.chunk_decoder.as_mut() {
                                decoder.feed(bytes, &mut state.pending_output)?;
                            }
                            self.state = SourceState::TransferringBody(state);
                            continue;
                        }
                        pipe::Data::Eof => {
                            return Err(io::Error::new(
                                ErrorKind::UnexpectedEof,
                                "chunked request body ended before the terminating chunk",
                            ));
                        }
                    }
                }
            }
        }
    }
}

#[async_trait]
impl pipe::Sink for ForwardedStreamSink {
    fn id(&self) -> log_utils::IdChain<u64> {
        self.id.clone()
    }

    fn write(&mut self, data: Bytes) -> io::Result<Bytes> {
        match &self.state {
            SinkState::Idle => Err(io::Error::other("Invalid state")),
            SinkState::WaitingResponse(_) => match self.on_response_headers_chunk(data) {
                Err(e) if matches!(self.state, SinkState::WaitingResponse(_)) => {
                    match std::mem::replace(&mut self.state, SinkState::Idle) {
                        SinkState::WaitingResponse(x) => {
                            let _ = x
                                .respond
                                .send_bad_response(http::StatusCode::BAD_GATEWAY, vec![]);
                        }
                        _ => unreachable!(),
                    }
                    Err(e)
                }
                x => x,
            },
            SinkState::TransferringBodyNonEncoded(_) => self.on_non_encoded_chunk(data),
            SinkState::WaitingChunkPrefix(_) => self.on_encoded_chunk_prefix(data),
            SinkState::TransferringBodyChunked(_) => self.on_encoded_chunk(data),
            SinkState::WaitingChunkSuffix(_) => self.on_encoded_chunk_suffix(data),
        }
    }

    fn eof(&mut self) -> io::Result<()> {
        match std::mem::replace(&mut self.state, SinkState::Idle) {
            SinkState::Idle => Ok(()),
            SinkState::WaitingResponse(x) => x
                .respond
                .send_bad_response(http::StatusCode::BAD_GATEWAY, vec![]),
            SinkState::TransferringBodyNonEncoded(mut x) => {
                if x.body_length.is_some_and(|n| x.sent_bytes < n) {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "upstream response body ended before Content-Length bytes",
                    ));
                }
                x.sink.eof()
            }
            SinkState::WaitingChunkPrefix(_) | SinkState::TransferringBodyChunked(_) => {
                Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "chunked upstream response ended prematurely",
                ))
            }
            SinkState::WaitingChunkSuffix(x) if x.terminating_chunk => Ok(()),
            SinkState::WaitingChunkSuffix(_) => Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "chunked upstream response ended before its terminator",
            )),
        }
    }

    async fn wait_writable(&mut self) -> io::Result<()> {
        if self.fake_unsent {
            self.fake_unsent = false;
            return Ok(());
        }

        match &mut self.state {
            SinkState::Idle | SinkState::WaitingResponse(_) => {
                Err(io::Error::other("Invalid state"))
            }
            SinkState::WaitingChunkPrefix(_) | SinkState::WaitingChunkSuffix(_) => Ok(()),
            SinkState::TransferringBodyNonEncoded(x) => x.sink.wait_writable().await,
            SinkState::TransferringBodyChunked(x) => x.sink.wait_writable().await,
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        let sink = match self.state {
            SinkState::Idle | SinkState::WaitingResponse(_) => return Ok(()),
            SinkState::TransferringBodyNonEncoded(ref mut x) => &mut x.sink,
            SinkState::WaitingChunkPrefix(ref mut x) => &mut x.sink,
            SinkState::TransferringBodyChunked(ref mut x) => &mut x.sink,
            SinkState::WaitingChunkSuffix(ref mut x) => &mut x.sink,
        };

        sink.flush().await
    }
}

impl ForwardedStreamSink {
    fn on_response_headers_chunk(&mut self, data: Bytes) -> io::Result<Bytes> {
        let state = match &mut self.state {
            SinkState::WaitingResponse(x) => x,
            _ => unreachable!(),
        };

        let ((response, body_length), tail) = match state.parse_response(data, &self.id)? {
            (Some(x), tail) => (x, tail),
            (None, tail) => return Ok(tail),
        };

        if (100..200).contains(&response.status.as_u16()) && response.status.as_u16() != 101 {
            state.respond.send_intermediate_response(response)?;
            self.fake_unsent = !tail.is_empty();
            return Ok(tail);
        }

        let state = match std::mem::replace(&mut self.state, SinkState::Idle) {
            SinkState::WaitingResponse(x) => x,
            _ => unreachable!(),
        };

        let eof = matches!(body_length, Some(BodyLength::Determined(0)));
        let sink = state.respond.send_response(response, eof)?;

        self.state = if eof {
            SinkState::Idle
        } else {
            match body_length {
                Some(BodyLength::Chunked) => {
                    SinkState::WaitingChunkPrefix(SinkWaitingChunkPrefix {
                        buffer: Default::default(),
                        sink: sink.into_pipe_sink(),
                    })
                }
                None | Some(BodyLength::Determined(_)) => {
                    SinkState::TransferringBodyNonEncoded(SinkTransferringBodyNonEncoded {
                        sink: sink.into_pipe_sink(),
                        body_length: body_length.map(|x| match x {
                            BodyLength::Determined(x) => x,
                            BodyLength::Chunked => unreachable!(),
                        }),
                        sent_bytes: 0,
                    })
                }
            }
        };

        self.fake_unsent = !tail.is_empty();
        Ok(tail)
    }

    fn on_non_encoded_chunk(&mut self, mut data: Bytes) -> io::Result<Bytes> {
        log_id!(trace, self.id, "Non encoded chunk: {} bytes", data.len());
        let mut state = match std::mem::replace(&mut self.state, SinkState::Idle) {
            SinkState::TransferringBodyNonEncoded(x) => x,
            other => {
                self.state = other;
                unreachable!()
            }
        };

        let to_send = match state.body_length {
            None => data.len(),
            Some(n) => {
                if n <= state.sent_bytes {
                    // Never forward bytes beyond Content-Length.
                    return Ok(Bytes::new());
                }
                std::cmp::min(data.len(), (n - state.sent_bytes) as usize)
            }
        };

        if to_send == 0 {
            self.state = SinkState::TransferringBodyNonEncoded(state);
            return Ok(data);
        }

        let unsent = state.sink.write(data.slice(..to_send))?;
        let written = to_send - unsent.len();
        state.sent_bytes += written as u64;

        if Some(state.sent_bytes) == state.body_length && unsent.is_empty() {
            state.sink.eof()?;
            // The sink is finished; further upstream bytes are a protocol error.
            let tail = data.split_off(written);
            let _ = tail; // drop bytes beyond Content-Length
            return Ok(Bytes::new());
        }

        self.state = SinkState::TransferringBodyNonEncoded(state);
        Ok(data.split_off(written))
    }

    fn on_encoded_chunk_prefix(&mut self, data: Bytes) -> io::Result<Bytes> {
        let state = match &mut self.state {
            SinkState::WaitingChunkPrefix(x) => x,
            _ => unreachable!(),
        };

        let mut data = if state.buffer.is_empty() {
            data
        } else {
            state.buffer.extend_from_slice(&data);
            std::mem::take(&mut state.buffer).freeze()
        };

        let (chunk_size, tail) = match httparse::parse_chunk_size(&data) {
            Ok(httparse::Status::Complete((pos, chunk_size))) => {
                log_id!(trace, self.id, "Encoded chunk size: {} bytes", chunk_size);
                (chunk_size, data.split_off(pos))
            }
            Ok(httparse::Status::Partial) => {
                if data.len() > MAX_CHUNK_SIZE_LINE {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "encoded chunk size line is too long",
                    ));
                }
                state.buffer = BytesMut::from(data.as_ref());
                return Ok(Bytes::new());
            }
            Err(httparse::InvalidChunkSize) => {
                return Err(io::Error::other("Invalid encoded chunk size"))
            }
        };

        if chunk_size == 0 {
            self.state = SinkState::WaitingChunkSuffix(SinkWaitingChunkSuffix {
                buffer: Default::default(),
                terminating_chunk: true,
                sink: match std::mem::replace(&mut self.state, SinkState::Idle) {
                    SinkState::WaitingChunkPrefix(x) => x.sink,
                    _ => unreachable!(),
                },
            });
        } else {
            self.state = SinkState::TransferringBodyChunked(SinkTransferringBodyChunked {
                sink: match std::mem::replace(&mut self.state, SinkState::Idle) {
                    SinkState::WaitingChunkPrefix(x) => x.sink,
                    _ => unreachable!(),
                },
                remaining_chunk_size: Some(chunk_size),
            });
        }

        self.fake_unsent = !tail.is_empty();
        Ok(tail)
    }

    fn on_encoded_chunk(&mut self, mut data: Bytes) -> io::Result<Bytes> {
        let mut state = match std::mem::replace(&mut self.state, SinkState::Idle) {
            SinkState::TransferringBodyChunked(x) => x,
            _ => unreachable!(),
        };

        let to_send =
            std::cmp::min(data.len() as u64, state.remaining_chunk_size.unwrap()) as usize;
        let unsent = state.sink.write(data.slice(..to_send))?;
        let written = to_send - unsent.len();

        let remaining = state
            .remaining_chunk_size
            .take()
            .unwrap()
            .saturating_sub(written as u64);
        log_id!(
            trace,
            self.id,
            "Encoded chunk: {} bytes (remaining {} bytes)",
            written,
            remaining
        );
        if remaining > 0 {
            state.remaining_chunk_size = Some(remaining);
            self.state = SinkState::TransferringBodyChunked(state);
        } else {
            self.state = SinkState::WaitingChunkSuffix(SinkWaitingChunkSuffix {
                buffer: BytesMut::with_capacity(ENCODED_CHUNK_SUFFIX.len()),
                terminating_chunk: false,
                sink: state.sink,
            });
        }
        self.fake_unsent = false;

        Ok(data.split_off(written))
    }

    fn on_encoded_chunk_suffix(&mut self, mut data: Bytes) -> io::Result<Bytes> {
        let mut state = match std::mem::replace(&mut self.state, SinkState::Idle) {
            SinkState::WaitingChunkSuffix(x) => x,
            _ => unreachable!(),
        };

        if state.terminating_chunk {
            if !state.buffer.is_empty() {
                state.buffer.extend_from_slice(&data);
                data = std::mem::take(&mut state.buffer).freeze();
            }
            if data.starts_with(b"\r\n") {
                state.sink.eof()?;
                return Ok(Bytes::new());
            }
            if let Some(end) = data
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|pos| pos + 4)
            {
                state.sink.eof()?;
                let _ = data.split_to(end);
                return Ok(Bytes::new());
            }
            if data.len() > MAX_TRAILER_SIZE {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "encoded chunk trailer section is too large",
                ));
            }
            state.buffer = BytesMut::from(data.as_ref());
            self.state = SinkState::WaitingChunkSuffix(state);
            return Ok(Bytes::new());
        }

        let suffix = if state.buffer.is_empty() {
            data.split_to(std::cmp::min(data.len(), ENCODED_CHUNK_SUFFIX.len()))
        } else {
            let to_read =
                std::cmp::min(data.len(), ENCODED_CHUNK_SUFFIX.len() - state.buffer.len());
            state.buffer.extend_from_slice(&data.split_to(to_read));
            std::mem::take(&mut state.buffer).freeze()
        };

        if !ENCODED_CHUNK_SUFFIX.as_bytes().starts_with(&suffix) {
            return Err(io::Error::other("Invalid encoded chunk suffix"));
        }

        if suffix.len() < ENCODED_CHUNK_SUFFIX.len() {
            state.buffer = BytesMut::from(suffix.as_ref());
            self.state = SinkState::WaitingChunkSuffix(state);
        } else {
            self.state = SinkState::WaitingChunkPrefix(SinkWaitingChunkPrefix {
                buffer: Default::default(),
                sink: state.sink,
            });
        }

        Ok(data)
    }
}

impl SinkWaitingResponse {
    #[allow(clippy::type_complexity)]
    fn parse_response(
        &mut self,
        data: Bytes,
        log_id: &log_utils::IdChain<u64>,
    ) -> io::Result<(Option<(ResponseHeaders, Option<BodyLength>)>, Bytes)> {
        let mut data = if self.headers_buffer.is_empty() {
            data
        } else {
            self.headers_buffer.extend_from_slice(&data);
            std::mem::take(&mut self.headers_buffer).freeze()
        };

        let mut parse_headers_buffer =
            vec![httparse::EMPTY_HEADER; INITIAL_RESPONSE_HEADERS_BUFFER_SIZE];
        loop {
            let mut response = httparse::Response::new(parse_headers_buffer.as_mut());
            match response.parse(data.as_ref()) {
                Ok(httparse::Status::Complete(pos)) => {
                    log_id!(trace, log_id, "Received response: {:?}", response);
                    return Ok((Some(self.convert_response(response)?), data.split_off(pos)));
                }
                Ok(httparse::Status::Partial) => {
                    if data.len() > MAX_RESPONSE_HEADERS_SIZE {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "response headers are too large",
                        ));
                    }
                    self.headers_buffer = BytesMut::from(data.as_ref());
                    return Ok((None, Bytes::new()));
                }
                Err(httparse::Error::TooManyHeaders)
                    if parse_headers_buffer.len() < MAX_RESPONSE_HEADERS_NUM =>
                {
                    parse_headers_buffer
                        .resize(2 * parse_headers_buffer.len(), httparse::EMPTY_HEADER)
                }
                Err(e) => return Err(io::Error::other(format!("Failed to parse response: {}", e))),
            }
        }
    }

    fn convert_response(
        &self,
        response: httparse::Response,
    ) -> io::Result<(ResponseHeaders, Option<BodyLength>)> {
        let status = response
            .code
            .ok_or_else(|| io::Error::other("Response has no status code"))?;
        let mut builder = http::response::Response::builder()
            .version(self.request_version)
            .status(status);

        let mut connection_tokens = HashSet::new();
        let mut content_length: Option<u64> = None;
        let mut transfer_encoding_chunked = false;

        // Validate framing headers case-insensitively and build the list of
        // hop-by-hop headers to drop before converting to the client protocol.
        for h in response.headers.iter() {
            match h.name.to_ascii_lowercase().as_str() {
                "connection" => {
                    if let Ok(value) = std::str::from_utf8(h.value) {
                        connection_tokens.extend(
                            value
                                .split(',')
                                .map(|x| x.trim().to_ascii_lowercase())
                                .filter(|x| !x.is_empty()),
                        );
                    }
                }
                "content-length" => {
                    if content_length.is_some() {
                        return Err(io::Error::other(
                            "Response has multiple Content-Length headers",
                        ));
                    }
                    let value = std::str::from_utf8(h.value).map_err(|e| {
                        io::Error::other(format!(
                            "Invalid Content-Length header value: {:?}, error={}",
                            h.value, e
                        ))
                    })?;
                    content_length = Some(value.parse::<u64>().map_err(|e| {
                        io::Error::other(format!(
                            "Invalid Content-Length header value: {:?}, error={}",
                            h.value, e
                        ))
                    })?);
                }
                "transfer-encoding" => {
                    if transfer_encoding_chunked {
                        return Err(io::Error::other(
                            "Response has multiple Transfer-Encoding headers",
                        ));
                    }
                    let value = std::str::from_utf8(h.value).map_err(|e| {
                        io::Error::other(format!(
                            "Invalid Transfer-Encoding header value: {:?}, error={}",
                            h.value, e
                        ))
                    })?;
                    if !value.trim().eq_ignore_ascii_case("chunked") {
                        return Err(io::Error::other(format!(
                            "Unsupported Transfer-Encoding header value: {:?}",
                            value
                        )));
                    }
                    transfer_encoding_chunked = true;
                }
                _ => (),
            }
        }

        if content_length.is_some() && transfer_encoding_chunked {
            return Err(io::Error::other(
                "Response has both Content-Length and Transfer-Encoding headers",
            ));
        }

        let hop_by_hop = [
            "connection",
            "keep-alive",
            "proxy-connection",
            "upgrade",
            "te",
            "trailer",
        ];
        for h in response.headers.iter() {
            let name = h.name.to_ascii_lowercase();
            if name == "content-length"
                || name == "transfer-encoding"
                || hop_by_hop.contains(&name.as_str())
                || connection_tokens.contains(&name)
            {
                continue;
            }
            builder = builder.header(h.name.trim_end(), h.value);
        }

        let body_length = if transfer_encoding_chunked {
            if !matches!(
                self.request_version,
                http::Version::HTTP_2 | http::Version::HTTP_3
            ) {
                builder = builder.header(http::header::TRANSFER_ENCODING, "chunked");
            }
            Some(BodyLength::Chunked)
        } else if let Some(cl) = content_length {
            builder = builder.header(http::header::CONTENT_LENGTH, cl.to_string());
            Some(BodyLength::Determined(cl))
        } else {
            None
        };

        let mut response = builder
            .body(())
            .map_err(|e| io::Error::other(format!("Invalid response: {}", e)))?
            .into_parts()
            .0;

        if response.status == http::StatusCode::RESET_CONTENT {
            // 205 is not self-delimiting in HTTP/1.1; use an explicit zero length.
            response.headers.insert(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_static("0"),
            );
            response.headers.remove(http::header::TRANSFER_ENCODING);
        }

        let body_length = if http_codec::response_has_no_body(
            &self.request_method,
            Some(response.status.as_u16()),
        ) {
            Some(BodyLength::Determined(0))
        } else {
            body_length
        };

        Ok((response, body_length))
    }
}

fn encode_chunk(payload: Bytes) -> Bytes {
    if payload.is_empty() {
        return Bytes::new();
    }
    let mut out = BytesMut::with_capacity(payload.len() + 20);
    out.put(format!("{:x}\r\n", payload.len()).as_bytes());
    out.put(payload);
    out.put_slice(b"\r\n");
    out.freeze()
}

enum ChunkedDecoderState {
    SizeLine,
    Data(usize),
    DataCrlf,
    Trailers,
}

/// Decodes a raw HTTP/1.1 chunked request body into payload chunks, stopping
/// at the terminating chunk and dropping any pipelined bytes after it.
struct ChunkedRequestDecoder {
    buffer: BytesMut,
    state: ChunkedDecoderState,
    trailer_bytes: usize,
    done: bool,
}

impl ChunkedRequestDecoder {
    fn new() -> Self {
        Self {
            buffer: BytesMut::new(),
            state: ChunkedDecoderState::SizeLine,
            trailer_bytes: 0,
            done: false,
        }
    }

    fn feed(&mut self, data: Bytes, out: &mut VecDeque<Bytes>) -> io::Result<()> {
        if self.done {
            return Ok(());
        }
        self.buffer.extend_from_slice(&data);

        loop {
            match self.state {
                ChunkedDecoderState::SizeLine => {
                    let Some(pos) = self.buffer.windows(2).position(|w| w == b"\r\n") else {
                        if self.buffer.len() > 1024 {
                            return Err(io::Error::new(
                                ErrorKind::InvalidData,
                                "chunk size line is too long",
                            ));
                        }
                        return Ok(());
                    };
                    let line = self.buffer.split_to(pos + 2);
                    let line = &line[..pos];
                    let size_str = std::str::from_utf8(line)
                        .map_err(|_| {
                            io::Error::new(ErrorKind::InvalidData, "invalid chunk size line")
                        })?
                        .split(';')
                        .next()
                        .unwrap_or_default()
                        .trim();
                    if size_str.is_empty() {
                        return Err(io::Error::new(ErrorKind::InvalidData, "empty chunk size"));
                    }
                    let size = usize::from_str_radix(size_str, 16).map_err(|_| {
                        io::Error::new(ErrorKind::InvalidData, "invalid chunk size")
                    })?;
                    self.state = if size == 0 {
                        ChunkedDecoderState::Trailers
                    } else {
                        ChunkedDecoderState::Data(size)
                    };
                }
                ChunkedDecoderState::Data(remaining) => {
                    if remaining == 0 {
                        self.state = ChunkedDecoderState::DataCrlf;
                        continue;
                    }
                    if self.buffer.is_empty() {
                        return Ok(());
                    }
                    let take = std::cmp::min(remaining, self.buffer.len());
                    let payload = self.buffer.split_to(take).freeze();
                    out.push_back(encode_chunk(payload));
                    self.state = if remaining == take {
                        ChunkedDecoderState::DataCrlf
                    } else {
                        ChunkedDecoderState::Data(remaining - take)
                    };
                }
                ChunkedDecoderState::DataCrlf => {
                    if self.buffer.len() < 2 {
                        return Ok(());
                    }
                    if !self.buffer.starts_with(b"\r\n") {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "invalid chunk terminator",
                        ));
                    }
                    self.buffer.advance(2);
                    self.state = ChunkedDecoderState::SizeLine;
                }
                ChunkedDecoderState::Trailers => {
                    let Some(pos) = self.buffer.windows(2).position(|w| w == b"\r\n") else {
                        if self.trailer_bytes + self.buffer.len() > 64 * 1024 {
                            return Err(io::Error::new(
                                ErrorKind::InvalidData,
                                "chunked trailers are too large",
                            ));
                        }
                        return Ok(());
                    };
                    self.trailer_bytes += pos + 2;
                    if self.trailer_bytes > 64 * 1024 {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "chunked trailers are too large",
                        ));
                    }
                    let line = self.buffer.split_to(pos + 2);
                    if pos == 0 {
                        // Empty line terminates the trailer section.
                        self.done = true;
                        self.buffer.clear();
                        return Ok(());
                    }
                    let _ = line;
                }
            }
        }
    }
}

fn version_major_digit(v: http::Version) -> u32 {
    match v {
        http::Version::HTTP_09 => 0,
        _ => 1,
    }
}

fn version_minor_digit(v: http::Version) -> u32 {
    match v {
        http::Version::HTTP_09 => 0,
        http::Version::HTTP_10 => 0,
        http::Version::HTTP_11 => 1,
        http::Version::HTTP_2 => 1,
        http::Version::HTTP_3 => 1,
        _ => unreachable!(),
    }
}

fn serialize_request(request: &RequestHeaders) -> io::Result<(Bytes, RequestBodyLength)> {
    let mut serialized = BytesMut::new();
    serialized.put(
        format!(
            "{} {} HTTP/{}.{}\r\n",
            request.method.as_str(),
            if request.method != http::Method::OPTIONS {
                request
                    .uri
                    .path_and_query()
                    .map_or(request.uri.path(), |x| x.as_str())
            } else {
                "*"
            },
            version_major_digit(request.version),
            version_minor_digit(request.version),
        )
        .as_bytes(),
    );

    let target_host = request.uri.authority().ok_or_else(|| {
        io::Error::other(format!("Request URI lacks host name: {:?}", request.uri))
    })?;

    let mut host_count = 0usize;
    let mut content_length: Option<u64> = None;
    let mut transfer_encoding_chunked = false;
    let mut connection_tokens = HashSet::new();

    // Validate framing headers before writing anything, so conflicting
    // Content-Length/Transfer-Encoding cannot be smuggled to the origin.
    for (name, value) in &request.headers {
        match name.as_str() {
            "host" => {
                host_count += 1;
                if host_count > 1 {
                    return Err(io::Error::other("Request has multiple Host headers"));
                }
            }
            "content-length" => {
                if content_length.is_some() {
                    return Err(io::Error::other(
                        "Request has multiple Content-Length headers",
                    ));
                }
                let s = value
                    .to_str()
                    .map_err(|_| io::Error::other("Invalid Content-Length header value"))?;
                content_length = Some(
                    s.parse::<u64>()
                        .map_err(|_| io::Error::other("Invalid Content-Length header value"))?,
                );
            }
            "transfer-encoding" => {
                if transfer_encoding_chunked {
                    return Err(io::Error::other(
                        "Request has multiple Transfer-Encoding headers",
                    ));
                }
                let s = value
                    .to_str()
                    .map_err(|_| io::Error::other("Invalid Transfer-Encoding header value"))?;
                if !s.trim().eq_ignore_ascii_case("chunked") {
                    return Err(io::Error::other(format!(
                        "Unsupported Transfer-Encoding header value: {:?}",
                        s
                    )));
                }
                transfer_encoding_chunked = true;
            }
            "connection" => {
                if let Ok(s) = value.to_str() {
                    connection_tokens.extend(
                        s.split(',')
                            .map(|x| x.trim().to_ascii_lowercase())
                            .filter(|x| !x.is_empty()),
                    );
                }
            }
            _ => (),
        }
    }

    if content_length.is_some() && transfer_encoding_chunked {
        return Err(io::Error::other(
            "Request has both Content-Length and Transfer-Encoding headers",
        ));
    }

    let (body_length, framing_header) = if request.method == http::Method::HEAD {
        (RequestBodyLength::Determined(0), None)
    } else if let Some(cl) = content_length {
        (
            RequestBodyLength::Determined(cl),
            Some(format!("content-length: {cl}\r\n")),
        )
    } else if transfer_encoding_chunked {
        if matches!(
            request.version,
            http::Version::HTTP_2 | http::Version::HTTP_3
        ) {
            return Err(io::Error::other(
                "Transfer-Encoding is not allowed in HTTP/2 or HTTP/3 requests",
            ));
        }
        (
            RequestBodyLength::ChunkedEncoded,
            Some("transfer-encoding: chunked\r\n".to_string()),
        )
    } else if matches!(
        request.version,
        http::Version::HTTP_2 | http::Version::HTTP_3
    ) {
        (
            RequestBodyLength::Chunked,
            Some("transfer-encoding: chunked\r\n".to_string()),
        )
    } else {
        (RequestBodyLength::Determined(0), None)
    };

    const HOP_BY_HOP_HEADERS: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "transfer-encoding",
        "upgrade",
        "te",
        "trailer",
    ];

    for (name, value) in &request.headers {
        let name_str = name.as_str();
        if name_str == "host"
            || name_str == "content-length"
            || HOP_BY_HOP_HEADERS.contains(&name_str)
            || connection_tokens.contains(name_str)
        {
            continue;
        }
        serialized.put(name_str.as_bytes());
        serialized.put(": ".as_bytes());
        serialized.put(value.as_bytes());
        serialized.put("\r\n".as_bytes());
    }

    serialized.put("host: ".as_bytes());
    serialized.put(target_host.as_str().as_bytes());
    serialized.put("\r\n".as_bytes());
    if let Some(header) = framing_header {
        serialized.put(header.as_bytes());
    }
    serialized.put("\r\n".as_bytes());

    Ok((serialized.freeze(), body_length))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_parts(version: http::Version, headers: &[(&str, &str)]) -> RequestHeaders {
        let mut builder = http::Request::builder()
            .method(http::Method::POST)
            .uri("http://example.com/path")
            .version(version);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    #[test]
    fn serialize_request_rejects_conflicting_framing() {
        let req = request_parts(
            http::Version::HTTP_11,
            &[("content-length", "5"), ("transfer-encoding", "chunked")],
        );
        assert!(serialize_request(&req).is_err());

        let req = request_parts(
            http::Version::HTTP_11,
            &[("content-length", "5"), ("content-length", "6")],
        );
        assert!(serialize_request(&req).is_err());

        let req = request_parts(
            http::Version::HTTP_11,
            &[("transfer-encoding", "gzip, chunked")],
        );
        assert!(serialize_request(&req).is_err());

        let req = request_parts(http::Version::HTTP_2, &[("transfer-encoding", "chunked")]);
        assert!(serialize_request(&req).is_err());
    }

    #[test]
    fn serialize_request_frames_body_without_content_length() {
        let req = request_parts(
            http::Version::HTTP_2,
            &[
                ("connection", "x-hop"),
                ("x-hop", "drop"),
                ("x-keep", "yes"),
            ],
        );
        let (bytes, body) = serialize_request(&req).unwrap();
        assert_eq!(body, RequestBodyLength::Chunked);
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with("POST /path HTTP/1.1\r\n"));
        assert!(text.contains("transfer-encoding: chunked\r\n"));
        assert!(text.contains("host: example.com\r\n"));
        assert!(text.contains("x-keep: yes\r\n"));
        assert!(!text.contains("connection:"));
        assert!(!text.contains("x-hop:"));
    }

    #[test]
    fn chunked_request_decoder_stops_at_terminator() {
        let mut decoder = ChunkedRequestDecoder::new();
        let mut out = VecDeque::new();
        decoder
            .feed(
                Bytes::from_static(b"5\r\nhello\r\n0\r\n\r\nGET /admin HTTP/1.1\r\n\r\n"),
                &mut out,
            )
            .unwrap();
        assert!(decoder.done);
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0][..], b"5\r\nhello\r\n");
    }

    #[test]
    fn chunked_request_decoder_rejects_bad_chunk_terminator() {
        let mut decoder = ChunkedRequestDecoder::new();
        let mut out = VecDeque::new();
        decoder
            .feed(Bytes::from_static(b"5\r\nhelloX"), &mut out)
            .unwrap();
        decoder
            .feed(Bytes::from_static(b"\r"), &mut out)
            .unwrap_err();
    }
}
