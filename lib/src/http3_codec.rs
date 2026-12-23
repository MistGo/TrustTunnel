use crate::http_codec::{HttpCodec, RequestHeaders, ResponseHeaders};
use crate::quic_multiplexer::{QuicSocket, QuicSocketEvent};
use crate::tls_demultiplexer::Protocol;
use crate::{datagram_pipe, http_codec, log_id, log_utils, net_utils, pipe};
use async_trait::async_trait;
use bytes::Bytes;
use std::collections::HashMap;
use std::io;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::mpsc;

pub(crate) struct Http3Codec {
    socket: Arc<QuicSocket>,
    streams: HashMap<u64, Stream>,
    /// Response headers whose delivery was blocked and that still have to be
    /// sent together with the FIN. Retried when the stream becomes writable.
    pending_closes: HashMap<u64, ResponseHeaders>,
    /// Receives messages from [`StreamSource.codec_tx`] and [`StreamSink.codec_tx`]
    stream_rx: mpsc::UnboundedReceiver<StreamMessage>,
    /// See [`StreamSource.codec_tx`] and [`StreamSink.codec_tx`]
    codec_tx: Arc<mpsc::UnboundedSender<StreamMessage>>,
    parent_id_chain: log_utils::IdChain<u64>,
}

enum StreamMessage {
    WaitingWritable(/* stream ID */ u64),
    Fin(/* stream ID */ u64),
    /// Response headers that could not be sent yet and must be delivered
    /// together with the final FIN once the stream has capacity.
    DeferredClose(/* stream ID */ u64, ResponseHeaders),
    /// The write side must be retired without a response: `RESET_STREAM`.
    Abort(/* stream ID */ u64),
    /// stream ID, shutdown direction (`None` means both directions)
    Shutdown(u64, Option<quiche::Shutdown>),
}

#[derive(Debug, PartialEq)]
enum ClosePlan {
    Finish,
    Deferred,
    Abort,
}

/// Decides how the write side of a stream may end.
///
/// A FIN is only legal after the response HEADERS reached the stream; ending
/// it earlier makes the peer treat the stream as a connection error. A bare
/// FIN is also not enough when the headers are still queued, so that case is
/// deferred until both can be sent together.
fn close_plan(headers_sent: bool, has_pending_response: bool) -> ClosePlan {
    if has_pending_response {
        ClosePlan::Deferred
    } else if headers_sent {
        ClosePlan::Finish
    } else {
        ClosePlan::Abort
    }
}

struct Stream {
    /// Sends messages to [`StreamSource.readable_event_rx`]
    readable_event_tx: mpsc::Sender<()>,
    /// Sends messages to [`StreamSink.writable_event_rx`]
    writable_event_tx: mpsc::Sender<()>,
    read_shutdown: bool,
    write_shutdown: bool,
}

struct DetachedStream {
    source: StreamSource,
    sink: StreamSink,
}

struct StreamSource {
    stream_id: u64,
    request: RequestHeaders,
    socket: Arc<QuicSocket>,
    /// Receives messages from [`Stream.readable_event_tx`]
    readable_event_rx: mpsc::Receiver<()>,
    /// Sends messages to [`Http3Codec.stream_rx`]
    codec_tx: Arc<mpsc::UnboundedSender<StreamMessage>>,
    id: log_utils::IdChain<u64>,
}

struct StreamSink {
    stream_id: u64,
    socket: Arc<QuicSocket>,
    /// Receives messages from [`Stream.writable_event_tx`]
    writable_event_rx: mpsc::Receiver<()>,
    /// Sends messages to [`Http3Codec.stream_rx`]
    codec_tx: Arc<mpsc::UnboundedSender<StreamMessage>>,
    /// Equals to [`net_utils::MIN_USABLE_QUIC_STREAM_CAPACITY`] by default.
    /// In some cases may be assigned to different values
    /// (see [`StreamSink::wait_writable()`]) to avoid busy loops.
    data_frame_overhead: usize,
    id: log_utils::IdChain<u64>,
    /// Unsent response headers stored when `send_response()` encounters
    /// `StreamBlocked`. Consumed on the first `wait_writable()` cycle.
    /// The second boolean parameter represents FIN.
    pending_response: Option<(ResponseHeaders, bool)>,
    request_method: http::Method,
    is_body_allowed: bool,
    /// The response headers (and possibly the FIN) reached the stream.
    headers_sent: bool,
    is_closed: bool,
}

impl Http3Codec {
    pub fn new(socket: QuicSocket, parent_id_chain: log_utils::IdChain<u64>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();

        Self {
            socket: Arc::new(socket),
            streams: HashMap::new(),
            pending_closes: HashMap::new(),
            stream_rx: rx,
            codec_tx: Arc::new(tx),
            parent_id_chain,
        }
    }

    fn on_stream_message(&mut self, message: StreamMessage) -> io::Result<()> {
        match message {
            StreamMessage::WaitingWritable(stream_id) => {
                self.socket.notify_stream_waiting_writable(stream_id);
                Ok(())
            }
            StreamMessage::Fin(stream_id) => self.on_stream_fin(stream_id),
            StreamMessage::DeferredClose(stream_id, headers) => {
                self.on_deferred_close(stream_id, headers)
            }
            StreamMessage::Abort(stream_id) => {
                self.on_stream_shutdown(stream_id, Some(quiche::Shutdown::Write))
            }
            StreamMessage::Shutdown(stream_id, direction) => {
                self.on_stream_shutdown(stream_id, direction)
            }
        }
    }

    fn on_stream_fin(&mut self, stream_id: u64) -> io::Result<()> {
        let remove = {
            let stream = self
                .streams
                .get_mut(&stream_id)
                .ok_or_else(|| io::Error::from(ErrorKind::NotFound))?;
            if stream.write_shutdown {
                return Ok(());
            }
            stream.write_shutdown = true;
            stream.read_shutdown
        };

        self.socket.finish_stream(stream_id);

        if remove {
            self.streams.remove(&stream_id);
            self.pending_closes.remove(&stream_id);
            self.socket.forget_stream(stream_id);
        }

        Ok(())
    }

    fn on_stream_shutdown(
        &mut self,
        stream_id: u64,
        direction: Option<quiche::Shutdown>,
    ) -> io::Result<()> {
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| io::Error::from(ErrorKind::NotFound))?;

        let (close_read, close_write) = match direction {
            Some(quiche::Shutdown::Read) => (true, false),
            Some(quiche::Shutdown::Write) => (false, true),
            None => (true, true),
        };

        if close_read && !stream.read_shutdown {
            self.socket
                .shutdown_stream(stream_id, quiche::Shutdown::Read);
            stream.read_shutdown = true;
        }
        if close_write && !stream.write_shutdown {
            self.socket
                .shutdown_stream(stream_id, quiche::Shutdown::Write);
            stream.write_shutdown = true;
        }

        if stream.read_shutdown && stream.write_shutdown {
            self.streams.remove(&stream_id);
            self.pending_closes.remove(&stream_id);
            self.socket.forget_stream(stream_id);
        }

        Ok(())
    }

    fn on_deferred_close(&mut self, stream_id: u64, headers: ResponseHeaders) -> io::Result<()> {
        if !self.streams.contains_key(&stream_id) {
            return Ok(());
        }

        match self.socket.send_response(stream_id, &headers, true) {
            Ok(()) => self.finish_deferred_close(stream_id),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                self.pending_closes.insert(stream_id, headers);
                self.socket.notify_stream_waiting_writable(stream_id);
                Ok(())
            }
            Err(e) => {
                log_id!(
                    debug,
                    self.parent_id_chain,
                    "Failed to send deferred response: id={}, error={}",
                    stream_id,
                    e
                );
                self.socket
                    .shutdown_stream(stream_id, quiche::Shutdown::Write);
                self.finish_deferred_close(stream_id)
            }
        }
    }

    fn finish_deferred_close(&mut self, stream_id: u64) -> io::Result<()> {
        let remove = match self.streams.get_mut(&stream_id) {
            None => return Ok(()),
            Some(stream) => {
                stream.write_shutdown = true;
                stream.read_shutdown
            }
        };
        if remove {
            self.streams.remove(&stream_id);
            self.pending_closes.remove(&stream_id);
            self.socket.forget_stream(stream_id);
        }
        Ok(())
    }

    fn on_socket_event(
        &mut self,
        event: QuicSocketEvent,
    ) -> io::Result<Option<Box<dyn http_codec::Stream>>> {
        match event {
            QuicSocketEvent::Request(stream_id, request) => {
                self.on_request(stream_id, *request).map(Some)
            }
            QuicSocketEvent::Readable(stream_id) => {
                self.on_stream_readable(stream_id).map(|_| None)
            }
            QuicSocketEvent::Writable(streams) => {
                self.notify_writable_streams(streams);
                Ok(None)
            }
            QuicSocketEvent::Close(stream_id) => {
                // Client finished sending request body; keep write side open for response.
                // A bare FIN yields h3 `Finished` without a `Data` event, so wake a parked
                // reader first: `StreamSource::read()` re-checks `stream_finished()` and
                // returns `Eof` instead of waiting for a readability that never comes.
                // The wake must happen before the shutdown, which may remove the stream.
                let _ = self.on_stream_readable(stream_id);
                let _ = self.on_stream_shutdown(stream_id, Some(quiche::Shutdown::Read));
                Ok(None)
            }
        }
    }

    fn on_request(
        &mut self,
        stream_id: u64,
        request: RequestHeaders,
    ) -> io::Result<Box<dyn http_codec::Stream>> {
        let (readable_tx, readable_rx) = mpsc::channel(1);
        let (writable_tx, writable_rx) = mpsc::channel(1);
        let request_method = request.method.clone();

        let id = self.parent_id_chain.extended(log_utils::IdItem::new(
            log_utils::CONNECTION_ID_FMT,
            stream_id,
        ));

        self.streams.insert(
            stream_id,
            Stream {
                readable_event_tx: readable_tx,
                writable_event_tx: writable_tx,
                read_shutdown: false,
                write_shutdown: false,
            },
        );

        Ok(Box::new(DetachedStream {
            source: StreamSource {
                stream_id,
                request,
                socket: self.socket.clone(),
                readable_event_rx: readable_rx,
                codec_tx: self.codec_tx.clone(),
                id: id.clone(),
            },
            sink: StreamSink {
                stream_id,
                socket: self.socket.clone(),
                writable_event_rx: writable_rx,
                codec_tx: self.codec_tx.clone(),
                data_frame_overhead: net_utils::MIN_USABLE_QUIC_STREAM_CAPACITY,
                id,
                pending_response: None,
                request_method,
                is_body_allowed: false,
                headers_sent: false,
                is_closed: false,
            },
        }))
    }

    fn on_stream_readable(&mut self, stream_id: u64) -> io::Result<()> {
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| io::Error::from(ErrorKind::NotFound))?;

        match stream.readable_event_tx.try_send(()) {
            // `Full` is not considered as an error in this case, as the stream does not need
            // multiple `readable` messages in the queue
            Ok(_) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(e) => Err(io::Error::other(format!(
                "Failed to send stream readable event: {}",
                e
            ))),
        }
    }

    fn notify_writable_streams(&mut self, streams: Vec<u64>) {
        for stream_id in streams {
            if let Some(headers) = self.pending_closes.remove(&stream_id) {
                if let Err(e) = self.on_deferred_close(stream_id, headers) {
                    log_id!(
                        debug,
                        self.parent_id_chain,
                        "Failed to retry deferred response: stream id={} error={}",
                        stream_id,
                        e
                    );
                }
                continue;
            }

            let r = match self
                .streams
                .get(&stream_id)
                .ok_or_else(|| io::Error::from(ErrorKind::NotFound))
                .and_then(|s| Ok((self.socket.stream_capacity(stream_id)?, s)))
            {
                // Guard against capacity race between listen() and notification delivery.
                Ok((cap, _)) if cap < net_utils::MIN_USABLE_QUIC_STREAM_CAPACITY => {
                    self.socket.notify_stream_waiting_writable(stream_id);
                    Ok(())
                }
                Ok((_, stream)) => {
                    match stream.writable_event_tx.try_send(()) {
                        // `Full` is not considered as an error in this case, as the stream does not need
                        // multiple `writable` messages in the queue
                        Ok(_) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
                        Err(e) => Err(io::Error::other(e)),
                    }
                }
                Err(e) => Err(e),
            };

            if let Err(e) = r {
                log_id!(
                    debug,
                    self.parent_id_chain,
                    "Failed to send stream writable event: stream id={} error={}",
                    stream_id,
                    e
                );
            }
        }
    }
}

#[async_trait]
impl HttpCodec for Http3Codec {
    async fn listen(&mut self) -> io::Result<Option<Box<dyn http_codec::Stream>>> {
        enum FiredEvent {
            Stream(StreamMessage),
            Socket(QuicSocketEvent),
        }

        loop {
            let event = {
                let wait_socket_event = self.socket.listen();
                tokio::pin!(wait_socket_event);

                let has_streams = !self.streams.is_empty();
                let wait_stream_message = self.stream_rx.recv();
                tokio::pin!(wait_stream_message);

                tokio::select! {
                    r = wait_socket_event => match r {
                        Ok(event) => Some(FiredEvent::Socket(event)),
                        Err(e) => return Err(e),
                    },
                    message = wait_stream_message, if has_streams => match message {
                        Some(message) => Some(FiredEvent::Stream(message)),
                        None => return Err(io::Error::other(
                            "Inconsistent state: All stream event senders are closed"
                        )),
                    },
                }
            };

            match event {
                None => (),
                Some(FiredEvent::Stream(message)) => {
                    let stream_id = message.stream_id();
                    if let Err(e) = self.on_stream_message(message) {
                        log_id!(
                            debug,
                            self.parent_id_chain,
                            "Failed to process stream message: id={}, error={}",
                            stream_id,
                            e
                        );
                        let _ = self.on_stream_shutdown(stream_id, None);
                    }
                }
                Some(FiredEvent::Socket(event)) => match self.on_socket_event(event)? {
                    None => (),
                    Some(stream) => return Ok(Some(stream)),
                },
            }
        }
    }

    async fn graceful_shutdown(&mut self) -> io::Result<()> {
        self.socket.graceful_shutdown()
    }

    fn protocol(&self) -> Protocol {
        Protocol::Http3
    }
}

impl StreamMessage {
    fn stream_id(&self) -> u64 {
        match self {
            StreamMessage::WaitingWritable(stream_id) => *stream_id,
            StreamMessage::Fin(stream_id) => *stream_id,
            StreamMessage::DeferredClose(stream_id, _) => *stream_id,
            StreamMessage::Abort(stream_id) => *stream_id,
            StreamMessage::Shutdown(stream_id, _) => *stream_id,
        }
    }
}

impl http_codec::Stream for DetachedStream {
    fn id(&self) -> log_utils::IdChain<u64> {
        self.source.id.clone()
    }

    fn request(&self) -> &dyn http_codec::PendingRequest {
        &self.source
    }

    fn split(
        self: Box<Self>,
    ) -> (
        Box<dyn http_codec::PendingRequest>,
        Box<dyn http_codec::PendingRespond>,
    ) {
        (Box::new(self.source), Box::new(self.sink))
    }
}

impl http_codec::PendingRequest for StreamSource {
    fn id(&self) -> log_utils::IdChain<u64> {
        self.id.clone()
    }

    fn request(&self) -> &RequestHeaders {
        &self.request
    }

    fn client_address(&self) -> io::Result<IpAddr> {
        self.socket.peer_addr().map(|x| x.ip())
    }

    fn finalize(self: Box<Self>) -> Box<dyn pipe::Source> {
        self
    }
}

#[async_trait]
impl pipe::Source for StreamSource {
    fn id(&self) -> log_utils::IdChain<u64> {
        self.id.clone()
    }

    async fn read(&mut self) -> io::Result<pipe::Data> {
        loop {
            match self.socket.read(self.stream_id)? {
                Some(chunk) => return Ok(pipe::Data::Chunk(chunk)),
                None => {
                    if self.socket.stream_finished(self.stream_id) {
                        return Ok(pipe::Data::Eof);
                    } else {
                        match self.readable_event_rx.recv().await {
                            None => return Err(io::Error::from(ErrorKind::UnexpectedEof)),
                            Some(_) => continue,
                        }
                    }
                }
            }
        }
    }

    fn consume(&mut self, _size: usize) -> io::Result<()> {
        // do nothing as it is consumed by reading from the HTTP3 connection
        Ok(())
    }
}

impl Drop for StreamSource {
    fn drop(&mut self) {
        match self.codec_tx.send(StreamMessage::Shutdown(
            self.stream_id,
            Some(quiche::Shutdown::Read),
        )) {
            Ok(_) => (),
            Err(e) => log_id!(debug, self.id, "Failed to notify of read shutdown: {}", e),
        }
    }
}

impl StreamSink {
    fn close_message(&self) -> Option<StreamMessage> {
        match close_plan(self.headers_sent, self.pending_response.is_some()) {
            ClosePlan::Finish => Some(StreamMessage::Fin(self.stream_id)),
            ClosePlan::Deferred => self
                .pending_response
                .as_ref()
                .map(|(headers, _)| StreamMessage::DeferredClose(self.stream_id, headers.clone())),
            ClosePlan::Abort => Some(StreamMessage::Abort(self.stream_id)),
        }
    }

    fn try_send_pending_response(&mut self) -> io::Result<()> {
        let Some((response, fin)) = self.pending_response.take() else {
            return Ok(());
        };

        match self.socket.send_response(self.stream_id, &response, fin) {
            Ok(()) => {
                self.headers_sent = true;

                if fin {
                    self.is_closed = true;
                    // Both sides are done: the response ended in the HEADERS frame,
                    // so the QUIC write side is already finished. Closing the stream
                    // as a whole also removes it from `Http3Codec.streams`; waiting
                    // for a separate `Fin` message would leak the entry because
                    // `StreamSink` is already marked closed and never sends one.
                    self.codec_tx
                        .send(StreamMessage::Shutdown(self.stream_id, None))
                        .map_err(|e| {
                            io::Error::other(format!("Failed to send stream shutdown: {}", e))
                        })?;
                }

                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                self.pending_response = Some((response, fin));
                log_id!(
                    debug,
                    self.id,
                    "Response headers deferred due to StreamBlocked"
                );
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    async fn wait_writable_event(&mut self) -> io::Result<()> {
        self.codec_tx
            .send(StreamMessage::WaitingWritable(self.stream_id))
            .map_err(|_| io::Error::from(ErrorKind::UnexpectedEof))?;
        match self.writable_event_rx.recv().await {
            None => Err(io::Error::from(ErrorKind::UnexpectedEof)),
            Some(_) => Ok(()),
        }
    }

    async fn wait_body_capacity(&mut self) -> io::Result<()> {
        loop {
            if self.pending_response.is_some() {
                self.try_send_pending_response()?;
                if self.pending_response.is_some() {
                    self.wait_writable_event().await?;
                    continue;
                }
            }

            match self.socket.stream_capacity(self.stream_id) {
                Ok(n) if n > self.data_frame_overhead => return Ok(()),
                Ok(_) => self.wait_writable_event().await?,
                Err(e) => return Err(io::Error::other(e.to_string())),
            }
        }
    }
}

impl http_codec::PendingRespond for StreamSink {
    fn id(&self) -> log_utils::IdChain<u64> {
        self.id.clone()
    }

    fn send_response(
        mut self: Box<Self>,
        response: ResponseHeaders,
        eof: bool,
    ) -> io::Result<Box<dyn http_codec::RespondedStreamSink>> {
        log_id!(
            debug,
            self.id,
            "Sending response: {:?} (eof={})",
            response,
            eof
        );

        self.is_body_allowed =
            !http_codec::response_has_no_body(&self.request_method, Some(response.status.as_u16()));

        // A response without a body ends on its HEADERS frame; for HEAD/204/304
        // this is the only legal close, so the FIN is attached right there.
        let fin = eof || !self.is_body_allowed;
        self.pending_response = Some((response, fin));
        self.try_send_pending_response()?;

        Ok(self)
    }
}

impl http_codec::RespondedStreamSink for StreamSink {
    fn into_pipe_sink(self: Box<Self>) -> Box<dyn pipe::Sink> {
        self
    }

    fn into_datagram_sink(self: Box<Self>) -> Box<dyn http_codec::DroppingSink> {
        self
    }
}

#[async_trait]
impl pipe::Sink for StreamSink {
    fn id(&self) -> log_utils::IdChain<u64> {
        self.id.clone()
    }

    fn write(&mut self, data: Bytes) -> io::Result<Bytes> {
        // Temporary: the FIN is queued asynchronously, so reject writes after eof.
        // See `pending_fin_streams` in quic_multiplexer.rs.
        if self.is_closed {
            return Err(io::Error::from(ErrorKind::BrokenPipe));
        }

        if self.pending_response.is_some() {
            self.try_send_pending_response()?;
            if self.pending_response.is_some() {
                log_id!(
                    debug,
                    self.id,
                    "Body write deferred: response headers not yet sent"
                );
                return Ok(data);
            }
        }

        let orig_len = data.len();
        let data = self.socket.write(self.stream_id, data)?;

        self.data_frame_overhead = if data.len() == orig_len {
            // Quiche does not shrink the chunk according to stream capacity. Instead, it
            // checks the capacity against `overhead(data.len())` and may return
            // [`quiche::h3::Error::Done`]. As the next `stream_capacity()` call may return
            // a value between `net_utils::quic_data_frame_overhead(1)` and
            // `net_utils::quic_data_frame_overhead(orig_len)` this workaround helps us
            // not fall in a busy loop.
            net_utils::http3_data_frame_overhead(orig_len)
        } else {
            net_utils::http3_data_frame_overhead(1)
        };
        Ok(data)
    }

    fn eof(&mut self) -> io::Result<()> {
        if self.is_closed {
            return Ok(());
        }
        self.is_closed = true;
        if let Some(message) = self.close_message() {
            self.codec_tx
                .send(message)
                .map_err(|_| io::Error::from(ErrorKind::UnexpectedEof))?;
        }
        Ok(())
    }

    async fn wait_writable(&mut self) -> io::Result<()> {
        self.wait_body_capacity().await
    }

    async fn flush(&mut self) -> io::Result<()> {
        while self.pending_response.is_some() {
            self.codec_tx
                .send(StreamMessage::WaitingWritable(self.stream_id))
                .map_err(|_| io::Error::from(ErrorKind::UnexpectedEof))?;
            match self.writable_event_rx.recv().await {
                None => return Err(io::Error::from(ErrorKind::UnexpectedEof)),
                Some(_) => self.try_send_pending_response()?,
            }
        }
        Ok(())
    }
}

impl http_codec::DroppingSink for StreamSink {
    fn write(&mut self, data: Bytes) -> io::Result<datagram_pipe::SendStatus> {
        if self.pending_response.is_some() {
            self.try_send_pending_response()?;
            if self.pending_response.is_some() {
                // Never send DATA before the response HEADERS were accepted.
                return Ok(datagram_pipe::SendStatus::Dropped);
            }
        }

        match self.socket.stream_capacity(self.stream_id) {
            Ok(n) if n >= net_utils::http3_data_frame_overhead(data.len()) + data.len() => (),
            Ok(_) => return Ok(datagram_pipe::SendStatus::Dropped),
            Err(e) => return Err(io::Error::other(e.to_string())),
        }

        let unsent = self.socket.write(self.stream_id, data)?;
        if unsent.is_empty() {
            Ok(datagram_pipe::SendStatus::Sent)
        } else {
            Ok(datagram_pipe::SendStatus::Dropped)
        }
    }
}

impl Drop for StreamSink {
    fn drop(&mut self) {
        if self.is_closed {
            return;
        }

        if let Some(message) = self.close_message() {
            if let Err(e) = self.codec_tx.send(message) {
                log_id!(debug, self.id, "Failed to notify of write shutdown: {}", e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_plan_finishes_after_headers() {
        assert_eq!(close_plan(true, false), ClosePlan::Finish);
    }

    #[test]
    fn close_plan_defers_pending_headers() {
        assert_eq!(close_plan(false, true), ClosePlan::Deferred);
        // Headers are pending, so the response was not sent yet even if the
        // body flag was already cleared.
        assert_eq!(close_plan(true, true), ClosePlan::Deferred);
    }

    #[test]
    fn close_plan_aborts_before_headers() {
        assert_eq!(close_plan(false, false), ClosePlan::Abort);
    }
}
