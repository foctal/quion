use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use quion_proto::{VarInt, streams::StreamId};

use crate::{
    connection::StreamContext,
    error::{ConnectionError, WriteError},
};

/// Lower values receive scheduling preference over higher values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StreamPriority(pub u16);

/// Send half of a QUIC stream. Dropping it queues FIN after buffered data.
#[derive(Debug, Default)]
pub struct SendStream {
    context: Arc<StreamContext>,
    stream_id: Option<StreamId>,
    buffer: Vec<u8>,
    finished: bool,
    priority: StreamPriority,
}

impl Drop for SendStream {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.finish();
        }
        if let Some(id) = self.stream_id {
            if let Some(state) = &self.context.write_state {
                state.lock().wake_writer(id);
            }
            if let Some(state) = &self.context.stop_state {
                state.lock().remove_handle(id);
            }
        }
    }
}

impl SendStream {
    pub(crate) fn new(context: Arc<StreamContext>, stream_id: StreamId) -> Self {
        Self {
            context,
            stream_id: Some(stream_id),
            buffer: Vec::new(),
            finished: false,
            priority: StreamPriority::default(),
        }
    }

    /// Writes as many bytes as current flow-control and buffer credit allows.
    pub fn write<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> impl Future<Output = Result<usize, WriteError>> + 'a {
        Write {
            stream: self,
            buf,
            written: false,
        }
    }

    /// Returns the QUIC stream identifier.
    pub const fn id(&self) -> Option<StreamId> {
        self.stream_id
    }

    /// Writes the complete buffer, waiting for credit when necessary.
    pub fn write_all<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> impl Future<Output = Result<(), WriteError>> + 'a {
        WriteAll {
            stream: self,
            buf,
            offset: 0,
        }
    }

    /// Queues FIN after all buffered stream data.
    pub fn finish(&mut self) -> Result<(), WriteError> {
        if let (Some(mut proto), Some(stream_id)) = (self.writable_protocol()?, self.stream_id) {
            // FIN only marks the final offset. It retains no new payload.
            let scheduled = proto
                .finish_stream_and_schedule(stream_id)
                .map_err(map_write_error)?;
            let events = proto.drain_qlog_events();
            drop(proto);
            self.context.qlog.publish(events);
            if scheduled {
                self.context.notify_runtime_activity();
            }
        }
        self.finished = true;
        Ok(())
    }

    /// Resets the stream with an application error code.
    pub fn reset(&mut self, _error_code: VarInt) -> Result<(), WriteError> {
        if let (Some(mut proto), Some(stream_id)) = (self.writable_protocol()?, self.stream_id) {
            proto
                .reset_stream(stream_id, _error_code)
                .map_err(map_write_error)?;
            self.context
                .protocol_memory
                .reconcile(proto.memory_stats().payload_bytes());
            let events = proto.drain_qlog_events();
            drop(proto);
            self.context.qlog.publish(events);
            self.context.notify_runtime_activity();
        }
        self.finished = true;
        Ok(())
    }

    /// Resets the stream while guaranteeing delivery through `reliable_size`.
    ///
    /// The reliable size is an absolute byte offset and cannot exceed the
    /// amount written before this call. The extension must have been enabled
    /// locally and negotiated by the peer.
    pub fn reset_at(
        &mut self,
        error_code: VarInt,
        reliable_size: VarInt,
    ) -> Result<(), WriteError> {
        if let (Some(mut proto), Some(stream_id)) = (self.writable_protocol()?, self.stream_id) {
            if !proto.reset_stream_at_enabled() {
                return Err(WriteError::ResetStreamAtUnsupported);
            }
            proto
                .reset_stream_at(stream_id, error_code, reliable_size)
                .map_err(map_write_error)?;
            self.context
                .protocol_memory
                .reconcile(proto.memory_stats().payload_bytes());
            let events = proto.drain_qlog_events();
            drop(proto);
            self.context.qlog.publish(events);
            self.context.notify_runtime_activity();
        }
        self.finished = true;
        Ok(())
    }

    /// Waits until the peer requests that this stream stop sending.
    pub fn stopped(&mut self) -> impl Future<Output = Result<Option<VarInt>, WriteError>> + '_ {
        Stopped { stream: self }
    }

    /// Sets strict stream scheduling priority. Lower values are sent first;
    /// equal-priority streams are served round-robin. A continuously writable
    /// higher-priority stream can delay lower-priority streams.
    pub fn set_priority(&mut self, priority: StreamPriority) {
        self.priority = priority;
        if let (Some(proto), Some(stream_id)) = (&self.context.proto, self.stream_id) {
            let mut proto = proto.lock();
            proto.set_stream_priority(stream_id, priority.0);
            let events = proto.drain_qlog_events();
            drop(proto);
            self.context.qlog.publish(events);
            self.context.notify_runtime_activity();
        }
    }

    fn try_queue_data(
        &mut self,
        buf: &[u8],
        cx: &mut Context<'_>,
    ) -> Poll<Result<usize, WriteError>> {
        let protocol = self.writable_protocol()?;
        if self.finished {
            return Poll::Ready(Err(map_write_error(quion_proto::CodecError::Transport(
                quion_proto::transport_error::TransportErrorCode::StreamStateError,
            ))));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some((mut proto, stream_id)) = protocol.zip(self.stream_id) else {
            self.buffer.extend_from_slice(buf);
            return Poll::Ready(Ok(buf.len()));
        };
        let available =
            usize::try_from(proto.available_send_credit(stream_id)).unwrap_or(usize::MAX);
        if available == 0 {
            drop(proto);
            if let Some(write_state) = &self.context.write_state {
                write_state.lock().register_writer(stream_id, cx.waker());
                // Flow-control updates run on the connection driver and
                // can arrive after the credit check but before the waker
                // is registered. Recheck after registration so that
                // transition cannot strand a blocked writer.
                let credit_available = self
                    .context
                    .proto
                    .as_ref()
                    .is_some_and(|proto| proto.lock().available_send_credit(stream_id) != 0);
                if credit_available {
                    let writer = write_state.lock().wake_writer(stream_id);
                    if let Some(waker) = writer {
                        waker.wake();
                    }
                }
            }
            if let Err(error) = self.check_stopped_or_closed() {
                return Poll::Ready(Err(error));
            }
            return Poll::Pending;
        }
        let to_queue = available.min(buf.len());
        let Some(memory_growth) = self.context.protocol_memory.try_reserve_growth(to_queue) else {
            return Poll::Ready(Err(WriteError::EndpointMemoryLimitReached));
        };
        proto
            .queue_stream_data(stream_id, &buf[..to_queue])
            .map_err(map_write_error)?;
        if !memory_growth.commit(proto.memory_stats().payload_bytes()) {
            return Poll::Ready(Err(WriteError::EndpointMemoryLimitReached));
        }
        let events = proto.drain_qlog_events();
        drop(proto);
        self.context.qlog.publish(events);
        self.context.notify_runtime_activity();
        Poll::Ready(Ok(to_queue))
    }

    fn check_stopped_or_closed(&self) -> Result<(), WriteError> {
        self.writable_protocol().map(drop)
    }

    // Check STOP_SENDING and mutate the send buffer under one protocol lock.
    fn writable_protocol(
        &self,
    ) -> Result<Option<parking_lot::MutexGuard<'_, quion_proto::connection::Connection>>, WriteError>
    {
        if let (Some(stop_state), Some(stream_id)) = (&self.context.stop_state, self.stream_id)
            && let Some(error_code) = stop_state.lock().stopped_reason(stream_id)
        {
            return Err(WriteError::Stopped(error_code));
        }
        let closed = self
            .context
            .closed_state
            .as_ref()
            .and_then(|state| state.error.get().cloned());
        let protocol = self.context.proto.as_ref().map(|p| p.lock());
        if let (Some(proto), Some(id)) = (&protocol, self.stream_id)
            && let Some(code) = proto.stopped_stream_error(id)
        {
            return Err(WriteError::Stopped(code));
        }
        if let Some(error) = closed {
            return Err(WriteError::ConnectionLost(error));
        }
        Ok(protocol)
    }
}

#[cfg(feature = "runtime-tokio")]
impl tokio::io::AsyncWrite for SendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.try_queue_data(buf, cx) {
            Poll::Ready(Ok(written)) => Poll::Ready(Ok(written)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(std::io::Error::other(error))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(self.finish().map_err(std::io::Error::other))
    }
}

struct Write<'a> {
    stream: &'a mut SendStream,
    buf: &'a [u8],
    written: bool,
}

impl Future for Write<'_> {
    type Output = Result<usize, WriteError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        if this.written {
            return Poll::Ready(Ok(0));
        }
        let buf = this.buf;
        match this.stream.try_queue_data(buf, cx) {
            Poll::Ready(Ok(written)) => {
                this.written = true;
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

struct WriteAll<'a> {
    stream: &'a mut SendStream,
    buf: &'a [u8],
    offset: usize,
}

impl Future for WriteAll<'_> {
    type Output = Result<(), WriteError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        while self.offset < self.buf.len() {
            // Release the protocol lock between large copies. The driver can
            // transmit earlier chunks while write_all queues the remainder.
            const WRITE_BATCH: usize = 256 * 1024;
            let remaining = &self.buf[self.offset..];
            let chunk = &remaining[..remaining.len().min(WRITE_BATCH)];
            match self.stream.try_queue_data(chunk, cx) {
                Poll::Ready(Ok(written)) => {
                    self.offset += written;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

struct Stopped<'a> {
    stream: &'a mut SendStream,
}

impl Future for Stopped<'_> {
    type Output = Result<Option<VarInt>, WriteError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Err(error) = this.stream.check_stopped_or_closed() {
            return Poll::Ready(match error {
                WriteError::Stopped(code) => Ok(Some(code)),
                other => Err(other),
            });
        }
        if let (Some(stop_state), Some(stream_id)) =
            (&this.stream.context.stop_state, this.stream.stream_id)
        {
            let mut stop_state = stop_state.lock();
            if let Some(error_code) = stop_state.stopped_reason(stream_id) {
                return Poll::Ready(Ok(Some(error_code)));
            }
            stop_state.register_waiter(stream_id, cx.waker());
            drop(stop_state);
            if this
                .stream
                .context
                .proto
                .as_ref()
                .is_some_and(|proto| proto.lock().is_send_stream_finished(stream_id))
            {
                this.stream
                    .context
                    .stop_state
                    .as_ref()
                    .expect("stop state was present")
                    .lock()
                    .remove_waiter(stream_id);
                return Poll::Ready(Ok(None));
            }
        }
        if let Some(closed_state) = &this.stream.context.closed_state
            && let Some(error) = closed_state.error.get().cloned()
        {
            return Poll::Ready(Err(WriteError::ConnectionLost(error)));
        }
        Poll::Pending
    }
}

fn map_write_error(error: quion_proto::CodecError) -> WriteError {
    match error {
        quion_proto::CodecError::BufferLimitExceeded => WriteError::BufferTooLarge,
        error => {
            WriteError::ConnectionLost(ConnectionError::TransportError(error.transport_code()))
        }
    }
}

impl Default for StreamPriority {
    fn default() -> Self {
        Self(128)
    }
}
