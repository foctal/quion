use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use quion_proto::{VarInt, streams::StreamId};
use smallvec::SmallVec;

use crate::{connection::StreamContext, error::ReadError};

/// Owned chunk returned by unordered or chunked stream reads.
pub type Chunk = quion_proto::streams::Chunk;

/// Receive half of a QUIC stream. Dropping it requests STOP_SENDING with code zero.
#[derive(Debug, Default)]
pub struct RecvStream {
    context: Arc<StreamContext>,
    stream_id: Option<StreamId>,
    buffer: Vec<u8>,
    offset: usize,
    read_mode: ReadMode,
    retired: bool,
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        // A dropped receive half abandons unread data with application code zero.
        if !self.retired {
            let _ = self.stop(VarInt::ZERO);
        }
        let Some(stream_id) = self.stream_id else {
            return;
        };
        if let Some(stream_wakers) = &self.context.stream_wakers {
            stream_wakers.lock().remove_reader(stream_id);
        }
        if let Some(stream_reset_state) = &self.context.stream_reset_state {
            stream_reset_state.lock().remove_handle(stream_id);
        }
    }
}

impl RecvStream {
    pub(crate) fn new(context: Arc<StreamContext>, stream_id: StreamId) -> Self {
        Self {
            context,
            stream_id: Some(stream_id),
            buffer: Vec::new(),
            offset: 0,
            read_mode: ReadMode::Unknown,
            retired: false,
        }
    }

    /// Reads available ordered bytes, waiting when necessary.
    pub fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<Option<usize>, ReadError>> + 'a {
        Read { stream: self, buf }
    }

    /// Returns the QUIC stream identifier.
    pub const fn id(&self) -> Option<StreamId> {
        self.stream_id
    }

    /// Returns the stream's final size once FIN or a reset has been received.
    ///
    /// Includes bytes discarded by a reset and any application protocol prefix.
    /// The value is retained for this handle after reads or `stop`, allowing
    /// applications to account for discarded bytes. `None` means the
    /// peer has not supplied a final size yet. This does not consume data or
    /// imply that the reliable prefix has been delivered.
    pub fn final_size(&self) -> Option<u64> {
        let (Some(proto), Some(id), Some(state)) = (
            &self.context.proto,
            self.stream_id,
            &self.context.stream_reset_state,
        ) else {
            return None;
        };
        let proto = proto.lock();
        let mut state = state.lock();
        if let Some(size) = proto.recv_stream_final_size(id) {
            state.set_final_size(id, size);
        }
        state.final_size(id)
    }

    /// Waits until the peer supplies the final size, without consuming data.
    ///
    /// This also works after `stop`, when an application needs to account for bytes
    /// discarded by cancellation. Returns a connection error if the connection
    /// closes before the peer supplies the size.
    pub fn received_final_size(&mut self) -> impl Future<Output = Result<u64, ReadError>> + '_ {
        ReceivedFinalSize { stream: self }
    }

    /// Reads exactly enough bytes to fill `buf`.
    pub fn read_exact<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<(), ReadError>> + 'a {
        ReadExact {
            stream: self,
            buf,
            filled: 0,
        }
    }

    /// Reads until FIN while enforcing `max_size`.
    pub fn read_to_end(
        &mut self,
        max_size: usize,
    ) -> impl Future<Output = Result<Vec<u8>, ReadError>> + '_ {
        ReadToEnd {
            stream: self,
            max_size,
            out: Vec::new(),
        }
    }

    /// Waits for a peer reset or graceful stream completion.
    ///
    /// For RESET_STREAM_AT, the reset is not returned until the application
    /// has read the complete reliable prefix.
    pub fn received_reset(
        &mut self,
    ) -> impl Future<Output = Result<Option<VarInt>, ReadError>> + '_ {
        ReceivedReset { stream: self }
    }

    /// Reads one ordered or unordered stream chunk.
    pub fn read_chunk(
        &mut self,
        max_size: usize,
        ordered: bool,
    ) -> impl Future<Output = Result<Option<Chunk>, ReadError>> + '_ {
        ReadChunk {
            stream: self,
            max_size,
            ordered,
        }
    }

    /// Requests that the peer stop sending this stream.
    pub fn stop(&mut self, error_code: VarInt) -> Result<(), ReadError> {
        self.check_closed()?;
        if let (Some(proto), Some(stream_id)) = (&self.context.proto, self.stream_id) {
            let mut proto = proto.lock();
            // Retired streams have no unread bytes or credit to release.
            // Suppress the otherwise redundant wake of the UDP driver.
            if proto.is_recv_stream_closed(stream_id) {
                return Ok(());
            }
            if let Some(size) = proto.recv_stream_final_size(stream_id)
                && let Some(state) = &self.context.stream_reset_state
            {
                state.lock().set_final_size(stream_id, size);
            }
            proto
                .stop_recv_stream(stream_id, error_code)
                .map_err(map_read_error)?;
            self.context
                .protocol_memory
                .reconcile(proto.memory_stats().payload_bytes());
            let events = proto.drain_qlog_events();
            drop(proto);
            self.context.qlog.publish(events);
            self.context.notify_runtime_activity();
        }
        Ok(())
    }

    fn poll_read_chunk(
        &mut self,
        cx: &mut Context<'_>,
        max_size: usize,
        ordered: bool,
    ) -> Poll<Result<Option<Chunk>, ReadError>> {
        match self.poll_read_chunks(cx, max_size, ordered, 1) {
            Poll::Ready(Ok(mut chunks)) => Poll::Ready(Ok(chunks.pop())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_read_chunks(
        &mut self,
        cx: &mut Context<'_>,
        max_size: usize,
        ordered: bool,
        max_chunks: usize,
    ) -> Poll<Result<SmallVec<[Chunk; 8]>, ReadError>> {
        if let Err(error) = self.ensure_read_mode(ordered) {
            return Poll::Ready(Err(error));
        }
        if let (
            Some(proto),
            Some(stream_id),
            Some(closed_state),
            Some(stream_wakers),
            Some(stream_reset_state),
        ) = (
            &self.context.proto,
            self.stream_id,
            &self.context.closed_state,
            &self.context.stream_wakers,
            &self.context.stream_reset_state,
        ) {
            if let Some(error) = closed_state.error.get().cloned() {
                return Poll::Ready(Err(ReadError::ConnectionLost(error)));
            }

            let mut proto = proto.lock();
            if let Some(size) = proto.recv_stream_final_size(stream_id) {
                stream_reset_state.lock().set_final_size(stream_id, size);
            }
            let mut chunks = SmallVec::<[Chunk; 8]>::new();
            let mut remaining = max_size;
            while chunks.len() < max_chunks {
                let Some(chunk) = proto.read_recv_stream(stream_id, remaining, ordered) else {
                    break;
                };
                let len = chunk.bytes.len();
                let fin = chunk.fin;
                chunks.push(chunk);
                remaining = remaining.saturating_sub(len);
                if fin || len == 0 || remaining == 0 {
                    break;
                }
            }
            if !chunks.is_empty() {
                if chunks.last().is_some_and(|chunk| chunk.fin) {
                    self.retired = proto.is_recv_stream_closed(stream_id);
                }
                // Read-driven credit updates must wake the driver, but a read
                // below the credit threshold creates no wire work. Check while
                // holding the protocol lock so a queued update cannot be missed.
                let needs_transmit = proto.has_pending_transmit();
                self.context
                    .protocol_memory
                    .reconcile(proto.memory_stats().payload_bytes());
                let events = proto.drain_qlog_events();
                drop(proto);
                self.context.qlog.publish(events);
                if needs_transmit {
                    self.context.notify_runtime_activity();
                }
                return Poll::Ready(Ok(chunks));
            }
            if let Some(error_code) = proto
                .recv_stream_reset_error(stream_id)
                .or_else(|| stream_reset_state.lock().reset_reason(stream_id))
            {
                return Poll::Ready(Err(ReadError::Reset(error_code)));
            }
            let finished = proto.is_recv_stream_finished(stream_id);
            if !finished {
                stream_wakers.lock().register_reader(stream_id, cx.waker());
            }
            let events = proto.drain_qlog_events();
            drop(proto);
            self.context.qlog.publish(events);
            if finished {
                return Poll::Ready(Ok(chunks));
            }
            self.check_closed()?;
            return Poll::Pending;
        }

        if let Err(error) = self.check_closed() {
            return Poll::Ready(Err(error));
        }
        if self.offset >= self.buffer.len() {
            return Poll::Ready(Ok(SmallVec::new()));
        }
        let len = max_size.min(self.buffer.len() - self.offset);
        let offset = self.offset as u64;
        let bytes = self.buffer[self.offset..self.offset + len].to_vec();
        self.offset += len;
        let mut chunks = SmallVec::new();
        chunks.push(Chunk {
            offset,
            bytes: bytes.into(),
            fin: self.offset == self.buffer.len(),
        });
        Poll::Ready(Ok(chunks))
    }

    fn check_closed(&self) -> Result<(), ReadError> {
        if let Some(closed_state) = &self.context.closed_state
            && let Some(error) = closed_state.error.get().cloned()
        {
            return Err(ReadError::ConnectionLost(error));
        }
        Ok(())
    }

    fn ensure_read_mode(&mut self, ordered: bool) -> Result<(), ReadError> {
        let requested = if ordered {
            ReadMode::Ordered
        } else {
            ReadMode::Unordered
        };
        match (self.read_mode, requested) {
            (ReadMode::Unknown, requested) => {
                self.read_mode = requested;
                Ok(())
            }
            (current, requested) if current == requested => Ok(()),
            _ => Err(ReadError::IllegalOrderedState),
        }
    }

    fn has_buffered_data(&self) -> bool {
        let (Some(proto), Some(stream_id)) = (&self.context.proto, self.stream_id) else {
            return self.offset < self.buffer.len();
        };
        proto.lock().recv_stream_has_buffered_data(stream_id)
    }
}

#[cfg(feature = "runtime-tokio")]
impl tokio::io::AsyncRead for RecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match self.poll_read_chunk(cx, buf.remaining(), true) {
            Poll::Ready(Ok(Some(chunk))) => {
                buf.put_slice(&chunk.bytes);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(std::io::Error::other(error))),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ReadMode {
    #[default]
    Unknown,
    Ordered,
    Unordered,
}

fn map_read_error(error: quion_proto::CodecError) -> ReadError {
    ReadError::ConnectionLost(crate::ConnectionError::TransportError(
        error.transport_code(),
    ))
}

struct Read<'a> {
    stream: &'a mut RecvStream,
    buf: &'a mut [u8],
}

struct ReceivedFinalSize<'a> {
    stream: &'a mut RecvStream,
}

impl Future for ReceivedFinalSize<'_> {
    type Output = Result<u64, ReadError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let stream = &mut self.get_mut().stream;
        let (Some(proto), Some(id), Some(state), Some(wakers)) = (
            &stream.context.proto,
            stream.stream_id,
            &stream.context.stream_reset_state,
            &stream.context.stream_wakers,
        ) else {
            return Poll::Ready(Err(ReadError::FinishedEarly));
        };
        // Register under the protocol lock, following the same lock order as reads.
        let proto = proto.lock();
        let mut state = state.lock();
        if let Some(size) = proto.recv_stream_final_size(id) {
            state.set_final_size(id, size);
        }
        if let Some(size) = state.final_size(id) {
            return Poll::Ready(Ok(size));
        }
        wakers.lock().register_reader(id, cx.waker());
        drop(state);
        drop(proto);
        stream.check_closed()?;
        Poll::Pending
    }
}

struct ReceivedReset<'a> {
    stream: &'a mut RecvStream,
}

impl Future for ReceivedReset<'_> {
    type Output = Result<Option<VarInt>, ReadError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let (
            Some(proto),
            Some(stream_id),
            Some(closed_state),
            Some(stream_wakers),
            Some(stream_reset_state),
        ) = (
            &this.stream.context.proto,
            this.stream.stream_id,
            &this.stream.context.closed_state,
            &this.stream.context.stream_wakers,
            &this.stream.context.stream_reset_state,
        )
        else {
            return Poll::Ready(Ok(None));
        };
        if let Some(error) = closed_state.error.get().cloned() {
            return Poll::Ready(Err(ReadError::ConnectionLost(error)));
        }
        let proto = proto.lock();
        if let Some(error_code) = proto
            .recv_stream_reset_error(stream_id)
            .or_else(|| stream_reset_state.lock().reset_reason(stream_id))
        {
            return Poll::Ready(Ok(Some(error_code)));
        }
        if proto.is_recv_stream_finished(stream_id) {
            return Poll::Ready(Ok(None));
        }
        stream_wakers.lock().register_reader(stream_id, cx.waker());
        drop(proto);
        this.stream.check_closed()?;
        Poll::Pending
    }
}

impl Future for Read<'_> {
    type Output = Result<Option<usize>, ReadError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.buf.is_empty() {
            return Poll::Ready(Ok(Some(0)));
        }
        match this.stream.poll_read_chunk(cx, this.buf.len(), true) {
            Poll::Ready(Ok(Some(chunk))) => {
                this.buf[..chunk.bytes.len()].copy_from_slice(&chunk.bytes);
                Poll::Ready(Ok(Some(chunk.bytes.len())))
            }
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(None)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

struct ReadExact<'a> {
    stream: &'a mut RecvStream,
    buf: &'a mut [u8],
    filled: usize,
}

impl Future for ReadExact<'_> {
    type Output = Result<(), ReadError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        while self.filled < self.buf.len() {
            let remaining = self.buf.len() - self.filled;
            match self.stream.poll_read_chunk(cx, remaining, true) {
                Poll::Ready(Ok(Some(chunk))) => {
                    let end = self.filled + chunk.bytes.len();
                    let start = self.filled;
                    self.buf[start..end].copy_from_slice(&chunk.bytes);
                    self.filled = end;
                }
                Poll::Ready(Ok(None)) => return Poll::Ready(Err(ReadError::FinishedEarly)),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

struct ReadToEnd<'a> {
    stream: &'a mut RecvStream,
    max_size: usize,
    out: Vec<u8>,
}

impl ReadToEnd<'_> {
    const BULK_RESERVE_THRESHOLD: usize = 256 * 1024;
    const MAX_BULK_RESERVE: usize = 64 * 1024 * 1024;

    fn reserve_for(&mut self, next_len: usize) {
        if next_len <= self.out.capacity() || next_len < Self::BULK_RESERVE_THRESHOLD {
            return;
        }
        let target = Self::bulk_capacity(next_len, self.max_size);
        self.out.reserve_exact(target - self.out.len());
    }

    fn bulk_capacity(next_len: usize, limit: usize) -> usize {
        // Once a stream crosses the initial reserve cap, exact growth on
        // every packet can repeatedly copy the entire accumulated response.
        // Limit both speculative growth and the caller's total commitment.
        if next_len > Self::MAX_BULK_RESERVE {
            let extra = (next_len / 8).min(Self::MAX_BULK_RESERVE);
            next_len.saturating_add(extra).min(limit)
        } else {
            next_len
                .saturating_mul(8)
                .min(Self::MAX_BULK_RESERVE)
                .min(limit)
        }
    }
}

impl Future for ReadToEnd<'_> {
    type Output = Result<Vec<u8>, ReadError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            let remaining = self.max_size.saturating_sub(self.out.len());
            if remaining == 0 {
                if self.stream.has_buffered_data() {
                    return Poll::Ready(Err(ReadError::TooLong(self.max_size)));
                }
                return match self.stream.poll_read_chunk(cx, 0, true) {
                    Poll::Ready(Ok(None)) => Poll::Ready(Ok(std::mem::take(&mut self.out))),
                    Poll::Ready(Ok(Some(chunk))) if chunk.bytes.is_empty() && chunk.fin => {
                        Poll::Ready(Ok(std::mem::take(&mut self.out)))
                    }
                    Poll::Ready(Ok(Some(_))) => Poll::Ready(Err(ReadError::TooLong(self.max_size))),
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                };
            }

            // Stay within the inline chunk array and release the protocol
            // lock before appending each batch to the caller's buffer.
            match self.stream.poll_read_chunks(cx, remaining, true, 8) {
                Poll::Ready(Ok(chunks)) if !chunks.is_empty() => {
                    for chunk in chunks {
                        let next_len = self.out.len().saturating_add(chunk.bytes.len());
                        if next_len > self.max_size {
                            return Poll::Ready(Err(ReadError::TooLong(self.max_size)));
                        }
                        // A complete one-chunk response can hand its allocation
                        // to the caller. Shared slices still copy on conversion.
                        if self.out.is_empty() && chunk.fin {
                            return Poll::Ready(Ok(chunk.bytes.into()));
                        }
                        self.reserve_for(next_len);
                        self.out.extend_from_slice(&chunk.bytes);
                        if chunk.fin {
                            return Poll::Ready(Ok(std::mem::take(&mut self.out)));
                        }
                    }
                }
                Poll::Ready(Ok(_)) => return Poll::Ready(Ok(std::mem::take(&mut self.out))),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

struct ReadChunk<'a> {
    stream: &'a mut RecvStream,
    max_size: usize,
    ordered: bool,
}

impl Future for ReadChunk<'_> {
    type Output = Result<Option<Chunk>, ReadError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.stream.poll_read_chunk(cx, this.max_size, this.ordered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_growth_crosses_reserve_threshold_without_one_allocation_per_packet() {
        let threshold = ReadToEnd::MAX_BULK_RESERVE;
        let mut capacity = threshold;
        let mut growths = 0;
        for len in (threshold + 1..threshold + 128 * 1024).step_by(1200) {
            if len > capacity {
                capacity = ReadToEnd::bulk_capacity(len, usize::MAX);
                growths += 1;
            }
            assert!((len..=len + threshold).contains(&capacity));
        }
        assert_eq!(growths, 1);
        assert_eq!(
            ReadToEnd::bulk_capacity(threshold + 1, threshold + 2),
            threshold + 2
        );
        assert_eq!(
            ReadToEnd::bulk_capacity(usize::MAX - 1, usize::MAX),
            usize::MAX
        );
    }
}
