use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};

use bytes::{Bytes, BytesMut};
use web_time::{Duration, Instant};

use crate::{
    error::{CodecError, Result},
    frame::Frame,
    ranges::RangeSet,
    transport_error::TransportErrorCode,
    varint::VarInt,
};

pub const DEFAULT_MAX_RECV_BUFFERED_STREAM_DATA: usize = 16 * 1024 * 1024;
const MIN_SEND_BUFFER_CHUNK_SIZE: usize = 256;
const SEND_BUFFER_CHUNK_SIZE: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub VarInt);

impl StreamId {
    pub const fn initiator(self) -> StreamInitiator {
        if self.0.into_inner() & 0x01 == 0 {
            StreamInitiator::Client
        } else {
            StreamInitiator::Server
        }
    }

    pub const fn is_unidirectional(self) -> bool {
        self.0.into_inner() & 0x02 != 0
    }

    pub const fn ordinal(self) -> u64 {
        self.0.into_inner() >> 2
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamInitiator {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamLimitKind {
    Bidi,
    Uni,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub offset: u64,
    pub bytes: Bytes,
    pub fin: bool,
}

impl Chunk {
    pub fn into_stream_frame(self, stream_id: StreamId) -> Result<Frame> {
        Ok(Frame::Stream {
            stream_id: stream_id.0,
            offset: VarInt::new(self.offset)?,
            fin: self.fin,
            data: self.bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendFlowController {
    max_data: u64,
    consumed: u64,
}

impl SendFlowController {
    pub const fn new(max_data: u64) -> Self {
        Self {
            max_data,
            consumed: 0,
        }
    }

    pub const fn max_data(&self) -> u64 {
        self.max_data
    }

    pub const fn consumed(&self) -> u64 {
        self.consumed
    }

    pub const fn available(&self) -> u64 {
        self.max_data.saturating_sub(self.consumed)
    }

    pub fn increase_limit(&mut self, max_data: u64) {
        self.max_data = self.max_data.max(max_data);
    }

    pub(crate) fn reset_limit(&mut self, max_data: u64) {
        self.max_data = max_data;
        self.consumed = 0;
    }

    pub(crate) fn consume(&mut self, amount: u64) -> bool {
        if amount > self.available() {
            return false;
        }
        self.consumed += amount;
        true
    }
}

impl Default for SendFlowController {
    fn default() -> Self {
        Self::new(0)
    }
}

// A short stream typically has one chunk in each direction. Keep that
// descriptor inline and switch to a deque only when a second chunk arrives.
// Once promoted, retain the deque to amortize growth on long-lived streams.
#[derive(Debug, Default, Clone)]
enum ChunkQueue<T> {
    #[default]
    Empty,
    One(T),
    Many(VecDeque<T>),
}

impl<T: PartialEq> PartialEq for ChunkQueue<T> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl<T: Eq> Eq for ChunkQueue<T> {}

impl<T> ChunkQueue<T> {
    fn is_empty(&self) -> bool {
        self.front().is_none()
    }

    fn front(&self) -> Option<&T> {
        match self {
            Self::Empty => None,
            Self::One(value) => Some(value),
            Self::Many(queue) => queue.front(),
        }
    }

    fn front_mut(&mut self) -> Option<&mut T> {
        match self {
            Self::Empty => None,
            Self::One(value) => Some(value),
            Self::Many(queue) => queue.front_mut(),
        }
    }

    fn back(&self) -> Option<&T> {
        match self {
            Self::Many(queue) => queue.back(),
            _ => self.front(),
        }
    }

    fn back_mut(&mut self) -> Option<&mut T> {
        match self {
            Self::Many(queue) => queue.back_mut(),
            _ => self.front_mut(),
        }
    }

    fn push_front(&mut self, item: T) {
        match self {
            Self::Empty => *self = Self::One(item),
            Self::One(value) => {
                let old = std::mem::replace(value, item);
                self.push_back(old);
            }
            Self::Many(queue) => queue.push_front(item),
        }
    }

    fn push_back(&mut self, item: T) {
        match self {
            Self::Empty => *self = Self::One(item),
            Self::One(_) => {
                let first = self.pop_front().unwrap();
                *self = Self::Many(VecDeque::from([first, item]));
            }
            Self::Many(queue) => queue.push_back(item),
        }
    }

    fn pop_front(&mut self) -> Option<T> {
        match self {
            Self::Many(queue) => queue.pop_front(),
            _ => match std::mem::take(self) {
                Self::One(value) => Some(value),
                _ => None,
            },
        }
    }

    fn iter(&self) -> impl Iterator<Item = &T> {
        let (single, many) = match self {
            Self::Empty => (None, None),
            Self::One(value) => (Some(value), None),
            Self::Many(queue) => (None, Some(queue)),
        };
        single.into_iter().chain(many.into_iter().flatten())
    }

    fn retain_mut(&mut self, mut keep: impl FnMut(&mut T) -> bool) {
        match self {
            Self::Empty => {}
            Self::One(value) => {
                if !keep(value) {
                    *self = Self::Empty;
                }
            }
            Self::Many(queue) => queue.retain_mut(keep),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SendBuffer {
    chunks: ChunkQueue<BytesMut>,
    queued_len: usize,
    next_offset: u64,
    final_offset: Option<u64>,
    fin_sent: bool,
}

impl SendBuffer {
    pub fn write(&mut self, bytes: &[u8]) -> Result<usize> {
        self.write_aligned(bytes, SEND_BUFFER_CHUNK_SIZE)
    }

    pub(crate) fn write_aligned(&mut self, bytes: &[u8], frame_size: usize) -> Result<usize> {
        // Keep full frames in a single allocation so splitting them is
        // zero-copy. Changes in MTU or credit can still require stitching.
        let chunk_size = if bytes.len() >= SEND_BUFFER_CHUNK_SIZE
            && (1..=SEND_BUFFER_CHUNK_SIZE).contains(&frame_size)
        {
            SEND_BUFFER_CHUNK_SIZE - SEND_BUFFER_CHUNK_SIZE % frame_size
        } else {
            SEND_BUFFER_CHUNK_SIZE
        };
        let queued_end = self
            .next_offset
            .checked_add(self.queued_len as u64)
            .and_then(|offset| offset.checked_add(bytes.len() as u64))
            .ok_or(CodecError::ValueOutOfBounds)?;
        if queued_end > VarInt::MAX.into_inner() {
            return Err(CodecError::ValueOutOfBounds);
        }
        if self.final_offset.is_some() {
            return Err(CodecError::Transport(TransportErrorCode::StreamStateError));
        }

        let mut remaining = bytes;
        if matches!(self.chunks, ChunkQueue::Empty) && remaining.len() > chunk_size {
            self.chunks = ChunkQueue::Many(VecDeque::with_capacity(
                remaining.len().div_ceil(chunk_size),
            ));
        }
        while !remaining.is_empty() {
            let available = self
                .chunks
                .back()
                .map_or(0, |chunk| chunk_size.saturating_sub(chunk.len()));
            if available == 0 {
                let capacity = if remaining.len() >= chunk_size {
                    chunk_size
                } else {
                    remaining
                        .len()
                        .max(MIN_SEND_BUFFER_CHUNK_SIZE)
                        .next_power_of_two()
                        .min(chunk_size)
                };
                self.chunks.push_back(BytesMut::with_capacity(capacity));
                continue;
            }
            let take = available.min(remaining.len());
            if let Some(chunk) = self.chunks.back_mut() {
                let required = chunk.len() + take;
                if chunk.capacity() < required {
                    let target = chunk
                        .capacity()
                        .saturating_mul(2)
                        .max(required)
                        .min(chunk_size);
                    chunk.reserve(target - chunk.len());
                }
                chunk.extend_from_slice(&remaining[..take]);
            }
            remaining = &remaining[take..];
        }
        self.queued_len += bytes.len();
        Ok(bytes.len())
    }

    pub fn finish(&mut self) {
        self.final_offset = Some(self.next_offset + self.queued_len as u64);
    }

    pub(crate) fn restore_frame(&mut self, offset: u64, bytes: Bytes) -> bool {
        let Some(end) = offset.checked_add(bytes.len() as u64) else {
            return false;
        };
        if end != self.next_offset {
            return false;
        }
        let bytes = match bytes.try_into_mut() {
            Ok(bytes) => bytes,
            Err(bytes) => BytesMut::from(bytes.as_ref()),
        };
        self.queued_len = self.queued_len.saturating_add(bytes.len());
        self.next_offset = offset;
        self.fin_sent = false;
        if !bytes.is_empty() {
            self.chunks.push_front(bytes);
        }
        true
    }

    pub fn poll_frame(
        &mut self,
        flow: &mut SendFlowController,
        max_frame_data: usize,
    ) -> Option<Chunk> {
        self.poll_frame_with_connection_flow(flow, None, max_frame_data)
    }

    pub fn poll_frame_with_connection_flow(
        &mut self,
        stream_flow: &mut SendFlowController,
        connection_flow: Option<&mut SendFlowController>,
        max_frame_data: usize,
    ) -> Option<Chunk> {
        self.poll_frame_with_connection_flow_reusing(
            stream_flow,
            connection_flow,
            max_frame_data,
            Vec::new(),
        )
    }

    pub(crate) fn poll_frame_with_connection_flow_reusing(
        &mut self,
        stream_flow: &mut SendFlowController,
        mut connection_flow: Option<&mut SendFlowController>,
        max_frame_data: usize,
        mut bytes: Vec<u8>,
    ) -> Option<Chunk> {
        // RESET_STREAM_AT may already have charged its final size. Its reliable
        // prefix still needs transmission, without consuming that credit twice.
        let prepaid = stream_flow.consumed().saturating_sub(self.next_offset);
        let available = stream_flow.max_data().saturating_sub(self.next_offset);
        let available = connection_flow.as_ref().map_or(available, |flow| {
            available.min(flow.available().saturating_add(prepaid))
        });
        let max_frame_data = max_frame_data.min(usize::try_from(available).ok()?);
        if max_frame_data == 0 {
            return self.poll_fin_only(stream_flow);
        }

        let take = self.queued_len.min(max_frame_data);
        if take == 0 {
            return self.poll_fin_only(stream_flow);
        }

        let offset = self.next_offset;
        let head_len = self.chunks.front()?.len();
        let frame_bytes = if head_len == take {
            // A complete chunk needs no shared allocation for a split tail.
            self.chunks.pop_front()?.freeze()
        } else if head_len > take {
            self.chunks.front_mut()?.split_to(take).freeze()
        } else {
            bytes.clear();
            if bytes.capacity() < take {
                bytes.reserve(take - bytes.capacity());
            }
            while bytes.len() < take {
                let chunk = self.chunks.front_mut()?;
                let copy = chunk.len().min(take - bytes.len());
                bytes.extend_from_slice(&chunk.split_to(copy));
                if chunk.is_empty() {
                    self.chunks.pop_front();
                }
            }
            bytes.into()
        };
        self.queued_len -= take;
        self.next_offset += frame_bytes.len() as u64;
        let newly_sent = self.next_offset.saturating_sub(stream_flow.consumed());
        stream_flow.consume(newly_sent);
        if let Some(flow) = connection_flow.as_mut() {
            flow.consume(newly_sent);
        }
        let fin = self.final_offset == Some(self.next_offset) && self.queued_len == 0;
        self.fin_sent |= fin;
        Some(Chunk {
            offset,
            bytes: frame_bytes,
            fin,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.queued_len == 0
    }

    pub const fn queued_len(&self) -> usize {
        self.queued_len
    }

    pub const fn next_offset(&self) -> u64 {
        self.next_offset
    }

    pub const fn final_offset(&self) -> Option<u64> {
        self.final_offset
    }

    pub fn reset_final_size(&self) -> u64 {
        self.final_offset
            .unwrap_or(self.next_offset + self.queued_len as u64)
    }

    /// Keeps only unsent bytes required by a reliable reset and returns the
    /// number of discarded bytes.
    pub fn prepare_reliable_reset(&mut self, reliable_size: u64) -> Result<(u64, usize)> {
        let final_size = self.reset_final_size();
        if reliable_size > final_size {
            return Err(CodecError::ValueOutOfBounds);
        }
        self.final_offset = Some(final_size);
        let keep = reliable_size
            .saturating_sub(self.next_offset)
            .min(self.queued_len as u64) as usize;
        let discarded = self.queued_len.saturating_sub(keep);
        self.truncate(keep);
        Ok((final_size, discarded))
    }

    fn truncate(&mut self, keep: usize) {
        if keep >= self.queued_len {
            return;
        }
        if keep == 0 {
            self.chunks = ChunkQueue::Empty;
            self.queued_len = 0;
            return;
        }

        let mut remaining = keep;
        let mut retained = ChunkQueue::Empty;
        while remaining > 0 {
            let Some(mut chunk) = self.chunks.pop_front() else {
                debug_assert_eq!(remaining, 0);
                break;
            };
            let take = chunk.len().min(remaining);
            chunk.truncate(take);
            retained.push_back(chunk);
            remaining -= take;
        }
        self.chunks = retained;
        self.queued_len = keep;
    }

    fn poll_fin_only(&mut self, _flow: &mut SendFlowController) -> Option<Chunk> {
        if self.fin_sent || self.final_offset != Some(self.next_offset) {
            return None;
        }
        self.fin_sent = true;
        Some(Chunk {
            offset: self.next_offset,
            bytes: Bytes::new(),
            fin: true,
        })
    }
}

// A fragment can leave a delivery range behind even after its payload
// is released. Standalone assemblers also need a finite admission limit.
const MAX_REASSEMBLY_SLOTS_PER_STREAM: usize = 16_384;

/// Shared admission control for receive reassembly across connections.
/// Each slot covers a buffered fragment and its possible delivery history.
/// Implementations must be nonblocking and must not reenter the connection.
pub trait ReassemblyBudget: std::fmt::Debug + Send + Sync {
    /// Reserve all requested slots or return false without changing the budget.
    fn try_acquire(&self, slots: usize) -> bool;
    /// Return previously reserved slots.
    fn release(&self, slots: usize);
}

#[derive(Debug)]
struct ReassemblyUsage {
    used: usize,
    limit: usize,
    shared: Option<Arc<dyn ReassemblyBudget>>,
}

impl ReassemblyUsage {
    fn new(limit: usize) -> Self {
        Self {
            used: 0,
            limit,
            shared: None,
        }
    }

    fn reserve(&mut self, count: usize) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        if count > self.limit.saturating_sub(self.used)
            || self
                .shared
                .as_ref()
                .is_some_and(|budget| !budget.try_acquire(count))
        {
            return Err(CodecError::BufferLimitExceeded);
        }
        self.used += count;
        Ok(())
    }

    fn release(&mut self, count: usize) {
        if count > 0 {
            self.used -= count;
            if let Some(shared) = &self.shared {
                shared.release(count);
            }
        }
    }
}

impl Drop for ReassemblyUsage {
    fn drop(&mut self) {
        self.release(self.used);
    }
}

// Standalone StreamMap snapshots own their logical counts. Only the
// connection itself can attach a live endpoint reservation.
impl Clone for ReassemblyUsage {
    fn clone(&self) -> Self {
        Self {
            used: self.used,
            limit: self.limit,
            shared: None,
        }
    }
}

impl PartialEq for ReassemblyUsage {
    fn eq(&self, other: &Self) -> bool {
        self.used == other.used && self.limit == other.limit
    }
}

impl Eq for ReassemblyUsage {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecvAssembler {
    contiguous_chunks: ChunkQueue<(u64, Bytes)>,
    sparse_chunks: BTreeMap<u64, Bytes>,
    delivered_prefix: u64,
    delivered: RangeSet,
    slots: usize,
    final_offset: Option<u64>,
    buffered_bytes: usize,
    max_buffered_bytes: usize,
}

impl RecvAssembler {
    pub const fn new(max_buffered_bytes: usize) -> Self {
        Self {
            contiguous_chunks: ChunkQueue::Empty,
            sparse_chunks: BTreeMap::new(),
            delivered_prefix: 0,
            delivered: RangeSet::new(),
            slots: 0,
            final_offset: None,
            buffered_bytes: 0,
            max_buffered_bytes,
        }
    }

    pub fn insert(&mut self, offset: u64, bytes: impl Into<Bytes>, fin: bool) -> Result<u64> {
        self.insert_with_additional_limit(
            offset,
            bytes.into(),
            fin,
            usize::MAX,
            &mut ReassemblyUsage::new(usize::MAX),
        )
    }

    fn insert_with_additional_limit(
        &mut self,
        offset: u64,
        bytes: Bytes,
        fin: bool,
        max_additional_buffered_bytes: usize,
        usage: &mut ReassemblyUsage,
    ) -> Result<u64> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or(CodecError::ValueOutOfBounds)?;
        if end > VarInt::MAX.into_inner() {
            return Err(CodecError::ValueOutOfBounds);
        }
        if fin && self.final_offset.is_some_and(|existing| existing != end) {
            return Err(CodecError::Transport(TransportErrorCode::FinalSizeError));
        }
        let prospective_final_offset = if fin { Some(end) } else { self.final_offset };
        if prospective_final_offset.is_some_and(|final_offset| end > final_offset) {
            return Err(CodecError::Transport(TransportErrorCode::FinalSizeError));
        }
        if let Some(final_offset) = prospective_final_offset
            && (self
                .contiguous_chunks
                .iter()
                .any(|(start, chunk)| start.saturating_add(chunk.len() as u64) > final_offset)
                || self
                    .sparse_chunks
                    .iter()
                    .any(|(&start, chunk)| start.saturating_add(chunk.len() as u64) > final_offset))
        {
            return Err(CodecError::Transport(TransportErrorCode::FinalSizeError));
        }

        if !bytes.is_empty() {
            let overlaps_contiguous =
                self.contiguous_chunks
                    .front()
                    .is_some_and(|(first_start, _)| {
                        let contiguous_end = self
                            .contiguous_chunks
                            .back()
                            .map_or(*first_start, |(last_start, last)| {
                                last_start.saturating_add(last.len() as u64)
                            });
                        offset < contiguous_end && *first_start < end
                    });
            let overlaps_previous = self
                .sparse_chunks
                .range(..end)
                .next_back()
                .is_some_and(|(&start, chunk)| start.saturating_add(chunk.len() as u64) > offset);
            let overlaps_delivered =
                offset < self.delivered_prefix || self.delivered.overlaps(offset, end);
            if !overlaps_contiguous && !overlaps_previous && !overlaps_delivered {
                let len = bytes.len();
                if len > max_additional_buffered_bytes
                    || self
                        .buffered_bytes
                        .checked_add(len)
                        .is_none_or(|buffered| buffered > self.max_buffered_bytes)
                {
                    return Err(CodecError::Transport(TransportErrorCode::FlowControlError));
                }
                self.reserve_fragments(1, usage)?;
                self.final_offset = prospective_final_offset;
                self.buffered_bytes += len;
                self.insert_chunk(offset, bytes);
                return Ok(len as u64);
            }
        }

        let mut new_bytes = 0;
        let fragments = if bytes.is_empty() {
            Vec::new()
        } else {
            let available = (MAX_REASSEMBLY_SLOTS_PER_STREAM - self.slots)
                .min(usage.limit.saturating_sub(usage.used));
            let fragments = self.non_duplicate_fragments(offset, bytes, available)?;
            let new_buffered_bytes = fragments
                .iter()
                .map(|(_, fragment)| fragment.len())
                .try_fold(0usize, usize::checked_add)
                .ok_or(CodecError::ValueOutOfBounds)?;
            if new_buffered_bytes > max_additional_buffered_bytes
                || self
                    .buffered_bytes
                    .checked_add(new_buffered_bytes)
                    .is_none_or(|buffered| buffered > self.max_buffered_bytes)
            {
                return Err(CodecError::Transport(TransportErrorCode::FlowControlError));
            }
            fragments
        };

        self.reserve_fragments(fragments.len(), usage)?;
        self.final_offset = prospective_final_offset;
        for (start, fragment) in fragments {
            new_bytes += fragment.len() as u64;
            self.buffered_bytes += fragment.len();
            self.insert_chunk(start, fragment);
        }
        Ok(new_bytes)
    }

    fn reserve_fragments(&mut self, count: usize, usage: &mut ReassemblyUsage) -> Result<()> {
        if count > MAX_REASSEMBLY_SLOTS_PER_STREAM - self.slots {
            return Err(CodecError::BufferLimitExceeded);
        }
        usage.reserve(count)?;
        self.slots += count;
        Ok(())
    }

    fn reclaim_slots(&mut self) {
        // A partial read splits a fragment into a delivered prefix and
        // its unread tail. They share the original slot, as another read
        // of that tail can only extend or merge the same delivery range.
        // Never increase the reservation on read or forget a live range.
        let queued = match &mut self.contiguous_chunks {
            ChunkQueue::Empty => 0,
            ChunkQueue::One(_) => 1,
            ChunkQueue::Many(queue) => {
                // Do not let a drained queue pin its peak storage after
                // the connection has reused its slots on another stream.
                if queue.capacity() > 32 && queue.len() < queue.capacity() / 4 {
                    queue.shrink_to_fit();
                }
                queue.len()
            }
        };
        self.slots = self
            .slots
            .min(queued + self.sparse_chunks.len() + self.delivered.len());
    }

    pub fn read_ordered(&mut self, offset: &mut u64, max: usize) -> Option<Chunk> {
        if max == 0 {
            return None;
        }
        let old_offset = *offset;
        let mut out = self.remove_chunk(*offset)?;
        if out.len() > max {
            let tail = out.split_off(max);
            self.insert_chunk(old_offset + max as u64, tail);
        }
        *offset += out.len() as u64;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(out.len());
        if out.is_empty() {
            return None;
        }
        self.record_delivery(old_offset, *offset);
        let fin = self.final_offset == Some(*offset);
        Some(Chunk {
            offset: old_offset,
            bytes: out,
            fin,
        })
    }

    pub fn read_unordered(&mut self, max: usize) -> Option<Chunk> {
        let contiguous_offset = self.contiguous_chunks.front().map(|(offset, _)| *offset);
        let sparse_offset = self
            .sparse_chunks
            .first_key_value()
            .map(|(&offset, _)| offset);
        let offset = match (contiguous_offset, sparse_offset) {
            (Some(contiguous), Some(sparse)) => contiguous.min(sparse),
            (Some(offset), None) | (None, Some(offset)) => offset,
            (None, None) => return None,
        };
        let mut bytes = self.remove_chunk(offset)?;
        let take = bytes.len().min(max);
        let fin = self.final_offset == Some(offset + take as u64);
        self.buffered_bytes = self.buffered_bytes.saturating_sub(take);
        if take < bytes.len() {
            let tail = bytes.split_off(take);
            self.insert_chunk(offset + take as u64, tail);
        }
        self.record_delivery(offset, offset + take as u64);
        Some(Chunk { offset, bytes, fin })
    }

    pub const fn final_offset(&self) -> Option<u64> {
        self.final_offset
    }

    pub const fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    fn discard_buffered(&mut self) -> usize {
        let discarded = self.buffered_bytes;
        self.buffered_bytes = 0;
        self.contiguous_chunks = ChunkQueue::Empty;
        self.sparse_chunks.clear();
        self.delivered = RangeSet::new();
        self.slots = 0;
        discarded
    }

    fn discard_after(&mut self, end: u64) {
        self.contiguous_chunks.retain_mut(|(start, bytes)| {
            bytes.truncate(end.saturating_sub(*start).min(bytes.len() as u64) as usize);
            !bytes.is_empty()
        });
        self.sparse_chunks.retain(|start, bytes| {
            bytes.truncate(end.saturating_sub(*start).min(bytes.len() as u64) as usize);
            !bytes.is_empty()
        });
        self.buffered_bytes = self
            .contiguous_chunks
            .iter()
            .map(|(_, bytes)| bytes.len())
            .sum::<usize>()
            + self.sparse_chunks.values().map(Bytes::len).sum::<usize>();
        self.reclaim_slots();
    }

    pub fn set_final_offset(&mut self, end: u64) -> Result<()> {
        match self.final_offset {
            Some(existing) if existing != end => {
                Err(CodecError::Transport(TransportErrorCode::FinalSizeError))
            }
            _ => {
                self.final_offset = Some(end);
                Ok(())
            }
        }
    }

    fn record_delivery(&mut self, start: u64, end: u64) {
        // In-order reads need just a high-water mark. Keep sparse deliveries
        // separate until a read fills the gap preceding them.
        if start == self.delivered_prefix {
            self.delivered_prefix = end;
            if self
                .delivered
                .iter()
                .next()
                .is_some_and(|(start, _)| start == end)
                && let Some((_, next)) = self.delivered.pop_first()
            {
                self.delivered_prefix = next;
            }
        } else {
            self.delivered.insert(start, end);
        }
        self.reclaim_slots();
    }

    fn non_duplicate_fragments(
        &self,
        offset: u64,
        bytes: Bytes,
        available: usize,
    ) -> Result<Vec<(u64, Bytes)>> {
        let end = offset + bytes.len() as u64;
        let mut cursor = offset.max(self.delivered_prefix);
        let mut fragments = Vec::new();
        if cursor >= end {
            return Ok(fragments);
        }

        // Both sets are disjoint. Walk them once in offset order so a
        // retransmission never rebuilds a fragment list for every overlap.
        let front = self
            .contiguous_chunks
            .front()
            .map_or(0, |(start, _)| *start);
        let mut queued = self
            .sparse_chunks
            .range(..front)
            .map(|(&start, data)| (start, data))
            .chain(
                self.contiguous_chunks
                    .iter()
                    .map(|(start, data)| (*start, data)),
            )
            .chain(
                self.sparse_chunks
                    .range(front..)
                    .map(|(&start, data)| (start, data)),
            )
            .peekable();
        let mut delivered = self.delivered.iter().peekable();
        while cursor < end {
            let (start, stop, existing) = if let Some(&(start, stop)) = delivered.peek()
                && queued.peek().is_none_or(|(next, _)| start < *next)
            {
                delivered.next();
                (start, stop, None)
            } else if let Some((start, data)) = queued.next() {
                (start, start + data.len() as u64, Some(data))
            } else {
                (end, end, None)
            };
            if stop <= cursor {
                continue;
            }
            if cursor < start {
                if fragments.len() == available {
                    return Err(CodecError::BufferLimitExceeded);
                }
                let until = end.min(start);
                fragments.push((cursor, bytes.slice(byte_range(offset, cursor, until))));
                cursor = until;
            }
            if cursor == end {
                break;
            }
            if let Some(data) = existing {
                let until = end.min(stop);
                if bytes[byte_range(offset, cursor, until)]
                    != data[byte_range(start, cursor, until)]
                {
                    return Err(CodecError::Transport(TransportErrorCode::StreamStateError));
                }
            }
            cursor = stop;
        }
        Ok(fragments)
    }

    fn insert_chunk(&mut self, offset: u64, bytes: Bytes) {
        if self.contiguous_chunks.is_empty() {
            self.contiguous_chunks.push_back((offset, bytes));
            self.absorb_adjacent_sparse_chunks();
            return;
        }

        let contiguous_start = self
            .contiguous_chunks
            .front()
            .map_or(offset, |(start, _)| *start);
        let contiguous_end = self
            .contiguous_chunks
            .back()
            .map_or(contiguous_start, |(start, chunk)| {
                start.saturating_add(chunk.len() as u64)
            });
        let end = offset.saturating_add(bytes.len() as u64);
        if offset == contiguous_end {
            self.contiguous_chunks.push_back((offset, bytes));
        } else if end == contiguous_start {
            self.contiguous_chunks.push_front((offset, bytes));
        } else {
            self.sparse_chunks.insert(offset, bytes);
        }
        self.absorb_adjacent_sparse_chunks();
    }

    fn remove_chunk(&mut self, offset: u64) -> Option<Bytes> {
        if self
            .contiguous_chunks
            .front()
            .is_some_and(|(start, _)| *start == offset)
        {
            let (_, bytes) = self.contiguous_chunks.pop_front()?;
            if self.contiguous_chunks.is_empty() {
                self.promote_first_sparse_chunk();
            }
            return Some(bytes);
        }
        self.sparse_chunks.remove(&offset)
    }

    fn promote_first_sparse_chunk(&mut self) {
        let offset = self
            .sparse_chunks
            .first_key_value()
            .map(|(&offset, _)| offset);
        if let Some(offset) = offset
            && let Some(bytes) = self.sparse_chunks.remove(&offset)
        {
            self.contiguous_chunks.push_back((offset, bytes));
            self.absorb_adjacent_sparse_chunks();
        }
    }

    fn absorb_adjacent_sparse_chunks(&mut self) {
        loop {
            let Some(front_start) = self.contiguous_chunks.front().map(|(start, _)| *start) else {
                return;
            };
            let previous = self
                .sparse_chunks
                .range(..front_start)
                .next_back()
                .map(|(&start, chunk)| (start, start.saturating_add(chunk.len() as u64)));
            let Some((previous_start, _)) = previous.filter(|(_, end)| *end == front_start) else {
                break;
            };
            let bytes = self
                .sparse_chunks
                .remove(&previous_start)
                .expect("adjacent sparse chunk is present");
            self.contiguous_chunks.push_front((previous_start, bytes));
        }

        loop {
            let Some(contiguous_end) = self
                .contiguous_chunks
                .back()
                .map(|(start, chunk)| start.saturating_add(chunk.len() as u64))
            else {
                return;
            };
            let Some(bytes) = self.sparse_chunks.remove(&contiguous_end) else {
                break;
            };
            self.contiguous_chunks.push_back((contiguous_end, bytes));
        }
    }
}

impl Default for RecvAssembler {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_RECV_BUFFERED_STREAM_DATA)
    }
}

fn byte_range(base: u64, start: u64, end: u64) -> core::ops::Range<usize> {
    (start - base) as usize..(end - base) as usize
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecvFlowController {
    max_data: u64,
    advertised_max_data: u64,
    received: u64,
    window: u64,
    max_window: u64,
    released_since_tune: u64,
    last_tune: Option<Instant>,
}

impl RecvFlowController {
    pub const fn new(max_data: u64) -> Self {
        Self {
            max_data,
            advertised_max_data: max_data,
            received: 0,
            window: max_data,
            max_window: max_data,
            released_since_tune: 0,
            last_tune: None,
        }
    }

    pub const fn received(&self) -> u64 {
        self.received
    }

    pub const fn max_data(&self) -> u64 {
        self.max_data
    }

    pub const fn window(&self) -> u64 {
        self.window
    }

    pub(crate) fn validate_additional(&self, additional: u64) -> Result<()> {
        let end = self
            .received
            .checked_add(additional)
            .ok_or(CodecError::ValueOutOfBounds)?;
        if end > self.max_data {
            return Err(CodecError::Transport(TransportErrorCode::FlowControlError));
        }
        Ok(())
    }

    pub(crate) fn validate_end(&self, offset: u64, len: usize) -> Result<()> {
        let end = offset
            .checked_add(len as u64)
            .ok_or(CodecError::ValueOutOfBounds)?;
        self.validate_additional(end.saturating_sub(self.received))
    }

    pub(crate) fn add_received(&mut self, additional: u64) -> Result<()> {
        self.validate_additional(additional)?;
        self.received = self
            .received
            .checked_add(additional)
            .ok_or(CodecError::ValueOutOfBounds)?;
        Ok(())
    }

    pub fn validate_frame(&mut self, offset: u64, len: usize) -> Result<()> {
        let end = offset
            .checked_add(len as u64)
            .ok_or(CodecError::ValueOutOfBounds)?;
        self.add_received(end.saturating_sub(self.received))?;
        Ok(())
    }

    pub fn increase_limit(&mut self, max_data: u64) {
        self.max_data = self.max_data.max(max_data);
    }

    pub fn set_limit(&mut self, max_data: u64) {
        self.max_data = max_data.max(self.received);
        self.advertised_max_data = self.max_data;
        self.window = self.max_data.saturating_sub(self.received);
        self.max_window = self.max_window.max(self.window);
    }

    pub fn set_max_window(&mut self, max_window: u64) {
        self.max_window = max_window.max(self.window);
    }

    pub fn release(&mut self, amount: u64, now: Instant, smoothed_rtt: Duration) -> Option<u64> {
        if amount == 0 {
            return None;
        }
        self.max_data = self.max_data.saturating_add(amount);
        self.released_since_tune = self.released_since_tune.saturating_add(amount);
        let tune_threshold = self.window.saturating_add(1) / 2;
        if tune_threshold > 0 && self.released_since_tune >= tune_threshold {
            if self
                .last_tune
                .is_some_and(|last| now.saturating_duration_since(last) <= smoothed_rtt * 2)
            {
                let expanded = self.window.saturating_mul(2).min(self.max_window);
                self.max_data = self
                    .max_data
                    .saturating_add(expanded.saturating_sub(self.window));
                self.window = expanded;
            }
            self.released_since_tune = 0;
            self.last_tune = Some(now);
        }
        let update_threshold = (self.window.saturating_add(1) / 2).max(1);
        if self.max_data.saturating_sub(self.advertised_max_data) < update_threshold {
            return None;
        }
        self.advertised_max_data = self.max_data;
        Some(self.max_data)
    }
}

impl Default for RecvFlowController {
    fn default() -> Self {
        Self::new(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecvReset {
    None,
    Immediate(VarInt),
    Reliable { code: VarInt, size: u64 },
}

impl RecvReset {
    const fn code(self) -> Option<VarInt> {
        match self {
            Self::None => None,
            Self::Immediate(code) | Self::Reliable { code, .. } => Some(code),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecvStreamState {
    assembler: RecvAssembler,
    flow: RecvFlowController,
    delivered: u64,
    stopped: bool,
    reset: RecvReset,
    connection_released: u64,
}

impl RecvStreamState {
    pub fn new(max_stream_data: u64) -> Self {
        Self::with_max_buffered_data(max_stream_data, DEFAULT_MAX_RECV_BUFFERED_STREAM_DATA)
    }

    pub fn with_max_buffered_data(max_stream_data: u64, max_buffered_data: usize) -> Self {
        Self {
            assembler: RecvAssembler::new(max_buffered_data),
            flow: RecvFlowController::new(max_stream_data),
            delivered: 0,
            stopped: false,
            reset: RecvReset::None,
            connection_released: 0,
        }
    }

    pub fn insert_frame(&mut self, offset: u64, data: impl Into<Bytes>, fin: bool) -> Result<u64> {
        self.insert_frame_with_additional_limit(
            offset,
            data.into(),
            fin,
            usize::MAX,
            &mut ReassemblyUsage::new(usize::MAX),
        )
    }

    fn insert_frame_with_additional_limit(
        &mut self,
        offset: u64,
        data: Bytes,
        fin: bool,
        max_additional_buffered_bytes: usize,
        usage: &mut ReassemblyUsage,
    ) -> Result<u64> {
        let received_before = self.flow.received();
        let len = data.len();
        let end = offset
            .checked_add(len as u64)
            .ok_or(CodecError::ValueOutOfBounds)?;
        if fin && end < received_before {
            return Err(CodecError::Transport(TransportErrorCode::FinalSizeError));
        }
        self.flow.validate_end(offset, len)?;
        if self
            .final_offset()
            .is_some_and(|final_size| end > final_size)
        {
            return Err(CodecError::Transport(TransportErrorCode::FinalSizeError));
        }
        if self.stopped {
            if fin {
                self.assembler.set_final_offset(end)?;
            }
            self.flow.validate_frame(offset, len)?;
            return Ok(self.flow.received().saturating_sub(received_before));
        }
        let data = if let Some(reliable) = self.reliable_size() {
            let keep = reliable.saturating_sub(offset).min(data.len() as u64) as usize;
            data.slice(..keep)
        } else {
            data
        };
        if fin && self.reliable_size().is_some() {
            self.assembler.set_final_offset(end)?;
        }
        self.assembler.insert_with_additional_limit(
            offset,
            data,
            fin && self.reliable_size().is_none(),
            max_additional_buffered_bytes,
            usage,
        )?;
        self.flow.validate_frame(offset, len)?;
        Ok(self.flow.received().saturating_sub(received_before))
    }

    pub fn read_ordered(&mut self, max: usize) -> Option<Chunk> {
        self.read_ordered_with_flow_update_at(max, Instant::now(), Duration::from_millis(333))
            .map(|(chunk, _)| chunk)
    }

    pub fn read_ordered_with_flow_update(&mut self, max: usize) -> Option<(Chunk, Option<u64>)> {
        self.read_ordered_with_flow_update_at(max, Instant::now(), Duration::from_millis(333))
    }

    pub fn read_ordered_with_flow_update_at(
        &mut self,
        max: usize,
        now: Instant,
        smoothed_rtt: Duration,
    ) -> Option<(Chunk, Option<u64>)> {
        // Filling a gap can advance the prefix past a previous unordered
        // read. Always start at the assembler's first undelivered byte.
        let mut offset = self.read_offset();
        let mut chunk = self.assembler.read_ordered(&mut offset, max)?;
        // A reliable reset supplies a final size without promising graceful FIN.
        // Deliver its prefix first, then leave the reset observable to callers.
        chunk.fin &= self.reliable_size().is_none();
        self.delivered = self.delivered.saturating_add(chunk.bytes.len() as u64);
        let new_limit = (!chunk.bytes.is_empty())
            .then(|| {
                self.flow
                    .release(chunk.bytes.len() as u64, now, smoothed_rtt)
            })
            .flatten();
        Some((chunk, new_limit))
    }

    pub fn read_unordered_with_flow_update(&mut self, max: usize) -> Option<(Chunk, Option<u64>)> {
        self.read_unordered_with_flow_update_at(max, Instant::now(), Duration::from_millis(333))
    }

    pub fn read_unordered_with_flow_update_at(
        &mut self,
        max: usize,
        now: Instant,
        smoothed_rtt: Duration,
    ) -> Option<(Chunk, Option<u64>)> {
        let mut chunk = self.assembler.read_unordered(max)?;
        chunk.fin &= self.reliable_size().is_none();
        self.delivered = self.delivered.saturating_add(chunk.bytes.len() as u64);
        let new_limit = (!chunk.bytes.is_empty())
            .then(|| {
                self.flow
                    .release(chunk.bytes.len() as u64, now, smoothed_rtt)
            })
            .flatten();
        Some((chunk, new_limit))
    }

    pub fn stop(&mut self) -> usize {
        self.stopped = true;
        self.assembler.discard_buffered()
    }

    pub fn reset(&mut self, final_size: u64, error_code: VarInt) -> Result<u64> {
        let received_before = self.flow.received();
        if self
            .reset
            .code()
            .is_some_and(|existing| existing != error_code)
        {
            return Err(CodecError::Transport(TransportErrorCode::StreamStateError));
        }
        // RESET_STREAM's final size counts against stream flow control just as
        // STREAM data does, even when the peer never sent the intervening
        // bytes. Validate before updating the assembler so a rejected reset
        // leaves the receive state unchanged.
        if final_size > self.flow.max_data() {
            return Err(CodecError::Transport(TransportErrorCode::FlowControlError));
        }
        if final_size < received_before {
            return Err(CodecError::Transport(TransportErrorCode::FinalSizeError));
        }
        self.assembler.set_final_offset(final_size)?;
        self.flow.validate_frame(final_size, 0)?;
        self.stopped = true;
        self.reset = RecvReset::Immediate(error_code);
        self.assembler.discard_buffered();
        Ok(self.flow.received().saturating_sub(received_before))
    }

    pub fn reset_at(
        &mut self,
        final_size: u64,
        reliable_size: u64,
        error_code: VarInt,
    ) -> Result<u64> {
        if reliable_size > final_size {
            return Err(CodecError::Transport(
                TransportErrorCode::FrameEncodingError,
            ));
        }
        if self
            .reset
            .code()
            .is_some_and(|existing| existing != error_code)
        {
            return Err(CodecError::Transport(TransportErrorCode::StreamStateError));
        }
        let received_before = self.flow.received();
        if final_size > self.flow.max_data() {
            return Err(CodecError::Transport(TransportErrorCode::FlowControlError));
        }
        if final_size < received_before {
            return Err(CodecError::Transport(TransportErrorCode::FinalSizeError));
        }
        self.assembler.set_final_offset(final_size)?;
        self.flow.validate_frame(final_size, 0)?;
        if self.stopped {
            return Ok(self.flow.received().saturating_sub(received_before));
        }
        let size = self
            .reliable_size()
            .map_or(reliable_size, |old| old.min(reliable_size));
        self.reset = RecvReset::Reliable {
            code: error_code,
            size,
        };
        self.assembler.discard_after(size);
        Ok(self.flow.received().saturating_sub(received_before))
    }

    fn take_connection_release(&mut self) -> u64 {
        let consumed = if self.stopped {
            self.flow.received()
        } else if let Some(reliable) = self.reliable_size() {
            let sparse_read: u64 = self
                .assembler
                .delivered
                .iter()
                .map(|(start, end)| end.min(reliable).saturating_sub(start.min(reliable)))
                .sum();
            let prefix_read = self.assembler.delivered_prefix.min(reliable) + sparse_read;
            self.flow.received().saturating_sub(reliable) + prefix_read
        } else {
            self.delivered
        };
        let released = consumed.saturating_sub(self.connection_released);
        self.connection_released = self.connection_released.max(consumed);
        released
    }

    pub const fn read_offset(&self) -> u64 {
        self.assembler.delivered_prefix
    }

    pub const fn delivered(&self) -> u64 {
        self.delivered
    }

    pub const fn final_offset(&self) -> Option<u64> {
        self.assembler.final_offset()
    }

    pub const fn reset_error(&self) -> Option<VarInt> {
        match self.reset {
            RecvReset::Reliable { size, .. } if self.read_offset() < size => None,
            reset => reset.code(),
        }
    }

    pub const fn reliable_size(&self) -> Option<u64> {
        match self.reset {
            RecvReset::Reliable { size, .. } => Some(size),
            _ => None,
        }
    }

    pub const fn buffered_bytes(&self) -> usize {
        self.assembler.buffered_bytes()
    }

    pub const fn flow_limit(&self) -> u64 {
        self.flow.max_data()
    }

    pub const fn flow_received(&self) -> u64 {
        self.flow.received()
    }

    pub const fn flow_window(&self) -> u64 {
        self.flow.window()
    }
}

impl Default for RecvStreamState {
    fn default() -> Self {
        Self::new(0)
    }
}

// A single read usually retires one receive stream. A delayed ACK can
// retire several send streams together. Bound the number of cached boxes
// independently of the peer's stream limit and discard all old state.
#[derive(Debug, Default)]
pub(crate) struct StreamSpares<T, const LIMIT: usize>(smallvec::SmallVec<[Box<T>; 1]>);

impl<T: Default, const LIMIT: usize> StreamSpares<T, LIMIT> {
    pub(crate) fn take(&mut self) -> Box<T> {
        self.0.pop().unwrap_or_default()
    }

    pub(crate) fn recycle(&mut self, mut stream: Box<T>) {
        if self.0.len() < LIMIT {
            *stream = T::default();
            self.0.push(stream);
        }
    }
}

// Allocation history is not part of StreamMap's logical value.
impl<T, const LIMIT: usize> Clone for StreamSpares<T, LIMIT> {
    fn clone(&self) -> Self {
        Self(smallvec::SmallVec::new())
    }
}

impl<T, const LIMIT: usize> PartialEq for StreamSpares<T, LIMIT> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl<T, const LIMIT: usize> Eq for StreamSpares<T, LIMIT> {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamMap {
    recv: BTreeMap<StreamId, Box<RecvStreamState>>,
    spare: StreamSpares<RecvStreamState, 1>,
    closed_recv: [RangeSet; 4],
    accepted: VecDeque<StreamId>,
    locally_opened: std::collections::BTreeSet<StreamId>,
    initial_max_stream_data_bidi_local: u64,
    initial_max_stream_data_bidi_remote: u64,
    initial_max_stream_data_uni: u64,
    local_initiator: StreamInitiator,
    inbound_max_bidi_streams: u64,
    inbound_max_uni_streams: u64,
    max_recv_buffered_stream_data: usize,
    max_recv_buffered_stream_data_per_connection: usize,
    max_stream_receive_window: u64,
    recv_buffered_stream_data: usize,
    reassembly: ReassemblyUsage,
    released_connection_credit: u64,
}

impl StreamMap {
    pub fn new(initial_max_stream_data: u64) -> Self {
        Self {
            recv: BTreeMap::new(),
            spare: StreamSpares::default(),
            closed_recv: std::array::from_fn(|_| RangeSet::default()),
            accepted: VecDeque::new(),
            locally_opened: std::collections::BTreeSet::new(),
            initial_max_stream_data_bidi_local: initial_max_stream_data,
            initial_max_stream_data_bidi_remote: initial_max_stream_data,
            initial_max_stream_data_uni: initial_max_stream_data,
            local_initiator: StreamInitiator::Client,
            inbound_max_bidi_streams: u64::MAX,
            inbound_max_uni_streams: u64::MAX,
            max_recv_buffered_stream_data: DEFAULT_MAX_RECV_BUFFERED_STREAM_DATA,
            max_recv_buffered_stream_data_per_connection: DEFAULT_MAX_RECV_BUFFERED_STREAM_DATA,
            max_stream_receive_window: DEFAULT_MAX_RECV_BUFFERED_STREAM_DATA as u64,
            recv_buffered_stream_data: 0,
            reassembly: ReassemblyUsage::new(16_384),
            released_connection_credit: 0,
        }
    }

    pub fn set_max_recv_buffered_stream_data(&mut self, max_bytes: usize) {
        self.max_recv_buffered_stream_data = max_bytes;
        self.max_stream_receive_window = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        for stream in self.recv.values_mut() {
            stream.flow.set_max_window(self.max_stream_receive_window);
        }
    }

    pub fn set_max_recv_buffered_stream_data_per_connection(&mut self, max_bytes: usize) {
        self.max_recv_buffered_stream_data_per_connection = max_bytes;
    }

    pub(crate) fn attach_reassembly_budget(&mut self, budget: Arc<dyn ReassemblyBudget>) -> bool {
        if let Some(current) = &self.reassembly.shared {
            return Arc::ptr_eq(current, &budget);
        }
        if self.reassembly.used != 0 && !budget.try_acquire(self.reassembly.used) {
            return false;
        }
        self.reassembly.shared = Some(budget);
        true
    }

    /// Limits receive states, registrations and closed ranges together.
    /// The same limit separately bounds reassembly slots across streams.
    pub fn set_max_metadata_entries(&mut self, limit: usize) {
        self.reassembly.limit = limit;
    }

    fn collect_connection_release(&mut self, stream_id: StreamId) {
        if let Some(stream) = self.recv.get_mut(&stream_id) {
            self.released_connection_credit += stream.take_connection_release();
        }
    }

    pub(crate) fn take_connection_release(&mut self) -> u64 {
        std::mem::take(&mut self.released_connection_credit)
    }

    fn metadata_entries(&self) -> usize {
        self.recv.len() + self.locally_opened.len() + self.closed_recv_stream_range_count()
    }

    pub const fn recv_buffered_stream_data(&self) -> usize {
        self.recv_buffered_stream_data
    }

    pub(crate) fn clear(&mut self) {
        self.recv.clear();
        self.reassembly.release(self.reassembly.used);
        self.closed_recv = std::array::from_fn(|_| RangeSet::default());
        self.accepted.clear();
        self.locally_opened.clear();
        self.recv_buffered_stream_data = 0;
    }

    pub fn configure_inbound_stream_limits(
        &mut self,
        local_initiator: StreamInitiator,
        max_bidi_streams: u64,
        max_uni_streams: u64,
    ) {
        self.local_initiator = local_initiator;
        self.inbound_max_bidi_streams = max_bidi_streams;
        self.inbound_max_uni_streams = max_uni_streams;
    }

    pub fn configure_receive_stream_data_limits(
        &mut self,
        bidi_local: u64,
        bidi_remote: u64,
        uni: u64,
    ) {
        self.initial_max_stream_data_bidi_local = bidi_local;
        self.initial_max_stream_data_bidi_remote = bidi_remote;
        self.initial_max_stream_data_uni = uni;
    }

    /// Registers a locally opened bidirectional stream so peer response data
    /// is delivered to its existing receive half rather than the accept queue.
    pub fn register_local_stream(&mut self, stream_id: StreamId) -> Result<()> {
        if !self.locally_opened.contains(&stream_id)
            && self.metadata_entries() >= self.reassembly.limit
        {
            return Err(CodecError::BufferLimitExceeded);
        }
        self.locally_opened.insert(stream_id);
        Ok(())
    }

    pub fn peer_can_stop_sending(&self, stream_id: StreamId) -> bool {
        !stream_id.is_unidirectional() || stream_id.initiator() == self.local_initiator
    }

    pub fn peer_can_send_on_stream(&self, stream_id: StreamId) -> bool {
        !stream_id.is_unidirectional() || stream_id.initiator() != self.local_initiator
    }

    pub fn receive_stream_frame(
        &mut self,
        stream_id: StreamId,
        offset: u64,
        data: impl Into<Bytes>,
        fin: bool,
    ) -> Result<u64> {
        if self.is_recv_stream_closed(stream_id) {
            return Ok(0);
        }
        let data = data.into();
        let remaining = self
            .max_recv_buffered_stream_data_per_connection
            .saturating_sub(self.recv_buffered_stream_data);
        let (new_bytes, buffered_delta, released, finished) =
            if let Some(stream) = self.recv.get_mut(&stream_id) {
                let before = stream.buffered_bytes();
                let new_bytes = stream.insert_frame_with_additional_limit(
                    offset,
                    data,
                    fin,
                    remaining,
                    &mut self.reassembly,
                )?;
                (
                    new_bytes,
                    stream.buffered_bytes().saturating_sub(before),
                    stream.take_connection_release(),
                    stream.stopped && stream.final_offset().is_some(),
                )
            } else {
                self.validate_new_recv_stream(stream_id)?;
                let mut stream = self.spare.take();
                *stream = RecvStreamState::with_max_buffered_data(
                    self.initial_max_stream_data(stream_id),
                    self.max_recv_buffered_stream_data,
                );
                stream.flow.set_max_window(self.max_stream_receive_window);
                // Publish a new stream only once the first frame passes all limits.
                let new_bytes = stream.insert_frame_with_additional_limit(
                    offset,
                    data,
                    fin,
                    remaining,
                    &mut self.reassembly,
                )?;
                let buffered = stream.buffered_bytes();
                let released = stream.take_connection_release();
                self.recv.insert(stream_id, stream);
                if !self.locally_opened.contains(&stream_id) {
                    self.accepted.push_back(stream_id);
                }
                (new_bytes, buffered, released, false)
            };
        self.recv_buffered_stream_data = self
            .recv_buffered_stream_data
            .saturating_add(buffered_delta);
        self.released_connection_credit += released;
        if finished {
            self.close_recv_stream(stream_id);
        }
        Ok(new_bytes)
    }

    pub fn accept_recv_stream(&mut self) -> Option<StreamId> {
        self.accept_recv_stream_with_limit_update()
            .map(|(stream_id, _)| stream_id)
    }

    pub fn accept_recv_stream_where(
        &mut self,
        predicate: impl Fn(StreamId) -> bool,
    ) -> Option<StreamId> {
        self.accept_recv_stream_where_with_limit_update(predicate)
            .map(|(stream_id, _)| stream_id)
    }

    pub fn accept_recv_stream_with_limit_update(
        &mut self,
    ) -> Option<(StreamId, Option<(StreamLimitKind, u64)>)> {
        let stream_id = self.accepted.pop_front()?;
        let limit_update = self.accept_limit_update(stream_id);
        Some((stream_id, limit_update))
    }

    pub fn accept_recv_stream_where_with_limit_update(
        &mut self,
        predicate: impl Fn(StreamId) -> bool,
    ) -> Option<(StreamId, Option<(StreamLimitKind, u64)>)> {
        let index = self
            .accepted
            .iter()
            .position(|stream_id| predicate(*stream_id))?;
        let stream_id = self.accepted.remove(index)?;
        let limit_update = self.accept_limit_update(stream_id);
        Some((stream_id, limit_update))
    }

    pub fn read_ordered(&mut self, stream_id: StreamId, max: usize) -> Option<Chunk> {
        self.read_ordered_with_flow_update(stream_id, max)
            .map(|(chunk, _)| chunk)
    }

    pub fn read_ordered_with_flow_update(
        &mut self,
        stream_id: StreamId,
        max: usize,
    ) -> Option<(Chunk, Option<u64>)> {
        self.read_ordered_with_flow_update_at(
            stream_id,
            max,
            Instant::now(),
            Duration::from_millis(333),
        )
    }

    pub fn read_ordered_with_flow_update_at(
        &mut self,
        stream_id: StreamId,
        max: usize,
        now: Instant,
        smoothed_rtt: Duration,
    ) -> Option<(Chunk, Option<u64>)> {
        let (mut result, terminal) = {
            let stream = self.recv.get_mut(&stream_id)?;
            let slots = stream.assembler.slots;
            let result = stream.read_ordered_with_flow_update_at(max, now, smoothed_rtt)?;
            self.reassembly.release(slots - stream.assembler.slots);
            // Keep a reliable reset's reason until stop/drop, just as for an
            // ordinary reset. Consuming its final byte must not erase the error.
            let terminal = stream.final_offset() == Some(stream.delivered())
                && stream.reliable_size().is_none();
            self.released_connection_credit += stream.take_connection_release();
            (result, terminal)
        };
        self.recv_buffered_stream_data = self
            .recv_buffered_stream_data
            .saturating_sub(result.0.bytes.len());
        if terminal {
            result.1 = None;
            self.close_recv_stream(stream_id);
        }
        Some(result)
    }

    pub fn read_unordered_with_flow_update(
        &mut self,
        stream_id: StreamId,
        max: usize,
    ) -> Option<(Chunk, Option<u64>)> {
        self.read_unordered_with_flow_update_at(
            stream_id,
            max,
            Instant::now(),
            Duration::from_millis(333),
        )
    }

    pub fn read_unordered_with_flow_update_at(
        &mut self,
        stream_id: StreamId,
        max: usize,
        now: Instant,
        smoothed_rtt: Duration,
    ) -> Option<(Chunk, Option<u64>)> {
        let (mut result, terminal) = {
            let stream = self.recv.get_mut(&stream_id)?;
            let slots = stream.assembler.slots;
            let result = stream.read_unordered_with_flow_update_at(max, now, smoothed_rtt)?;
            self.reassembly.release(slots - stream.assembler.slots);
            // Keep a reliable reset's reason until stop/drop, just as for an
            // ordinary reset. Consuming its final byte must not erase the error.
            let terminal = stream.final_offset() == Some(stream.delivered())
                && stream.reliable_size().is_none();
            self.released_connection_credit += stream.take_connection_release();
            (result, terminal)
        };
        self.recv_buffered_stream_data = self
            .recv_buffered_stream_data
            .saturating_sub(result.0.bytes.len());
        if terminal {
            result.1 = None;
            self.close_recv_stream(stream_id);
        }
        Some(result)
    }

    pub fn recv_stream(&self, stream_id: StreamId) -> Option<&RecvStreamState> {
        self.recv.get(&stream_id).map(Box::as_ref)
    }

    pub(crate) fn is_recv_stream_closed(&self, stream_id: StreamId) -> bool {
        let stream_type = (stream_id.0.into_inner() & 0x03) as usize;
        self.closed_recv[stream_type].contains(stream_id.ordinal())
    }

    pub(crate) fn recv_stream_count(&self) -> usize {
        self.recv.len()
    }

    pub(crate) fn closed_recv_stream_range_count(&self) -> usize {
        self.closed_recv.iter().map(RangeSet::len).sum()
    }

    pub fn stop_recv_stream(&mut self, stream_id: StreamId) -> Result<()> {
        if self.is_recv_stream_closed(stream_id) {
            return Ok(());
        }
        if !self.recv.contains_key(&stream_id) {
            self.receive_stream_frame(stream_id, 0, Bytes::new(), false)?;
        }
        if let Some(stream) = self.recv.get_mut(&stream_id) {
            self.reassembly.release(stream.assembler.slots);
            let discarded = stream.stop();
            self.recv_buffered_stream_data =
                self.recv_buffered_stream_data.saturating_sub(discarded);
        }
        self.collect_connection_release(stream_id);
        if self
            .recv
            .get(&stream_id)
            .is_some_and(|stream| stream.final_offset().is_some())
        {
            self.close_recv_stream(stream_id);
        }
        Ok(())
    }

    pub fn reset_stream(
        &mut self,
        stream_id: StreamId,
        final_size: u64,
        error_code: VarInt,
    ) -> Result<u64> {
        if self.is_recv_stream_closed(stream_id) {
            return Ok(0);
        }
        let was_stopped = self
            .recv
            .get(&stream_id)
            .is_some_and(|stream| stream.stopped);
        let is_new = !self.recv.contains_key(&stream_id);
        if is_new {
            self.validate_new_recv_stream(stream_id)?;
        }
        let (buffered_before, slots_before) = self.recv.get(&stream_id).map_or((0, 0), |stream| {
            (stream.buffered_bytes(), stream.assembler.slots)
        });
        let initial_max_stream_data = self.initial_max_stream_data(stream_id);
        let result = self
            .recv
            .entry(stream_id)
            .or_insert_with(|| {
                let mut stream = RecvStreamState::with_max_buffered_data(
                    initial_max_stream_data,
                    self.max_recv_buffered_stream_data,
                );
                stream.flow.set_max_window(self.max_stream_receive_window);
                Box::new(stream)
            })
            .reset(final_size, error_code);
        let newly_accounted = match result {
            Ok(newly_accounted) => newly_accounted,
            Err(error) => {
                if is_new {
                    self.recv.remove(&stream_id);
                }
                return Err(error);
            }
        };
        self.reassembly.release(slots_before);
        self.recv_buffered_stream_data = self
            .recv_buffered_stream_data
            .saturating_sub(buffered_before);
        if is_new && !self.locally_opened.contains(&stream_id) {
            self.accepted.push_back(stream_id);
        }
        self.collect_connection_release(stream_id);
        if was_stopped {
            self.close_recv_stream(stream_id);
        }
        Ok(newly_accounted)
    }

    pub fn reset_stream_at(
        &mut self,
        stream_id: StreamId,
        final_size: u64,
        reliable_size: u64,
        error_code: VarInt,
    ) -> Result<u64> {
        if self.is_recv_stream_closed(stream_id) {
            return Ok(0);
        }
        let is_new = !self.recv.contains_key(&stream_id);
        if is_new {
            self.validate_new_recv_stream(stream_id)?;
        }
        let (buffered_before, slots_before) = self.recv.get(&stream_id).map_or((0, 0), |stream| {
            (stream.buffered_bytes(), stream.assembler.slots)
        });
        let initial_max_stream_data = self.initial_max_stream_data(stream_id);
        let result = self
            .recv
            .entry(stream_id)
            .or_insert_with(|| {
                let mut stream = RecvStreamState::with_max_buffered_data(
                    initial_max_stream_data,
                    self.max_recv_buffered_stream_data,
                );
                stream.flow.set_max_window(self.max_stream_receive_window);
                Box::new(stream)
            })
            .reset_at(final_size, reliable_size, error_code);
        let newly_accounted = match result {
            Ok(newly_accounted) => newly_accounted,
            Err(error) => {
                if is_new {
                    self.recv.remove(&stream_id);
                }
                return Err(error);
            }
        };
        let (buffered_after, slots_after) = self.recv.get(&stream_id).map_or((0, 0), |stream| {
            (stream.buffered_bytes(), stream.assembler.slots)
        });
        self.reassembly.release(slots_before - slots_after);
        self.recv_buffered_stream_data = self
            .recv_buffered_stream_data
            .saturating_sub(buffered_before.saturating_sub(buffered_after));
        if is_new && !self.locally_opened.contains(&stream_id) {
            self.accepted.push_back(stream_id);
        }
        self.collect_connection_release(stream_id);
        if self
            .recv
            .get(&stream_id)
            .is_some_and(|stream| stream.stopped)
        {
            self.close_recv_stream(stream_id);
        }
        Ok(newly_accounted)
    }

    fn initial_max_stream_data(&self, stream_id: StreamId) -> u64 {
        if stream_id.is_unidirectional() {
            self.initial_max_stream_data_uni
        } else if stream_id.initiator() == self.local_initiator {
            self.initial_max_stream_data_bidi_local
        } else {
            self.initial_max_stream_data_bidi_remote
        }
    }

    pub(crate) fn received_stream_data(&self, stream_id: StreamId) -> u64 {
        self.recv
            .get(&stream_id)
            .map_or(0, |stream| stream.flow.received())
    }

    fn close_recv_stream(&mut self, stream_id: StreamId) {
        if let Some(stream) = self.recv.remove(&stream_id) {
            self.recv_buffered_stream_data = self
                .recv_buffered_stream_data
                .saturating_sub(stream.buffered_bytes());
            self.reassembly.release(stream.assembler.slots);
            self.spare.recycle(stream);
        }
        self.accepted.retain(|accepted| *accepted != stream_id);
        self.locally_opened.remove(&stream_id);
        let stream_type = (stream_id.0.into_inner() & 0x03) as usize;
        let ordinal = stream_id.ordinal();
        self.closed_recv[stream_type].insert(ordinal, ordinal.saturating_add(1));
    }

    fn validate_new_recv_stream(&self, stream_id: StreamId) -> Result<()> {
        if stream_id.is_unidirectional() && stream_id.initiator() == self.local_initiator {
            return Err(CodecError::Transport(TransportErrorCode::StreamStateError));
        }
        if stream_id.initiator() == self.local_initiator {
            if !self.locally_opened.contains(&stream_id) {
                return Err(CodecError::Transport(TransportErrorCode::StreamStateError));
            }
        } else {
            let limit = if stream_id.is_unidirectional() {
                self.inbound_max_uni_streams
            } else {
                self.inbound_max_bidi_streams
            };
            if stream_id.ordinal() >= limit {
                return Err(CodecError::Transport(TransportErrorCode::StreamLimitError));
            }
        }
        if self.metadata_entries() >= self.reassembly.limit {
            return Err(CodecError::BufferLimitExceeded);
        }
        Ok(())
    }

    pub(crate) fn validate_peer_send_control(&self, stream_id: StreamId) -> Result<()> {
        if stream_id.is_unidirectional() {
            return Err(CodecError::Transport(TransportErrorCode::StreamStateError));
        }
        if self.recv.contains_key(&stream_id) || self.is_recv_stream_closed(stream_id) {
            return Ok(());
        }
        self.validate_new_recv_stream(stream_id)
    }

    fn accept_limit_update(&mut self, stream_id: StreamId) -> Option<(StreamLimitKind, u64)> {
        if stream_id.initiator() == self.local_initiator {
            return None;
        }
        let next_limit = stream_id.ordinal().saturating_add(2);
        if stream_id.is_unidirectional() {
            if next_limit > self.inbound_max_uni_streams {
                self.inbound_max_uni_streams = next_limit;
                return Some((StreamLimitKind::Uni, next_limit));
            }
        } else if next_limit > self.inbound_max_bidi_streams {
            self.inbound_max_bidi_streams = next_limit;
            return Some((StreamLimitKind::Bidi, next_limit));
        }
        None
    }
}

impl Default for StreamMap {
    fn default() -> Self {
        Self::new(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_reassembly_limits_and_reuses_fragment_slots() {
        let mut recv = RecvAssembler::default();
        let limit = MAX_REASSEMBLY_SLOTS_PER_STREAM as u64;
        for offset in 0..limit {
            recv.insert(offset, &b"x"[..], false).unwrap();
        }
        assert_eq!(
            recv.insert(limit, &b"y"[..], true),
            Err(CodecError::BufferLimitExceeded)
        );
        assert_eq!(recv.final_offset(), None);
        let mut cursor = 0;
        while recv.read_ordered(&mut cursor, 1).is_some() {}
        assert_eq!(cursor, limit);
        assert_eq!(recv.slots, 0);
        recv.insert(limit, &b"y"[..], true).unwrap();
        assert!(recv.read_ordered(&mut cursor, 1).unwrap().fin);
    }

    #[test]
    fn overlapping_delivery_and_buffered_ranges_preserve_validation() {
        let mut recv = RecvAssembler::default();
        recv.insert(2, &b"cd"[..], false).unwrap();
        recv.read_unordered(2).unwrap();
        for i in [8, 5, 11] {
            recv.insert(i, &b"abcdefghijkl"[i as usize..i as usize + 1], false)
                .unwrap();
        }
        let before = recv.clone();
        assert_eq!(
            recv.insert(0, &b"abcdefghijkX"[..], true),
            Err(CodecError::Transport(TransportErrorCode::StreamStateError))
        );
        assert_eq!(recv, before);
        assert_eq!(recv.insert(0, &b"abcdefghijkl"[..], true), Ok(7));
        let mut data = Vec::new();
        while let Some(chunk) = recv.read_unordered(1) {
            data.extend_from_slice(&chunk.bytes);
        }
        assert_eq!(data, b"abefghijkl");
        assert_eq!(recv.slots, 0);
    }

    #[test]
    fn interleaved_retransmissions_and_unordered_reads_deliver_each_byte_once() {
        let source: Vec<u8> = (0..128).collect();
        let mut recv = RecvAssembler::default();
        let mut accepted = [false; 128];
        let mut delivered = [false; 128];
        let mut seed = 0x5eed_u64;
        for step in 0..500 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let start = (seed as usize) % source.len();
            let end = (start + 1 + ((seed >> 32) as usize % 16)).min(source.len());
            let newly_accounted = recv
                .insert(
                    start as u64,
                    Bytes::copy_from_slice(&source[start..end]),
                    false,
                )
                .unwrap();
            let expected_new = accepted[start..end].iter().filter(|seen| !**seen).count();
            assert_eq!(newly_accounted as usize, expected_new, "step {step}");
            accepted[start..end].fill(true);
            if step % 3 == 0
                && let Some(chunk) = recv.read_unordered(1 + step % 7)
            {
                for (index, byte) in chunk.bytes.iter().enumerate() {
                    let offset = chunk.offset as usize + index;
                    assert_eq!(*byte, source[offset]);
                    assert!(!std::mem::replace(&mut delivered[offset], true));
                }
            }
        }
        while let Some(chunk) = recv.read_unordered(8) {
            for (index, byte) in chunk.bytes.iter().enumerate() {
                let offset = chunk.offset as usize + index;
                assert_eq!(*byte, source[offset]);
                assert!(!std::mem::replace(&mut delivered[offset], true));
            }
        }
        assert_eq!(accepted, delivered);
        assert_eq!(recv.slots, recv.delivered.len());
    }

    #[test]
    fn reset_releases_only_discarded_reassembly_slots() {
        let mut streams = StreamMap::new(64);
        let id = StreamId(VarInt::from_u32(1));
        let code = VarInt::from_u32(42);
        streams
            .receive_stream_frame(id, 0, &b"ab"[..], false)
            .unwrap();
        streams
            .receive_stream_frame(id, 3, &b"de"[..], false)
            .unwrap();
        streams.reset_stream_at(id, 5, 2, code).unwrap();
        assert_eq!(streams.reassembly.used, 1);
        streams.reset_stream(id, 5, code).unwrap();
        assert_eq!(streams.reassembly.used, 0);
        streams.stop_recv_stream(id).unwrap();
        assert_eq!(streams.reassembly.used, 0);
    }

    #[test]
    fn unordered_history_obeys_the_connection_metadata_limit() {
        let mut streams = StreamMap::new(64);
        streams.set_max_metadata_entries(2);
        let a = StreamId(VarInt::from_u32(1));
        let b = StreamId(VarInt::from_u32(5));
        streams
            .receive_stream_frame(a, 2, &b"ab"[..], false)
            .unwrap();
        assert_eq!(
            streams
                .read_unordered_with_flow_update(a, 1)
                .unwrap()
                .0
                .bytes,
            &b"a"[..]
        );
        assert_eq!(
            streams
                .read_unordered_with_flow_update(a, 1)
                .unwrap()
                .0
                .bytes,
            &b"b"[..]
        );
        streams
            .receive_stream_frame(b, 3, &b"cd"[..], false)
            .unwrap();
        streams.read_unordered_with_flow_update(b, 2).unwrap();
        assert_eq!(streams.recv_buffered_stream_data(), 0);
        let before = streams.clone();
        assert_eq!(streams.receive_stream_frame(a, 2, &b"ab"[..], false), Ok(0));
        assert_eq!(
            streams.receive_stream_frame(a, 6, &b"ef"[..], true),
            Err(CodecError::BufferLimitExceeded)
        );
        assert_eq!(streams, before);
        streams.stop_recv_stream(b).unwrap();
        streams
            .receive_stream_frame(a, 0, &b"xy"[..], false)
            .unwrap();
        streams.read_unordered_with_flow_update(a, 2).unwrap();
        assert_eq!(streams.recv_stream(a).unwrap().read_offset(), 4);
        streams
            .receive_stream_frame(a, 6, &b"ef"[..], true)
            .unwrap();
    }

    #[test]
    fn reassembly_admission_counts_all_new_fragments_before_commit() {
        let mut streams = StreamMap::new(64);
        streams.set_max_metadata_entries(2);
        let id = StreamId(VarInt::from_u32(1));
        streams
            .receive_stream_frame(id, 2, &b"cd"[..], false)
            .unwrap();
        let before = streams.clone();
        assert_eq!(
            streams.receive_stream_frame(id, 0, &b"abcdef"[..], true),
            Err(CodecError::BufferLimitExceeded)
        );
        assert_eq!(streams, before);
        streams
            .receive_stream_frame(id, 0, &b"abcd"[..], false)
            .unwrap();
        assert_eq!(streams.read_ordered(id, 2).unwrap().bytes, &b"ab"[..]);
        streams
            .receive_stream_frame(id, 4, &b"ef"[..], true)
            .unwrap();
        assert_eq!(streams.read_ordered(id, 2).unwrap().bytes, &b"cd"[..]);
        assert!(streams.read_ordered(id, 2).unwrap().fin);
    }

    #[test]
    fn ordered_gap_fill_advances_past_already_delivered_bytes() {
        let mut stream = RecvStreamState::new(16);
        stream.insert_frame(2, &b"cd"[..], false).unwrap();
        assert_eq!(
            stream.read_unordered_with_flow_update(2).unwrap().0.offset,
            2
        );
        stream.insert_frame(0, &b"abcdef"[..], true).unwrap();
        assert_eq!(stream.read_ordered(2).unwrap().bytes, &b"ab"[..]);
        assert_eq!(stream.read_offset(), 4);
        let end = stream.read_ordered(2).unwrap();
        assert_eq!(end.bytes, &b"ef"[..]);
        assert!(end.fin);
        assert_eq!(stream.delivered(), 6);
        assert_eq!(stream.take_connection_release(), 6);
    }

    #[test]
    fn reliable_reset_after_unordered_delivery_does_not_wait_for_consumed_bytes() {
        let mut stream = RecvStreamState::new(20);
        stream
            .insert_frame(3, Bytes::from_static(b"der"), false)
            .unwrap();
        assert_eq!(
            stream.read_unordered_with_flow_update(3).unwrap().0.offset,
            3
        );
        stream.reset_at(10, 6, VarInt::from_u32(42)).unwrap();
        assert_eq!(stream.reset_error(), None);
        stream
            .insert_frame(0, Bytes::from_static(b"hea"), false)
            .unwrap();
        let chunk = stream.read_unordered_with_flow_update(3).unwrap().0;
        assert_eq!(&chunk.bytes[..], b"hea");
        assert!(!chunk.fin);
        assert_eq!(stream.reset_error(), Some(VarInt::from_u32(42)));
        assert_eq!(stream.take_connection_release(), 10);
    }

    #[test]
    fn reordered_reliable_reset_cannot_resurrect_an_ordinary_reset() {
        for reliable_first in [true, false] {
            let mut stream = RecvStreamState::new(20);
            if reliable_first {
                stream.reset_at(10, 6, VarInt::from_u32(42)).unwrap();
            }
            stream.reset(10, VarInt::from_u32(42)).unwrap();
            stream.reset_at(10, 6, VarInt::from_u32(42)).unwrap();
            assert_eq!(stream.reset_error(), Some(VarInt::from_u32(42)));
            assert_eq!(stream.reliable_size(), None);
            assert_eq!(stream.take_connection_release(), 10);
            assert!(stream.reset_at(10, 6, VarInt::from_u32(99)).is_err());
            assert!(stream.reset(10, VarInt::from_u32(99)).is_err());
            assert_eq!(stream.reset_error(), Some(VarInt::from_u32(42)));
        }
    }

    #[test]
    fn reliable_reset_at_final_size_preserves_error_until_stop() {
        for ordered in [true, false] {
            for reset_first in [true, false] {
                for final_size in [0, 6, 10] {
                    let mut streams = StreamMap::new(32);
                    let id = StreamId(VarInt::from_u32(3));
                    let prefix = b"header";
                    let reliable_size = final_size.min(prefix.len() as u64);
                    if reset_first {
                        streams
                            .reset_stream_at(id, final_size, reliable_size, VarInt::from_u32(42))
                            .unwrap();
                    }
                    if reliable_size != 0 {
                        // Deliver out of order and consume the reliable prefix in
                        // fragments, including through the unordered API.
                        streams
                            .receive_stream_frame(id, 3, Bytes::from_static(b"der"), false)
                            .unwrap();
                        streams
                            .receive_stream_frame(id, 0, Bytes::from_static(b"hea"), false)
                            .unwrap();
                    }
                    if !reset_first {
                        streams
                            .reset_stream_at(id, final_size, reliable_size, VarInt::from_u32(42))
                            .unwrap();
                    }
                    assert_eq!(streams.accept_recv_stream(), Some(id));
                    let mut received = Vec::new();
                    while received.len() < reliable_size as usize {
                        assert_eq!(streams.recv_stream(id).unwrap().reset_error(), None);
                        let chunk = if ordered {
                            streams.read_ordered(id, 2).unwrap()
                        } else {
                            streams.read_unordered_with_flow_update(id, 2).unwrap().0
                        };
                        assert!(
                            !chunk.fin,
                            "a reliable reset must not report a graceful FIN"
                        );
                        received.extend_from_slice(&chunk.bytes);
                    }
                    assert_eq!(received, &prefix[..reliable_size as usize]);
                    assert_eq!(
                        streams.recv_stream(id).unwrap().reset_error(),
                        Some(VarInt::from_u32(42))
                    );
                    assert!(!streams.is_recv_stream_closed(id));
                    assert_eq!(streams.recv_buffered_stream_data, 0);
                    assert_eq!(streams.take_connection_release(), final_size);
                    streams.stop_recv_stream(id).unwrap();
                    assert!(streams.is_recv_stream_closed(id));
                    assert_eq!(streams.recv_stream_count(), 0);
                    assert_eq!(streams.take_connection_release(), 0);
                }
            }
        }
    }

    #[test]
    fn chunk_queue_preserves_order_during_promotion_and_reuse() {
        let mut queue = ChunkQueue::default();
        queue.push_back(2);
        assert!(matches!(queue, ChunkQueue::One(2)));
        queue.push_front(1);
        queue.push_back(3);
        assert_eq!(queue.pop_front(), Some(1));
        queue.retain_mut(|n| *n != 2);
        assert_eq!(queue, ChunkQueue::One(3));
        assert_eq!(queue.pop_front(), Some(3));
        assert_eq!(queue, ChunkQueue::Empty);
        queue.push_front(4);
        assert_eq!(queue.pop_front(), Some(4));
        assert!(queue.is_empty());
    }

    #[test]
    fn send_buffer_respects_flow_control_and_fin() {
        let mut flow = SendFlowController::new(5);
        let mut send = SendBuffer::default();
        send.write(b"hello world").unwrap();

        let first = send.poll_frame(&mut flow, 16).unwrap();
        assert_eq!(first.offset, 0);
        assert_eq!(first.bytes.as_ref(), b"hello");
        assert!(!first.fin);
        assert!(send.poll_frame(&mut flow, 16).is_none());

        flow.increase_limit(11);
        send.finish();
        let second = send.poll_frame(&mut flow, 16).unwrap();
        assert_eq!(second.offset, 5);
        assert_eq!(second.bytes.as_ref(), b" world");
        assert!(second.fin);
    }

    #[test]
    fn aligned_writes_preserve_bytes_across_credit_and_frame_size_changes() {
        let data: Vec<_> = (0..SEND_BUFFER_CHUNK_SIZE * 3 + 49)
            .map(|n| (n % 251) as u8)
            .collect();
        let mut send = SendBuffer::default();
        send.write_aligned(&data, 1388).unwrap();
        assert_eq!(send.chunks.front().unwrap().len() % 1388, 0);
        send.finish();
        let mut flow = SendFlowController::new(101);
        let first = send.poll_frame(&mut flow, 1388).unwrap();
        assert_eq!(first.bytes.as_ref(), &data[..101]);
        assert!(send.poll_frame(&mut flow, 1388).is_none());
        flow.increase_limit(data.len() as u64);
        let mut offset = 101;
        while let Some(chunk) = send.poll_frame(&mut flow, 1136) {
            assert_eq!(chunk.offset, offset as u64);
            let end = offset + chunk.bytes.len();
            assert_eq!(chunk.bytes.as_ref(), &data[offset..end]);
            assert_eq!(chunk.fin, end == data.len());
            offset = end;
        }
        assert_eq!(offset, data.len());
    }

    #[test]
    fn send_buffer_chunks_large_writes_and_truncates_reliable_reset() {
        let payload = vec![0x5a; SEND_BUFFER_CHUNK_SIZE * 2 + 17];
        let mut send = SendBuffer::default();
        send.write(&payload).unwrap();
        assert_eq!(send.chunks.iter().count(), 3);
        assert_eq!(send.queued_len(), payload.len());

        let mut flow = SendFlowController::new(payload.len() as u64);
        let first = send
            .poll_frame(&mut flow, SEND_BUFFER_CHUNK_SIZE + 7)
            .unwrap();
        assert_eq!(first.bytes.as_ref(), &payload[..SEND_BUFFER_CHUNK_SIZE + 7]);

        let reliable_size = (SEND_BUFFER_CHUNK_SIZE + 12) as u64;
        let (final_size, discarded) = send.prepare_reliable_reset(reliable_size).unwrap();
        assert_eq!(final_size, payload.len() as u64);
        assert_eq!(discarded, payload.len() - SEND_BUFFER_CHUNK_SIZE - 12);
        assert_eq!(send.queued_len(), 5);

        let tail = send.poll_frame(&mut flow, usize::MAX).unwrap();
        assert_eq!(tail.offset, (SEND_BUFFER_CHUNK_SIZE + 7) as u64);
        assert_eq!(tail.bytes.as_ref(), &[0x5a; 5]);
    }

    #[test]
    fn send_buffer_adapts_chunk_capacity_to_small_writes() {
        let mut send = SendBuffer::default();
        send.write(&[0x5a; 32]).unwrap();
        assert_eq!(send.chunks.iter().count(), 1);
        assert_eq!(
            send.chunks.front().unwrap().capacity(),
            MIN_SEND_BUFFER_CHUNK_SIZE
        );

        for _ in 0..31 {
            send.write(&[0x5a; 32]).unwrap();
        }
        assert_eq!(send.queued_len(), 1024);
        assert_eq!(send.chunks.iter().count(), 1);
        assert_eq!(send.chunks.front().unwrap().capacity(), 1024);
    }

    #[test]
    fn send_buffer_slices_frames_without_copying_within_a_chunk() {
        let payload = [0x5a; 4096];
        let mut send = SendBuffer::default();
        send.write(&payload).unwrap();
        let buffered_ptr = send.chunks.front().unwrap().as_ptr();
        let mut flow = SendFlowController::new(payload.len() as u64);

        let frame = send.poll_frame(&mut flow, 1200).unwrap();

        assert_eq!(frame.bytes.len(), 1200);
        assert_eq!(frame.bytes.as_ptr(), buffered_ptr);
        assert_eq!(send.queued_len(), payload.len() - 1200);
    }

    #[test]
    fn recv_assembler_trims_duplicate_overlap() {
        let mut recv = RecvAssembler::default();
        recv.insert(0, b"hello".to_vec(), false).unwrap();
        recv.insert(3, b"lo world".to_vec(), true).unwrap();

        let mut offset = 0;
        let first = recv.read_ordered(&mut offset, 16).unwrap();
        let second = recv.read_ordered(&mut offset, 16).unwrap();

        assert_eq!(first.offset, 0);
        assert_eq!(first.bytes.as_ref(), b"hello");
        assert!(!first.fin);
        assert_eq!(second.offset, 5);
        assert_eq!(second.bytes.as_ref(), b" world");
        assert!(second.fin);
    }

    #[test]
    fn recv_assembler_keeps_in_order_chunks_out_of_sparse_storage() {
        let mut recv = RecvAssembler::default();
        for offset in 0..64 {
            recv.insert(offset, vec![offset as u8], offset == 63)
                .unwrap();
        }

        assert_eq!(recv.contiguous_chunks.iter().count(), 64);
        assert!(recv.sparse_chunks.is_empty());

        let mut offset = 0;
        for expected in 0..64 {
            let chunk = recv.read_ordered(&mut offset, 1).unwrap();
            assert_eq!(chunk.offset, expected);
            assert_eq!(chunk.bytes.as_ref(), &[expected as u8]);
            assert_eq!(chunk.fin, expected == 63);
        }
    }

    #[test]
    fn recv_assembler_moves_gap_fragments_into_contiguous_storage_when_bridged() {
        let mut recv = RecvAssembler::default();
        recv.insert(0, b"ab".to_vec(), false).unwrap();
        recv.insert(4, b"ef".to_vec(), true).unwrap();
        assert_eq!(recv.contiguous_chunks.iter().count(), 1);
        assert_eq!(recv.sparse_chunks.len(), 1);

        recv.insert(2, b"cd".to_vec(), false).unwrap();
        assert_eq!(recv.contiguous_chunks.iter().count(), 3);
        assert!(recv.sparse_chunks.is_empty());

        let mut offset = 0;
        for expected in [b"ab".as_slice(), b"cd", b"ef"] {
            assert_eq!(
                recv.read_ordered(&mut offset, 2).unwrap().bytes.as_ref(),
                expected
            );
        }
        assert_eq!(offset, 6);
    }

    #[test]
    fn recv_assembler_rejects_conflicting_overlap() {
        let mut recv = RecvAssembler::default();
        recv.insert(0, b"hello".to_vec(), false).unwrap();

        let err = recv.insert(3, b"xx".to_vec(), false).unwrap_err();
        assert_eq!(
            err,
            CodecError::Transport(TransportErrorCode::StreamStateError)
        );
    }

    #[test]
    fn recv_assembler_rejects_inconsistent_final_offset() {
        let mut recv = RecvAssembler::default();
        recv.insert(0, b"hello".to_vec(), true).unwrap();

        let err = recv.insert(0, b"hello!".to_vec(), true).unwrap_err();
        assert_eq!(
            err,
            CodecError::Transport(TransportErrorCode::FinalSizeError)
        );
    }

    #[test]
    fn recv_assembler_bounds_buffered_stream_data() {
        let mut recv = RecvAssembler::new(8);
        recv.insert(8, b"abcd".to_vec(), false).unwrap();
        recv.insert(12, b"efgh".to_vec(), false).unwrap();

        let err = recv.insert(16, b"!".to_vec(), false).unwrap_err();
        assert_eq!(
            err,
            CodecError::Transport(TransportErrorCode::FlowControlError)
        );
        assert_eq!(recv.buffered_bytes(), 8);
    }

    #[test]
    fn recv_assembler_does_not_charge_duplicate_data_against_buffer() {
        let mut recv = RecvAssembler::new(8);
        recv.insert(0, b"abcdef".to_vec(), false).unwrap();
        recv.insert(2, b"cdef".to_vec(), false).unwrap();
        recv.insert(6, b"gh".to_vec(), false).unwrap();

        assert_eq!(recv.buffered_bytes(), 8);
    }

    #[test]
    fn recv_assembler_releases_buffer_budget_after_reads() {
        let mut recv = RecvAssembler::new(4);
        recv.insert(0, b"abcd".to_vec(), false).unwrap();

        let mut offset = 0;
        let chunk = recv.read_ordered(&mut offset, 2).unwrap();
        assert_eq!(chunk.bytes.as_ref(), b"ab");
        assert_eq!(recv.buffered_bytes(), 2);

        recv.insert(4, b"ef".to_vec(), false).unwrap();
        assert_eq!(recv.buffered_bytes(), 4);
    }

    #[test]
    fn recv_assembler_trims_retransmissions_over_ordered_delivered_data() {
        let mut recv = RecvAssembler::new(16);
        recv.insert(0, b"abcd".to_vec(), false).unwrap();
        let mut offset = 0;
        assert_eq!(
            recv.read_ordered(&mut offset, 16).unwrap().bytes.as_ref(),
            b"abcd"
        );

        assert_eq!(recv.insert(0, b"abcdefgh".to_vec(), true).unwrap(), 4);
        assert_eq!(recv.buffered_bytes(), 4);
        let tail = recv.read_ordered(&mut offset, 16).unwrap();
        assert_eq!(tail.offset, 4);
        assert_eq!(tail.bytes.as_ref(), b"efgh");
        assert!(tail.fin);
        assert_eq!(recv.buffered_bytes(), 0);
    }

    #[test]
    fn filling_a_gap_absorbs_sparse_deliveries_into_the_prefix() {
        let mut recv = RecvAssembler::new(32);
        recv.insert(3, b"def".to_vec(), false).unwrap();
        assert_eq!(recv.read_unordered(3).unwrap().bytes.as_ref(), b"def");
        assert_eq!(recv.insert(0, b"abcdefghi".to_vec(), true).unwrap(), 6);
        assert_eq!(recv.read_unordered(3).unwrap().bytes.as_ref(), b"abc");
        assert_eq!(recv.delivered_prefix, 6);
        assert!(recv.delivered.is_empty());
        assert_eq!(recv.read_unordered(3).unwrap().bytes.as_ref(), b"ghi");
        assert_eq!(recv.delivered_prefix, 9);
        assert_eq!(recv.insert(0, b"abcdefghi".to_vec(), true).unwrap(), 0);
        assert!(recv.read_unordered(3).is_none());
    }

    #[test]
    fn recv_assembler_does_not_redeliver_unordered_retransmissions() {
        let mut recv = RecvAssembler::new(16);
        recv.insert(4, b"efgh".to_vec(), false).unwrap();
        let first = recv.read_unordered(16).unwrap();
        assert_eq!(first.offset, 4);
        assert_eq!(first.bytes.as_ref(), b"efgh");

        assert_eq!(recv.insert(4, b"efgh".to_vec(), false).unwrap(), 0);
        assert!(recv.read_unordered(16).is_none());
        assert_eq!(recv.buffered_bytes(), 0);
    }

    #[test]
    fn recv_flow_control_rejects_data_past_limit() {
        let mut flow = RecvFlowController::new(5);
        flow.validate_frame(0, 5).unwrap();

        let err = flow.validate_frame(5, 1).unwrap_err();
        assert_eq!(
            err,
            CodecError::Transport(TransportErrorCode::FlowControlError)
        );
    }

    #[test]
    fn recv_flow_control_accounts_u64_credit_without_usize_conversion() {
        let mut flow = RecvFlowController::new(u64::MAX);

        flow.add_received(u64::MAX).unwrap();
        assert_eq!(flow.received(), u64::MAX);
        assert_eq!(flow.add_received(1), Err(CodecError::ValueOutOfBounds));
    }

    #[test]
    fn receive_window_auto_tunes_for_sustained_consumption_within_rtt() {
        let start = Instant::now();
        let mut flow = RecvFlowController::new(8);
        flow.set_max_window(32);

        assert_eq!(flow.release(4, start, Duration::from_millis(20)), Some(12));
        assert_eq!(flow.window(), 8);
        assert_eq!(
            flow.release(
                4,
                start + Duration::from_millis(10),
                Duration::from_millis(20),
            ),
            Some(24)
        );
        assert_eq!(flow.window(), 16);

        flow.release(
            8,
            start + Duration::from_millis(15),
            Duration::from_millis(20),
        );
        assert_eq!(flow.window(), 32);
    }

    #[test]
    fn recv_stream_state_delivers_ordered_chunks() {
        let mut recv = RecvStreamState::new(32);
        recv.insert_frame(5, b" world".to_vec(), true).unwrap();
        assert!(recv.read_ordered(64).is_none());
        recv.insert_frame(0, b"hello".to_vec(), false).unwrap();

        let first = recv.read_ordered(64).unwrap();
        let second = recv.read_ordered(64).unwrap();
        assert_eq!(first.bytes.as_ref(), b"hello");
        assert!(!first.fin);
        assert_eq!(second.bytes.as_ref(), b" world");
        assert!(second.fin);
    }

    #[test]
    fn recv_stream_state_uses_configured_buffer_limit() {
        let mut recv = RecvStreamState::with_max_buffered_data(32, 4);
        recv.insert_frame(0, b"abcd".to_vec(), false).unwrap();

        let err = recv.insert_frame(4, b"e".to_vec(), false).unwrap_err();
        assert_eq!(
            err,
            CodecError::Transport(TransportErrorCode::FlowControlError)
        );
    }

    #[test]
    fn stream_map_enforces_aggregate_receive_buffer_limit() {
        let mut streams = StreamMap::new(32);
        streams.set_max_recv_buffered_stream_data(8);
        streams.set_max_recv_buffered_stream_data_per_connection(6);
        let first = StreamId(VarInt::from_u32(1));
        let second = StreamId(VarInt::from_u32(5));

        streams
            .receive_stream_frame(first, 0, b"1234".to_vec(), false)
            .unwrap();
        assert_eq!(streams.recv_buffered_stream_data(), 4);
        assert_eq!(
            streams.receive_stream_frame(second, 0, b"567".to_vec(), false),
            Err(CodecError::Transport(TransportErrorCode::FlowControlError))
        );
        assert!(streams.recv_stream(second).is_none());
        assert_eq!(streams.recv_buffered_stream_data(), 4);

        streams
            .receive_stream_frame(first, 0, b"1234".to_vec(), false)
            .unwrap();
        assert_eq!(streams.recv_buffered_stream_data(), 4);

        let chunk = streams.read_ordered_with_flow_update(first, 2).unwrap().0;
        assert_eq!(chunk.bytes.as_ref(), b"12");
        assert_eq!(streams.recv_buffered_stream_data(), 2);

        streams
            .receive_stream_frame(second, 0, b"5678".to_vec(), false)
            .unwrap();
        assert_eq!(streams.recv_buffered_stream_data(), 6);
    }

    #[test]
    fn stopping_and_resetting_streams_release_aggregate_receive_budget() {
        let mut streams = StreamMap::new(32);
        streams.set_max_recv_buffered_stream_data_per_connection(4);
        let stopped = StreamId(VarInt::from_u32(1));
        let reset = StreamId(VarInt::from_u32(5));

        streams
            .receive_stream_frame(stopped, 0, b"1234".to_vec(), false)
            .unwrap();
        streams.stop_recv_stream(stopped).unwrap();
        assert_eq!(streams.recv_buffered_stream_data(), 0);

        streams
            .receive_stream_frame(reset, 0, b"5678".to_vec(), false)
            .unwrap();
        streams.reset_stream(reset, 4, VarInt::from_u32(9)).unwrap();
        assert_eq!(streams.recv_buffered_stream_data(), 0);
    }

    #[test]
    fn reset_rejects_final_size_below_received_stream_offset() {
        let mut recv = RecvStreamState::new(32);
        recv.insert_frame(4, b"data".to_vec(), false).unwrap();

        assert_eq!(
            recv.reset(7, VarInt::ZERO),
            Err(CodecError::Transport(TransportErrorCode::FinalSizeError))
        );
        assert_eq!(recv.buffered_bytes(), 4);
        assert_eq!(recv.reset_error(), None);
    }

    #[test]
    fn fin_rejects_final_size_below_previously_received_stream_offset() {
        let mut recv = RecvStreamState::new(32);
        recv.insert_frame(0, b"12345678".to_vec(), false).unwrap();
        assert_eq!(recv.read_ordered(32).unwrap().bytes.as_ref(), b"12345678");

        assert_eq!(
            recv.insert_frame(4, Vec::new(), true),
            Err(CodecError::Transport(TransportErrorCode::FinalSizeError))
        );
        assert_eq!(recv.final_offset(), None);
    }

    #[test]
    fn recv_assembler_delivers_unordered_chunks() {
        let mut recv = RecvAssembler::default();
        recv.insert(5, b"world".to_vec(), true).unwrap();
        recv.insert(0, b"hello".to_vec(), false).unwrap();

        let first = recv.read_unordered(5).unwrap();
        let second = recv.read_unordered(5).unwrap();

        assert_eq!(first.offset, 0);
        assert_eq!(first.bytes.as_ref(), b"hello");
        assert!(!first.fin);
        assert_eq!(second.offset, 5);
        assert_eq!(second.bytes.as_ref(), b"world");
        assert!(second.fin);
    }

    #[test]
    fn stream_map_queues_new_recv_streams_once() {
        let mut streams = StreamMap::new(64);
        let stream_id = StreamId(VarInt::from_u32(1));
        streams
            .receive_stream_frame(stream_id, 0, b"hello".to_vec(), false)
            .unwrap();
        streams
            .receive_stream_frame(stream_id, 5, b" world".to_vec(), true)
            .unwrap();

        assert_eq!(streams.accept_recv_stream(), Some(stream_id));
        assert_eq!(streams.accept_recv_stream(), None);
        assert_eq!(
            streams.read_ordered(stream_id, 64).unwrap().bytes.as_ref(),
            b"hello"
        );
        assert_eq!(
            streams.read_ordered(stream_id, 64).unwrap().bytes.as_ref(),
            b" world"
        );
    }

    #[test]
    fn completed_receive_streams_are_reclaimed_into_compact_ranges() {
        let mut streams = StreamMap::new(64);
        for raw_id in [1, 5] {
            let stream_id = StreamId(VarInt::from_u32(raw_id));
            streams
                .receive_stream_frame(stream_id, 0, b"done".to_vec(), true)
                .unwrap();
            assert_eq!(streams.accept_recv_stream(), Some(stream_id));
            let (chunk, limit_update) = streams
                .read_ordered_with_flow_update(stream_id, 64)
                .unwrap();
            assert_eq!(chunk.bytes.as_ref(), b"done");
            assert!(chunk.fin);
            assert_eq!(limit_update, None);
            assert!(streams.is_recv_stream_closed(stream_id));
        }

        assert_eq!(streams.recv_stream_count(), 0);
        assert_eq!(streams.closed_recv_stream_range_count(), 1);

        let closed = StreamId(VarInt::from_u32(1));
        assert_eq!(
            streams
                .receive_stream_frame(closed, 4, b"late".to_vec(), true)
                .unwrap(),
            0
        );
        assert_eq!(streams.reset_stream(closed, 8, VarInt::ZERO).unwrap(), 0);
        assert_eq!(streams.recv_stream_count(), 0);
        assert_eq!(streams.accept_recv_stream(), None);
    }

    #[test]
    fn reset_only_stream_is_accepted_once() {
        let mut streams = StreamMap::new(32);
        let stream_id = StreamId(VarInt::from_u32(1));

        streams
            .reset_stream(stream_id, 0, VarInt::from_u32(42))
            .unwrap();

        assert_eq!(streams.accept_recv_stream(), Some(stream_id));
        assert_eq!(streams.accept_recv_stream(), None);
        assert_eq!(
            streams.recv_stream(stream_id).unwrap().reset_error(),
            Some(VarInt::from_u32(42))
        );
    }

    #[test]
    fn locally_initiated_bidirectional_stream_is_not_accepted_as_incoming() {
        let mut streams = StreamMap::new(32);
        let stream_id = StreamId(VarInt::ZERO);
        streams.register_local_stream(stream_id).unwrap();

        streams
            .receive_stream_frame(stream_id, 0, b"response".to_vec(), false)
            .unwrap();

        assert_eq!(streams.accept_recv_stream(), None);
        assert_eq!(
            streams.read_ordered(stream_id, 32).unwrap().bytes.as_ref(),
            b"response"
        );
    }

    #[test]
    fn reset_on_locally_initiated_bidirectional_stream_is_not_accepted() {
        let mut streams = StreamMap::new(32);
        let stream_id = StreamId(VarInt::ZERO);
        streams.register_local_stream(stream_id).unwrap();

        streams
            .reset_stream(stream_id, 0, VarInt::from_u32(42))
            .unwrap();

        assert_eq!(streams.accept_recv_stream(), None);
        assert_eq!(
            streams.recv_stream(stream_id).unwrap().reset_error(),
            Some(VarInt::from_u32(42))
        );
    }

    #[test]
    fn recycled_receive_state_drops_offsets_credit_and_previous_limits() {
        let mut streams = StreamMap::new(8);
        let first = StreamId(VarInt::from_u32(1));
        let second = StreamId(VarInt::from_u32(5));
        streams
            .receive_stream_frame(first, 0, &b"first"[..], true)
            .unwrap();
        assert_eq!(streams.accept_recv_stream(), Some(first));
        assert!(streams.read_ordered(first, 8).unwrap().fin);
        assert_eq!(streams.spare.0.len(), 1);
        assert_eq!(streams, streams.clone());
        assert_eq!(streams.take_connection_release(), 5);

        streams.set_max_recv_buffered_stream_data(2);
        assert!(
            streams
                .receive_stream_frame(second, 0, &b"too long"[..], true)
                .is_err()
        );
        assert!(streams.recv_stream(second).is_none());
        assert_eq!(streams.accept_recv_stream(), None);
        assert_eq!(streams.take_connection_release(), 0);
        streams
            .receive_stream_frame(second, 0, &b"ok"[..], true)
            .unwrap();
        assert_eq!(streams.accept_recv_stream(), Some(second));
        let chunk = streams.read_ordered(second, 8).unwrap();
        assert_eq!(chunk.bytes, &b"ok"[..]);
        assert!(chunk.fin);
        assert_eq!(streams.take_connection_release(), 2);
    }

    #[test]
    fn stream_map_accepts_matching_stream_without_dropping_others() {
        let mut streams = StreamMap::new(64);
        let bidi = StreamId(VarInt::from_u32(1));
        let uni = StreamId(VarInt::from_u32(3));
        streams
            .receive_stream_frame(bidi, 0, b"bidi".to_vec(), false)
            .unwrap();
        streams
            .receive_stream_frame(uni, 0, b"uni".to_vec(), false)
            .unwrap();

        assert_eq!(
            streams.accept_recv_stream_where(|stream_id| stream_id.0.into_inner() & 0x02 != 0),
            Some(uni)
        );
        assert_eq!(streams.accept_recv_stream(), Some(bidi));
    }

    #[test]
    fn stream_map_rejects_peer_initiated_streams_past_configured_limit() {
        let mut streams = StreamMap::new(64);
        streams.configure_inbound_stream_limits(StreamInitiator::Client, 1, 1);
        let first_server_bidi = StreamId(VarInt::from_u32(1));
        let second_server_bidi = StreamId(VarInt::from_u32(5));
        let first_server_uni = StreamId(VarInt::from_u32(3));
        let second_server_uni = StreamId(VarInt::from_u32(7));

        streams
            .receive_stream_frame(first_server_bidi, 0, b"bidi".to_vec(), false)
            .unwrap();
        assert_eq!(
            streams
                .receive_stream_frame(second_server_bidi, 0, b"bidi".to_vec(), false)
                .unwrap_err(),
            CodecError::Transport(TransportErrorCode::StreamLimitError)
        );

        streams
            .receive_stream_frame(first_server_uni, 0, b"uni".to_vec(), false)
            .unwrap();
        assert_eq!(
            streams
                .receive_stream_frame(second_server_uni, 0, b"uni".to_vec(), false)
                .unwrap_err(),
            CodecError::Transport(TransportErrorCode::StreamLimitError)
        );
    }

    #[test]
    fn stream_map_does_not_apply_inbound_limit_to_local_initiated_streams() {
        let mut streams = StreamMap::new(64);
        streams.configure_inbound_stream_limits(StreamInitiator::Client, 0, 0);
        let client_bidi = StreamId(VarInt::from_u32(0));

        streams.register_local_stream(client_bidi).unwrap();
        streams
            .receive_stream_frame(client_bidi, 0, b"response".to_vec(), false)
            .unwrap();

        assert_eq!(streams.accept_recv_stream(), None);
    }

    #[test]
    fn stream_map_rejects_peer_data_on_local_initiated_unidirectional_stream() {
        let mut streams = StreamMap::new(64);
        streams.configure_inbound_stream_limits(StreamInitiator::Client, 100, 100);

        let err = streams
            .receive_stream_frame(StreamId(VarInt::from_u32(2)), 0, b"invalid".to_vec(), false)
            .unwrap_err();

        assert_eq!(
            err,
            CodecError::Transport(TransportErrorCode::StreamStateError)
        );
    }
}
