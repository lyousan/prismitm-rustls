//! Bounded RFC 8879 certificate decompressors for DFM (ADR-0026 / C-07).
//!
//! Enforces:
//! - Zlib: streaming inflate requiring `Status::StreamEnd`, exact output length,
//!   and 100% consumption of compressed input bytes (zero trailing bytes).
//! - Brotli: strict RFC 7932 decoding (`new_strict`, rejecting `0x11` large-window
//!   header before allocation) with a custom `Allocator` capping working memory
//!   at 512 KiB (`524_288` B) before every allocation, requiring
//!   `BrotliResult::ResultSuccess`, exact output length, and `available_in == 0`.

#[cfg(feature = "zlib")]
use crate::compress::DecompressionFailed;

#[cfg(feature = "zlib")]
pub(crate) fn decompress_zlib_strict(
    input: &[u8],
    output: &mut [u8],
) -> Result<(), DecompressionFailed> {
    if input.is_empty() {
        return Err(DecompressionFailed);
    }

    let mut inflate = zlib_rs::Inflate::new(true, 15);
    let mut in_offset = 0usize;
    let mut out_offset = 0usize;
    let mut overflow_probe = [0u8; 1];

    loop {
        let prev_in = inflate.total_in();
        let prev_out = inflate.total_out();
        let remaining_in = &input[in_offset..];

        let status = if out_offset < output.len() {
            inflate
                .decompress(
                    remaining_in,
                    &mut output[out_offset..],
                    zlib_rs::InflateFlush::NoFlush,
                )
                .map_err(|_| DecompressionFailed)?
        } else {
            inflate
                .decompress(
                    remaining_in,
                    &mut overflow_probe,
                    zlib_rs::InflateFlush::NoFlush,
                )
                .map_err(|_| DecompressionFailed)?
        };

        let consumed = (inflate.total_in() - prev_in) as usize;
        let produced = (inflate.total_out() - prev_out) as usize;

        if out_offset == output.len() && produced > 0 {
            return Err(DecompressionFailed);
        }

        in_offset = in_offset
            .checked_add(consumed)
            .ok_or(DecompressionFailed)?;
        out_offset = out_offset
            .checked_add(produced)
            .ok_or(DecompressionFailed)?;

        match status {
            zlib_rs::Status::StreamEnd => {
                if in_offset == input.len()
                    && out_offset == output.len()
                    && inflate.total_in() == input.len() as u64
                    && inflate.total_out() == output.len() as u64
                {
                    return Ok(());
                }
                return Err(DecompressionFailed);
            }
            zlib_rs::Status::Ok => {
                if consumed == 0 && produced == 0 {
                    return Err(DecompressionFailed);
                }
            }
            zlib_rs::Status::BufError => {
                return Err(DecompressionFailed);
            }
        }
    }
}

#[cfg(feature = "brotli")]
mod brotli_bounded {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::marker::PhantomData;
    use core::mem::size_of;
    use core::panic::AssertUnwindSafe;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::panic::catch_unwind;

    use brotli_decompressor::{
        Allocator, BrotliDecompressStream, BrotliResult, BrotliState, SliceWrapper, SliceWrapperMut,
    };

    use crate::compress::DecompressionFailed;
    use crate::sync::Arc;

    /// Maximum working memory (512 KiB) permitted for built-in DFM Brotli
    /// certificate decompression (ringbuffer + context maps + Huffman tables).
    pub(crate) const DFM_BROTLI_MAX_WORKING_MEMORY_BYTES: usize = 512 * 1024;

    const DECOMPRESS_CHUNK_BYTES: usize = 4096;

    /// Shared allocation budget enforcing an upper bound on live and peak working
    /// memory across all three `BrotliState` allocators (`u8`, `u32`, `HuffmanCode`).
    struct BrotliMemoryBudget {
        limit: usize,
        live: AtomicUsize,
        peak: AtomicUsize,
        exceeded: AtomicBool,
    }

    impl BrotliMemoryBudget {
        fn new(limit: usize) -> Arc<Self> {
            Arc::new(Self {
                limit,
                live: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                exceeded: AtomicBool::new(false),
            })
        }

        fn try_reserve(&self, bytes: usize) -> bool {
            if bytes == 0 {
                return true;
            }
            let mut cur = self.live.load(Ordering::Relaxed);
            loop {
                let Some(next) = cur.checked_add(bytes) else {
                    self.exceeded
                        .store(true, Ordering::Relaxed);
                    return false;
                };
                if next > self.limit {
                    self.exceeded
                        .store(true, Ordering::Relaxed);
                    return false;
                }
                match self.live.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        self.peak
                            .fetch_max(next, Ordering::Relaxed);
                        return true;
                    }
                    Err(actual) => cur = actual,
                }
            }
        }

        fn release(&self, bytes: usize) {
            if bytes > 0 {
                self.live
                    .fetch_sub(bytes, Ordering::Relaxed);
            }
        }

        fn peak_bytes(&self) -> usize {
            self.peak.load(Ordering::Relaxed)
        }

        fn exceeded(&self) -> bool {
            self.exceeded.load(Ordering::Relaxed)
        }
    }

    struct BoundedSlice<T> {
        data: Box<[T]>,
        bytes: usize,
        budget: Option<Arc<BrotliMemoryBudget>>,
    }

    impl<T> Default for BoundedSlice<T> {
        fn default() -> Self {
            Self {
                data: Vec::new().into_boxed_slice(),
                bytes: 0,
                budget: None,
            }
        }
    }

    impl<T> Drop for BoundedSlice<T> {
        fn drop(&mut self) {
            if let Some(budget) = self.budget.take() {
                budget.release(self.bytes);
            }
        }
    }

    impl<T> SliceWrapper<T> for BoundedSlice<T> {
        fn slice(&self) -> &[T] {
            &self.data
        }
    }

    impl<T> SliceWrapperMut<T> for BoundedSlice<T> {
        fn slice_mut(&mut self) -> &mut [T] {
            &mut self.data
        }
    }

    struct BoundedBrotliAlloc<T> {
        budget: Arc<BrotliMemoryBudget>,
        _marker: PhantomData<T>,
    }

    impl<T> BoundedBrotliAlloc<T> {
        fn new(budget: Arc<BrotliMemoryBudget>) -> Self {
            Self {
                budget,
                _marker: PhantomData,
            }
        }
    }

    impl<T: Default + Clone> Allocator<T> for BoundedBrotliAlloc<T> {
        type AllocatedMemory = BoundedSlice<T>;

        fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
            if len == 0 {
                return BoundedSlice::default();
            }
            let Some(bytes) = len.checked_mul(size_of::<T>()) else {
                self.budget
                    .exceeded
                    .store(true, Ordering::Relaxed);
                return BoundedSlice::default();
            };
            if !self.budget.try_reserve(bytes) {
                return BoundedSlice::default();
            }
            let mut vec = Vec::new();
            if vec.try_reserve_exact(len).is_err() {
                self.budget.release(bytes);
                self.budget
                    .exceeded
                    .store(true, Ordering::Relaxed);
                return BoundedSlice::default();
            }
            vec.resize(len, T::default());
            BoundedSlice {
                data: vec.into_boxed_slice(),
                bytes,
                budget: Some(self.budget.clone()),
            }
        }

        fn free_cell(&mut self, data: Self::AllocatedMemory) {
            drop(data);
        }
    }

    pub(crate) fn decompress_brotli_bounded(
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), DecompressionFailed> {
        decompress_brotli_bounded_with_budget(input, output, DFM_BROTLI_MAX_WORKING_MEMORY_BYTES)
            .map(|_| ())
    }

    pub(crate) fn decompress_brotli_bounded_with_budget(
        input: &[u8],
        output: &mut [u8],
        max_working_memory: usize,
    ) -> Result<usize, DecompressionFailed> {
        if input.is_empty() {
            return Err(DecompressionFailed);
        }
        // RFC 7932 §9.1: reject large-window extension header (LSB bits: 1, 000, 001 = 0x11)
        // immediately before allocating any decoder state.
        if (input[0] & 0x7f) == 0x11 {
            return Err(DecompressionFailed);
        }

        let budget = BrotliMemoryBudget::new(max_working_memory);
        let budget_ref = budget.clone();

        let result = catch_unwind(AssertUnwindSafe(
            move || -> Result<(), DecompressionFailed> {
                let mut state = BrotliState::new_strict(
                    BoundedBrotliAlloc::new(budget_ref.clone()),
                    BoundedBrotliAlloc::new(budget_ref.clone()),
                    BoundedBrotliAlloc::new(budget_ref.clone()),
                );
                if budget_ref.exceeded() {
                    return Err(DecompressionFailed);
                }

                let mut available_in = input.len();
                let mut input_offset = 0usize;
                let mut total_out = 0usize;
                let mut out_written = 0usize;
                let mut out_chunk = [0u8; DECOMPRESS_CHUNK_BYTES];

                loop {
                    let mut available_out = out_chunk.len();
                    let mut output_offset = 0usize;
                    let status = BrotliDecompressStream(
                        &mut available_in,
                        &mut input_offset,
                        input,
                        &mut available_out,
                        &mut output_offset,
                        &mut out_chunk,
                        &mut total_out,
                        &mut state,
                    );
                    if budget_ref.exceeded() {
                        return Err(DecompressionFailed);
                    }
                    if output_offset > 0 {
                        let next_written = out_written
                            .checked_add(output_offset)
                            .ok_or(DecompressionFailed)?;
                        if next_written > output.len() {
                            return Err(DecompressionFailed);
                        }
                        output[out_written..next_written]
                            .copy_from_slice(&out_chunk[..output_offset]);
                        out_written = next_written;
                    }
                    match status {
                        BrotliResult::ResultSuccess => {
                            if available_in != 0
                                || out_written != output.len()
                                || total_out != output.len()
                            {
                                return Err(DecompressionFailed);
                            }
                            return Ok(());
                        }
                        BrotliResult::NeedsMoreOutput => continue,
                        BrotliResult::NeedsMoreInput | BrotliResult::ResultFailure => {
                            return Err(DecompressionFailed);
                        }
                    }
                }
            },
        ));

        match result {
            Ok(Ok(())) if !budget.exceeded() => Ok(budget.peak_bytes()),
            Ok(Ok(())) | Ok(Err(DecompressionFailed)) | Err(_) => Err(DecompressionFailed),
        }
    }
}

#[cfg(feature = "brotli")]
pub(crate) use brotli_bounded::decompress_brotli_bounded;
#[cfg(all(test, feature = "brotli"))]
pub(crate) use brotli_bounded::{
    DFM_BROTLI_MAX_WORKING_MEMORY_BYTES, decompress_brotli_bounded_with_budget,
};
