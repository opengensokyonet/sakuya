//! Marked allocator tracking heap bytes owned by the system under test (SUT).
//!
//! Only allocations made while [`running`] is active are marked and counted;
//! allocations made by the hostile peer, network queues, clock, helper peer,
//! and model run outside [`running`] (or inside [`paused`]) so they never
//! distort SUT memory bounds or leak checks.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::atomic::{AtomicUsize, Ordering},
};

static LIVE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static RUNNING: Cell<bool> = const { Cell::new(false) };
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

/// System allocator with an alignment-preserving mark header before each block.
pub struct Marking;

/// Layout with room for the mark header and the offset where the user block starts.
fn with_mark(layout: Layout) -> Option<(Layout, usize)> {
    let start = layout.align().max(16);
    let size = layout.size().checked_add(start)?;
    Some((Layout::from_size_align(size, start).ok()?, start))
}

impl Marking {
    /// # Safety
    ///
    /// As for [`GlobalAlloc::alloc`].
    unsafe fn place(layout: Layout, zeroed: bool, marked: bool) -> *mut u8 {
        let Some((whole, start)) = with_mark(layout) else {
            return core::ptr::null_mut();
        };
        // SAFETY: `whole` has non-zero size (`start >= 16`) and `start` is a
        // power of two at least 16, so `place.cast::<u64>().sub(1)` is aligned
        // and inside the allocated prefix.
        unsafe {
            let base = if zeroed {
                System.alloc_zeroed(whole)
            } else {
                System.alloc(whole)
            };
            if base.is_null() {
                return base;
            }
            let place = base.add(start);
            place.cast::<u64>().sub(1).write(u64::from(marked));
            if marked {
                trace::add(place as usize, layout.size());
                LIVE.fetch_add(layout.size(), Ordering::Relaxed);
                LARGEST.set(LARGEST.get().max(layout.size()));
            }
            place
        }
    }
}

// SAFETY: Every allocation delegates to `System` with a prefix of `start >= 16`
// bytes and releases with the matching layout.
unsafe impl GlobalAlloc for Marking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees `layout` is valid for `GlobalAlloc::alloc`.
        unsafe { Self::place(layout, false, RUNNING.get()) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees `layout` is valid for `GlobalAlloc::alloc_zeroed`.
        unsafe { Self::place(layout, true, RUNNING.get()) }
    }

    unsafe fn dealloc(&self, place: *mut u8, layout: Layout) {
        let (whole, start) = with_mark(layout).expect("allocated layout always fits mark");
        // SAFETY: `place` was returned by `Self::place` with this `layout`.
        unsafe {
            if place.cast::<u64>().sub(1).read() != 0 {
                trace::remove(place as usize);
                LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
            }
            System.dealloc(place.sub(start), whole);
        }
    }

    /// Preserves the original mark across reallocation so harness buffers never
    /// become SUT memory and SUT buffers stay accounted for.
    unsafe fn realloc(&self, place: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: Caller guarantees `size` is valid for `layout.align()` and
        // `place` came from this allocator with `layout`.
        unsafe {
            let marked = place.cast::<u64>().sub(1).read() != 0;
            let layout_now = Layout::from_size_align_unchecked(size, layout.align());
            let moved = Self::place(layout_now, false, marked);
            if !moved.is_null() {
                moved.copy_from_nonoverlapping(place, layout.size().min(size));
                self.dealloc(place, layout);
            }
            moved
        }
    }
}

struct RunningGuard(bool);

impl Drop for RunningGuard {
    fn drop(&mut self) {
        RUNNING.set(self.0);
    }
}

/// Executes `step` while marking allocations as owned by the SUT.
///
/// Nesting is supported; the previous state is always restored even on panic.
pub fn running<T>(step: impl FnOnce() -> T) -> T {
    let prev = RUNNING.replace(true);
    let _guard = RunningGuard(prev);
    step()
}

/// Executes `step` with SUT allocation marking temporarily disabled.
///
/// Used by test infrastructure (network queues, clock sleepers, routing index,
/// model state) invoked from callbacks inside [`running`].
pub fn paused<T>(step: impl FnOnce() -> T) -> T {
    let prev = RUNNING.replace(false);
    let _guard = RunningGuard(prev);
    step()
}

/// Resets the single-step largest-allocation watermark.
pub fn reset_largest() {
    LARGEST.set(0);
}

/// Total live bytes currently allocated by the SUT.
pub fn live() -> usize {
    LIVE.load(Ordering::Relaxed)
}

/// Largest single SUT allocation since the last [`reset_largest`].
pub fn largest() -> usize {
    LARGEST.get()
}

/// Optional leak/hotspot backtrace tracer enabled when `LIVEMAP=1`.
pub mod trace {
    use std::{
        backtrace::Backtrace,
        cell::{Cell, RefCell},
        collections::HashMap,
    };

    thread_local! {
        pub static ON: Cell<bool> = const { Cell::new(false) };
        static IN: Cell<bool> = const { Cell::new(false) };
        static MAP: RefCell<HashMap<usize, (usize, String)>> = RefCell::new(HashMap::new());
    }

    pub fn add(place: usize, size: usize) {
        if !ON.get() || IN.get() {
            return;
        }
        IN.set(true);
        let running = super::RUNNING.replace(false);
        let text = Backtrace::force_capture().to_string();
        MAP.with_borrow_mut(|m| m.insert(place, (size, text)));
        super::RUNNING.set(running);
        IN.set(false);
    }

    pub fn remove(place: usize) {
        if !ON.get() || IN.get() {
            return;
        }
        IN.set(true);
        let running = super::RUNNING.replace(false);
        MAP.with_borrow_mut(|m| m.remove(&place));
        super::RUNNING.set(running);
        IN.set(false);
    }

    pub fn clear() {
        let running = super::RUNNING.replace(false);
        MAP.with_borrow_mut(HashMap::clear);
        super::RUNNING.set(running);
    }

    pub fn report() {
        let on = ON.replace(false);
        let running = super::RUNNING.replace(false);
        MAP.with_borrow(|m| {
            let mut by: HashMap<(usize, &str), usize> = HashMap::new();
            for (size, text) in m.values() {
                *by.entry((*size, text.as_str())).or_default() += 1;
            }
            let mut all: Vec<_> = by.into_iter().collect();
            all.sort_by_key(|((size, _), n)| core::cmp::Reverse(size * n));
            for ((size, text), n) in all.into_iter().take(10) {
                let frames: Vec<&str> = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| {
                        l.contains("sakuya")
                            || l.contains("nitori")
                            || l.contains("kasen")
                            || l.contains("hostile_peer")
                    })
                    .take(14)
                    .collect();
                eprintln!(
                    "LIVE {n} x {size} = {} B\n    {}",
                    n * size,
                    frames.join("\n    ")
                );
            }
        });
        super::RUNNING.set(running);
        ON.set(on);
    }
}
