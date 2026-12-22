// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Process-local per-USB-device serialization for UVC open-time EP0
//! negotiation.
//!
//! Linux `uvcvideo` locks `VIDIOC_S_FMT` and `VIDIOC_S_PARM` per VideoStreaming
//! interface (`vdev->lock = &queue->mutex`), not per parent `uvc_device`. When
//! `open_pair` opens sibling RGB and IR nodes of one composite USB camera
//! concurrently, interleaved EP0 `VS_PROBE_CONTROL` and control requests can
//! corrupt format negotiation on firmware such as Logitech BRIO (`046d:085e`),
//! silently clamping RGB to an incompatible mode that later stalls `STREAMON`.
//! Serializing only the open-time negotiation section per fd-derived parent
//! `usb_devpath` prevents same-device EP0 races while keeping distinct USB
//! cameras and synthetic/non-USB endpoints fully concurrent.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};

struct DeviceGate {
    held: Mutex<bool>,
    ready: Condvar,
}

impl DeviceGate {
    fn new() -> Self {
        Self {
            held: Mutex::new(false),
            ready: Condvar::new(),
        }
    }
}

/// RAII guard holding the per-USB-device open-negotiation gate.
///
/// Dropping the guard (including during unwind) releases the gate, wakes one
/// waiting sibling interface if present, and prunes the table entry once no
/// holders or waiters remain.
#[must_use = "dropping the guard immediately releases the per-USB negotiation lock"]
pub(crate) struct UsbOpenGuard<'a> {
    table: &'a UsbOpenLockTable,
    devpath: String,
    gate: Option<Arc<DeviceGate>>,
}

impl Drop for UsbOpenGuard<'_> {
    fn drop(&mut self) {
        if let Some(gate) = self.gate.take() {
            {
                let mut held = gate
                    .held
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *held = false;
                gate.ready.notify_one();
            }
            drop(gate);
            self.table.prune_if_idle(&self.devpath);
        }
    }
}

/// Process-local table serializing open-time EP0 negotiation per parent USB
/// device path (`usb_devpath`).
///
/// Each entry holds only a `Weak<DeviceGate>` while live holders and waiters
/// own the strong `Arc`. Dropping the last guard prunes the entry once its
/// strong count reaches zero, so hotplug churn cannot accumulate stale keys and
/// active waiters always synchronize on the same gate without eviction races.
pub(crate) struct UsbOpenLockTable {
    entries: Mutex<HashMap<String, Weak<DeviceGate>>>,
}

impl Default for UsbOpenLockTable {
    fn default() -> Self {
        Self::new()
    }
}

impl UsbOpenLockTable {
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn gate_for(&self, devpath: &str) -> Arc<DeviceGate> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = entries.get(devpath).and_then(Weak::upgrade) {
            return existing;
        }
        let gate = Arc::new(DeviceGate::new());
        entries.insert(devpath.to_owned(), Arc::downgrade(&gate));
        gate
    }

    fn prune_if_idle(&self, devpath: &str) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if entries
            .get(devpath)
            .is_some_and(|weak| weak.strong_count() == 0)
        {
            entries.remove(devpath);
        }
    }

    /// Acquire the open-negotiation guard for a non-empty parent USB `devpath`.
    /// Returns `None` when no USB device path is available (e.g. non-USB or
    /// synthetic endpoints), leaving those opens unlocked and untracked.
    pub(crate) fn acquire(&self, devpath: Option<&str>) -> Option<UsbOpenGuard<'_>> {
        let devpath = devpath.filter(|path| !path.is_empty())?;
        let owned_devpath = devpath.to_owned();
        let gate = self.gate_for(devpath);
        let mut held = gate
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *held {
            held = gate
                .ready
                .wait(held)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *held = true;
        drop(held);
        Some(UsbOpenGuard {
            table: self,
            devpath: owned_devpath,
            gate: Some(gate),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_devpath<T>(&self, devpath: Option<&str>, action: impl FnOnce() -> T) -> T {
        let _guard = self.acquire(devpath);
        action()
    }

    #[cfg(test)]
    pub(crate) fn entry_count(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

pub(crate) fn global_table() -> &'static UsbOpenLockTable {
    static TABLE: OnceLock<UsbOpenLockTable> = OnceLock::new();
    TABLE.get_or_init(UsbOpenLockTable::new)
}

/// Acquire the process-local open-negotiation guard for sibling interfaces
/// sharing the same fd-derived parent USB device path.
pub(crate) fn acquire(devpath: Option<&str>) -> Option<UsbOpenGuard<'static>> {
    global_table().acquire(devpath)
}

/// Acquire the process-local open-negotiation guard for an already-opened video
/// descriptor, preferring the parent `usb_devpath` from an already-collected
/// [`crate::uvc_descriptor::FdCameraContext`] (zero extra sysfs reads) and
/// falling back to [`crate::uvc_descriptor::usb_devpath_from_fd`] only when
/// strict descriptor or link-fact parsing returned `None`.
pub(crate) fn acquire_for_fd(
    fd: std::os::raw::c_int,
    fd_context: Option<&crate::uvc_descriptor::FdCameraContext>,
) -> Option<UsbOpenGuard<'static>> {
    if let Some(ctx) = fd_context {
        return acquire(Some(ctx.identity.usb_devpath.as_str()));
    }
    let fallback = crate::uvc_descriptor::usb_devpath_from_fd(fd).ok();
    acquire(fallback.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant};

    #[test]
    fn same_usb_devpath_serializes_concurrent_open_negotiation() {
        let table = Arc::new(UsbOpenLockTable::new());
        let devpath = "/devices/pci0000:00/0000:00:14.0/usb4/4-2";
        let active = Arc::new(AtomicUsize::new(0));
        let peak_active = Arc::new(AtomicUsize::new(0));
        let first_entered = Arc::new(AtomicBool::new(false));
        let first_exited = Arc::new(AtomicBool::new(false));
        let second_saw_first_exited = Arc::new(AtomicBool::new(false));
        let start = Arc::new(Barrier::new(2));

        std::thread::scope(|scope| {
            let t1 = Arc::clone(&table);
            let a1 = Arc::clone(&active);
            let p1 = Arc::clone(&peak_active);
            let fe1 = Arc::clone(&first_entered);
            let fx1 = Arc::clone(&first_exited);
            let s1 = Arc::clone(&start);
            let h1 = scope.spawn(move || {
                s1.wait();
                t1.with_devpath(Some(devpath), || {
                    fe1.store(true, Ordering::Release);
                    let cur = a1.fetch_add(1, Ordering::AcqRel) + 1;
                    p1.fetch_max(cur, Ordering::AcqRel);
                    std::thread::sleep(Duration::from_millis(40));
                    a1.fetch_sub(1, Ordering::AcqRel);
                    fx1.store(true, Ordering::Release);
                });
            });

            let t2 = Arc::clone(&table);
            let a2 = Arc::clone(&active);
            let p2 = Arc::clone(&peak_active);
            let fe2 = Arc::clone(&first_entered);
            let fx2 = Arc::clone(&first_exited);
            let seen2 = Arc::clone(&second_saw_first_exited);
            let s2 = Arc::clone(&start);
            let h2 = scope.spawn(move || {
                s2.wait();
                let deadline = Instant::now() + Duration::from_secs(1);
                while !fe2.load(Ordering::Acquire) && Instant::now() < deadline {
                    std::thread::yield_now();
                }
                assert!(
                    fe2.load(Ordering::Acquire),
                    "first holder must enter before second attempts lock"
                );
                t2.with_devpath(Some(devpath), || {
                    seen2.store(fx2.load(Ordering::Acquire), Ordering::Release);
                    let cur = a2.fetch_add(1, Ordering::AcqRel) + 1;
                    p2.fetch_max(cur, Ordering::AcqRel);
                    std::thread::sleep(Duration::from_millis(20));
                    a2.fetch_sub(1, Ordering::AcqRel);
                });
            });

            h1.join().expect("thread 1");
            h2.join().expect("thread 2");
        });

        assert!(
            second_saw_first_exited.load(Ordering::Acquire),
            "second caller must not enter critical section before first holder exits"
        );
        assert_eq!(
            peak_active.load(Ordering::Acquire),
            1,
            "sibling interfaces on the same usb_devpath must never overlap inside open negotiation"
        );
        assert_eq!(
            table.entry_count(),
            0,
            "idle devpath entry must be pruned after both guards drop"
        );
    }

    #[test]
    fn distinct_usb_devpaths_run_concurrently() {
        let table = Arc::new(UsbOpenLockTable::new());
        let both_inside = Arc::new(Barrier::new(2));
        let overlapped = Arc::new(AtomicBool::new(false));

        std::thread::scope(|scope| {
            let t1 = Arc::clone(&table);
            let b1 = Arc::clone(&both_inside);
            let o1 = Arc::clone(&overlapped);
            let h1 = scope.spawn(move || {
                t1.with_devpath(Some("/devices/pci0000:00/0000:00:14.0/usb1/1-2"), || {
                    b1.wait();
                    o1.store(true, Ordering::Release);
                });
            });

            let t2 = Arc::clone(&table);
            let b2 = Arc::clone(&both_inside);
            let h2 = scope.spawn(move || {
                t2.with_devpath(Some("/devices/pci0000:00/0000:00:14.0/usb1/1-9"), || {
                    b2.wait();
                });
            });

            h1.join().expect("thread 1");
            h2.join().expect("thread 2");
        });

        assert!(
            overlapped.load(Ordering::Acquire),
            "distinct physical USB devices must negotiate concurrently"
        );
        assert_eq!(table.entry_count(), 0);
    }

    #[test]
    fn missing_or_empty_devpath_is_unlocked_and_untracked() {
        let table = Arc::new(UsbOpenLockTable::new());
        let both_inside = Arc::new(Barrier::new(2));

        std::thread::scope(|scope| {
            let t1 = Arc::clone(&table);
            let b1 = Arc::clone(&both_inside);
            let h1 = scope.spawn(move || {
                t1.with_devpath(None, || {
                    assert_eq!(t1.entry_count(), 0);
                    b1.wait();
                });
            });

            let t2 = Arc::clone(&table);
            let b2 = Arc::clone(&both_inside);
            let h2 = scope.spawn(move || {
                t2.with_devpath(Some(""), || {
                    assert_eq!(t2.entry_count(), 0);
                    b2.wait();
                });
            });

            h1.join().expect("thread 1");
            h2.join().expect("thread 2");
        });

        assert_eq!(table.entry_count(), 0);
    }

    #[test]
    fn panic_inside_critical_section_recovers_lock_and_prunes_entry() {
        let table = Arc::new(UsbOpenLockTable::new());
        let devpath = "/devices/pci0000:00/0000:00:14.0/usb4/4-2";

        // Sequential panic + prune + re-acquire.
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            table.with_devpath(Some(devpath), || {
                assert_eq!(table.entry_count(), 1);
                panic!("simulated negotiation panic");
            });
        }));
        assert!(panicked.is_err());
        assert_eq!(
            table.entry_count(),
            0,
            "entry must be pruned even when the critical section unwinds"
        );

        // Contended panic: a queued waiter wakes up cleanly after unwind and prunes on exit.
        let entered = Arc::new(AtomicBool::new(false));
        let unwound = Arc::new(AtomicBool::new(false));
        let waiter_saw_unwound = Arc::new(AtomicBool::new(false));
        let waiter_ran = Arc::new(AtomicBool::new(false));
        std::thread::scope(|scope| {
            let t1 = Arc::clone(&table);
            let e1 = Arc::clone(&entered);
            let u1 = Arc::clone(&unwound);
            let h1 = scope.spawn(move || {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    t1.with_devpath(Some(devpath), || {
                        e1.store(true, Ordering::Release);
                        std::thread::sleep(Duration::from_millis(25));
                        u1.store(true, Ordering::Release);
                        panic!("simulated contended panic");
                    });
                }));
            });

            let t2 = Arc::clone(&table);
            let e2 = Arc::clone(&entered);
            let u2 = Arc::clone(&unwound);
            let seen2 = Arc::clone(&waiter_saw_unwound);
            let w2 = Arc::clone(&waiter_ran);
            let h2 = scope.spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(1);
                while !e2.load(Ordering::Acquire) && Instant::now() < deadline {
                    std::thread::yield_now();
                }
                assert!(
                    e2.load(Ordering::Acquire),
                    "panicking holder must enter before waiter attempts lock"
                );
                let result = t2.with_devpath(Some(devpath), || {
                    seen2.store(u2.load(Ordering::Acquire), Ordering::Release);
                    assert_eq!(t2.entry_count(), 1);
                    42usize
                });
                assert_eq!(result, 42);
                w2.store(true, Ordering::Release);
            });

            h1.join().expect("panicking worker caught");
            h2.join().expect("waiter recovered");
        });
        assert!(waiter_ran.load(Ordering::Acquire));
        assert!(
            waiter_saw_unwound.load(Ordering::Acquire),
            "waiter must not enter critical section before panicking holder unwinds"
        );
        assert_eq!(table.entry_count(), 0);
    }

    #[test]
    fn waiter_handoff_preserves_mutual_exclusion_across_many_rounds() {
        let table = Arc::new(UsbOpenLockTable::new());
        let devpath = "/devices/pci0000:00/0000:00:14.0/usb4/4-2";
        let active = Arc::new(AtomicUsize::new(0));
        let peak_active = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));

        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let t = Arc::clone(&table);
                    let a = Arc::clone(&active);
                    let p = Arc::clone(&peak_active);
                    let c = Arc::clone(&completed);
                    scope.spawn(move || {
                        for _ in 0..20 {
                            t.with_devpath(Some(devpath), || {
                                let cur = a.fetch_add(1, Ordering::AcqRel) + 1;
                                p.fetch_max(cur, Ordering::AcqRel);
                                std::thread::sleep(Duration::from_millis(1));
                                a.fetch_sub(1, Ordering::AcqRel);
                                c.fetch_add(1, Ordering::AcqRel);
                            });
                        }
                    })
                })
                .collect();
            for handle in handles {
                handle.join().expect("worker");
            }
        });

        assert_eq!(completed.load(Ordering::Acquire), 80);
        assert_eq!(peak_active.load(Ordering::Acquire), 1);
        assert_eq!(table.entry_count(), 0);
    }

    #[test]
    fn hotplug_churn_never_leaks_table_entries() {
        let table = UsbOpenLockTable::new();
        for idx in 0..128 {
            let path = format!("/devices/pci0000:00/0000:00:14.0/usb1/1-{idx}");
            table.with_devpath(Some(&path), || {
                assert_eq!(table.entry_count(), 1);
            });
            assert_eq!(table.entry_count(), 0);
        }
    }
}
