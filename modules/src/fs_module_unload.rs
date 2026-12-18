// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Filesystem module unload refcount decision (Refs #2952).
//!
//! A filesystem `.ko` may only unload when nothing can call
//! into it: no live mounts, no open files, no in-flight
//! operations, and the type unregistered so no new mount can
//! start. The unregister decision (owner/mounts) landed; the
//! unload sequencing remains — the acceptance shape in #2952
//! is mount/unload/reload of a non-root filesystem module, and
//! reload only works if unload leaves the registry exactly as
//! it found it, generation included, so a stale mount attempt
//! against the old registration fails instead of calling into
//! freed module text.
//!
//! This module is the unload state machine, pure: refcount
//! accounting for mounts/opens/in-flight ops, the unload
//! admission decision, and the generation fence that makes
//! reload safe. The module-loader wiring slice drives it.

/// Lifecycle state of one filesystem module registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsModuleState {
    /// Registered; mounts may start.
    Registered,
    /// Unregistering: no new mounts, draining existing ones.
    Draining,
    /// Unregistered and drained; unload may proceed.
    Unloadable,
    /// Unloaded. Terminal until a fresh registration (reload)
    /// creates a new generation.
    Unloaded,
}

/// Refcounted registration record for one filesystem module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsModuleRecord {
    state: FsModuleState,
    generation: u32,
    mounts: u32,
    open_files: u32,
    in_flight: u32,
}

/// Why an operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsModuleError {
    /// Mount attempted while draining/unloaded.
    NotRegistered,
    /// Unload attempted with live references.
    StillReferenced {
        /// Live mounts blocking unload.
        mounts: u32,
        /// Open files blocking unload.
        open_files: u32,
        /// In-flight operations blocking unload.
        in_flight: u32,
    },
    /// Operation against a stale generation (pre-reload).
    StaleGeneration,
    /// Refcount underflow: release without a matching acquire.
    RefcountUnderflow,
}

impl FsModuleRecord {
    /// New registration, generation 0.
    pub const fn new() -> Self {
        Self {
            state: FsModuleState::Registered,
            generation: 0,
            mounts: 0,
            open_files: 0,
            in_flight: 0,
        }
    }

    /// Current state.
    pub const fn state(&self) -> FsModuleState {
        self.state
    }

    /// Current generation; mount attempts must present it.
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    fn check_generation(&self, generation: u32) -> Result<(), FsModuleError> {
        if generation != self.generation {
            return Err(FsModuleError::StaleGeneration);
        }
        Ok(())
    }

    /// Begin a mount. Only in Registered state, only against
    /// the current generation.
    pub fn mount_begin(&mut self, generation: u32) -> Result<(), FsModuleError> {
        self.check_generation(generation)?;
        if self.state != FsModuleState::Registered {
            return Err(FsModuleError::NotRegistered);
        }
        self.mounts = self.mounts.saturating_add(1);
        Ok(())
    }

    /// End a mount (unmount completed).
    pub fn mount_end(&mut self) -> Result<(), FsModuleError> {
        if self.mounts == 0 {
            return Err(FsModuleError::RefcountUnderflow);
        }
        self.mounts -= 1;
        self.maybe_unloadable();
        Ok(())
    }

    /// Open a file on a mounted instance.
    pub fn file_open(&mut self) {
        self.open_files = self.open_files.saturating_add(1);
    }

    /// Close a file.
    pub fn file_close(&mut self) -> Result<(), FsModuleError> {
        if self.open_files == 0 {
            return Err(FsModuleError::RefcountUnderflow);
        }
        self.open_files -= 1;
        self.maybe_unloadable();
        Ok(())
    }

    /// Enter a module operation (in-flight guard).
    pub fn op_enter(&mut self) {
        self.in_flight = self.in_flight.saturating_add(1);
    }

    /// Leave a module operation.
    pub fn op_exit(&mut self) -> Result<(), FsModuleError> {
        if self.in_flight == 0 {
            return Err(FsModuleError::RefcountUnderflow);
        }
        self.in_flight -= 1;
        self.maybe_unloadable();
        Ok(())
    }

    fn references(&self) -> u32 {
        self.mounts + self.open_files + self.in_flight
    }

    fn maybe_unloadable(&mut self) {
        if self.state == FsModuleState::Draining && self.references() == 0 {
            self.state = FsModuleState::Unloadable;
        }
    }

    /// Begin unregistering: no new mounts from here. Existing
    /// references drain naturally; the record becomes
    /// Unloadable when they reach zero.
    pub fn begin_unregister(&mut self) {
        if self.state == FsModuleState::Registered {
            self.state = FsModuleState::Draining;
            self.maybe_unloadable();
        }
    }

    /// Attempt unload. Succeeds only from Unloadable; on
    /// success the generation advances so every pre-unload
    /// handle is stale after a reload.
    pub fn unload(&mut self) -> Result<(), FsModuleError> {
        match self.state {
            FsModuleState::Unloadable => {
                self.state = FsModuleState::Unloaded;
                self.generation = self.generation.wrapping_add(1);
                Ok(())
            }
            FsModuleState::Unloaded => Ok(()),
            _ => Err(FsModuleError::StillReferenced {
                mounts: self.mounts,
                open_files: self.open_files,
                in_flight: self.in_flight,
            }),
        }
    }

    /// Reload: a fresh registration after unload. Only legal
    /// from Unloaded; the new generation is already advanced,
    /// so stale handles stay stale.
    pub fn reload(&mut self) -> Result<u32, FsModuleError> {
        if self.state != FsModuleState::Unloaded {
            return Err(FsModuleError::NotRegistered);
        }
        self.state = FsModuleState::Registered;
        Ok(self.generation)
    }
}

impl Default for FsModuleRecord {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_unload_reload_cycle() {
        let mut record = FsModuleRecord::new();
        let gen0 = record.generation();
        record.mount_begin(gen0).unwrap();
        record.begin_unregister();
        // Mount still live: unload refused with the counts.
        assert_eq!(
            record.unload(),
            Err(FsModuleError::StillReferenced {
                mounts: 1,
                open_files: 0,
                in_flight: 0
            })
        );
        record.mount_end().unwrap();
        assert_eq!(record.state(), FsModuleState::Unloadable);
        record.unload().unwrap();
        assert_eq!(record.state(), FsModuleState::Unloaded);
        let gen1 = record.reload().unwrap();
        assert_ne!(gen0, gen1);
        // Stale pre-reload handle cannot mount.
        assert_eq!(
            record.mount_begin(gen0),
            Err(FsModuleError::StaleGeneration)
        );
        record.mount_begin(gen1).unwrap();
    }

    #[test]
    fn no_new_mounts_while_draining() {
        let mut record = FsModuleRecord::default();
        record.begin_unregister();
        assert_eq!(
            record.mount_begin(record.generation()),
            Err(FsModuleError::NotRegistered)
        );
        // Nothing referenced: immediately unloadable.
        assert_eq!(record.state(), FsModuleState::Unloadable);
    }

    #[test]
    fn opens_and_inflight_block_unload() {
        let mut record = FsModuleRecord::new();
        record.file_open();
        record.op_enter();
        record.begin_unregister();
        assert_eq!(
            record.unload(),
            Err(FsModuleError::StillReferenced {
                mounts: 0,
                open_files: 1,
                in_flight: 1
            })
        );
        record.file_close().unwrap();
        assert_eq!(record.state(), FsModuleState::Draining);
        record.op_exit().unwrap();
        assert_eq!(record.state(), FsModuleState::Unloadable);
        record.unload().unwrap();
    }

    #[test]
    fn refcount_underflow_reported() {
        let mut record = FsModuleRecord::new();
        assert_eq!(record.mount_end(), Err(FsModuleError::RefcountUnderflow));
        assert_eq!(record.file_close(), Err(FsModuleError::RefcountUnderflow));
        assert_eq!(record.op_exit(), Err(FsModuleError::RefcountUnderflow));
    }

    #[test]
    fn double_unload_and_early_reload() {
        let mut record = FsModuleRecord::new();
        assert_eq!(record.reload(), Err(FsModuleError::NotRegistered));
        record.begin_unregister();
        record.unload().unwrap();
        assert_eq!(record.unload(), Ok(()));
    }
}
