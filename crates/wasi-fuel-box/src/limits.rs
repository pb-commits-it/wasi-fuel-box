//! Deterministic linear-memory, table, and bounded stdio resource limiters.

use std::fmt;
use wasmtime::ResourceLimiter;

/// Marker error raised when a guest attempts to allocate linear memory above policy ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryLimitTrap {
    pub desired: usize,
    pub max: usize,
}

impl fmt::Display for MemoryLimitTrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "wasm linear memory request ({} bytes) exceeds policy ceiling ({} bytes)",
            self.desired, self.max
        )
    }
}

impl std::error::Error for MemoryLimitTrap {}

/// Marker error raised when a guest attempts to grow a table past policy ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableLimitTrap {
    pub desired: usize,
    pub max: usize,
}

impl fmt::Display for TableLimitTrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "wasm table request ({} elements) exceeds policy ceiling ({} elements)",
            self.desired, self.max
        )
    }
}

impl std::error::Error for TableLimitTrap {}

/// Store-bound resource limiter enforcing hard byte and table-element ceilings.
#[derive(Clone, Debug)]
pub struct SandboxLimiter {
    max_memory_bytes: usize,
    max_table_elements: usize,
    current_memory_bytes: usize,
    peak_memory_bytes: usize,
    memory_exceeded: bool,
    table_exceeded: bool,
}

impl SandboxLimiter {
    pub fn new(max_memory_bytes: usize, max_table_elements: usize) -> Self {
        Self {
            max_memory_bytes,
            max_table_elements,
            current_memory_bytes: 0,
            peak_memory_bytes: 0,
            memory_exceeded: false,
            table_exceeded: false,
        }
    }

    pub fn observe_memory_size(&mut self, bytes: usize) {
        if bytes > self.current_memory_bytes {
            self.current_memory_bytes = bytes;
        }
        if bytes > self.peak_memory_bytes {
            self.peak_memory_bytes = bytes;
        }
    }

    pub fn peak_memory_bytes(&self) -> usize {
        self.peak_memory_bytes
    }

    pub fn memory_exceeded(&self) -> bool {
        self.memory_exceeded
    }

    pub fn table_exceeded(&self) -> bool {
        self.table_exceeded
    }
}

impl ResourceLimiter for SandboxLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> anyhow::Result<bool> {
        self.observe_memory_size(current);
        let new_total = self
            .current_memory_bytes
            .saturating_sub(current)
            .saturating_add(desired);
        if desired > self.max_memory_bytes || new_total > self.max_memory_bytes {
            self.memory_exceeded = true;
            return Err(anyhow::Error::new(MemoryLimitTrap {
                desired: new_total.max(desired),
                max: self.max_memory_bytes,
            }));
        }
        self.current_memory_bytes = new_total;
        if new_total > self.peak_memory_bytes {
            self.peak_memory_bytes = new_total;
        }
        Ok(true)
    }

    fn memory_grow_failed(&mut self, _error: anyhow::Error) -> anyhow::Result<()> {
        self.memory_exceeded = true;
        Err(anyhow::Error::new(MemoryLimitTrap {
            desired: self.max_memory_bytes.saturating_add(1),
            max: self.max_memory_bytes,
        }))
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> anyhow::Result<bool> {
        if desired > self.max_table_elements {
            self.table_exceeded = true;
            return Err(anyhow::Error::new(TableLimitTrap {
                desired,
                max: self.max_table_elements,
            }));
        }
        Ok(true)
    }

    fn table_grow_failed(&mut self, _error: anyhow::Error) -> anyhow::Result<()> {
        self.table_exceeded = true;
        Err(anyhow::Error::new(TableLimitTrap {
            desired: self.max_table_elements.saturating_add(1),
            max: self.max_table_elements,
        }))
    }

    fn instances(&self) -> usize {
        1
    }

    fn tables(&self) -> usize {
        4
    }

    fn memories(&self) -> usize {
        1
    }
}
