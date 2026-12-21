//! Runs: the messages a settlement consumes. A machine's run is its queue, in order: the messages posted through its
//! vault and the markers of the batches that hold entries for it. A step consumes the queue from where the
//! machine's last one ended (its accumulator and queue position) to a position the step names, and the hub walks
//! the queue to check it (`Hub._queueRun`).

use crate::Word;

/// `Hub.Skipped`.
pub const SKIPPED: &str = "Skipped(uint256,bytes32,uint256)";

/// Where a run stands: its accumulator and its queue position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Point {
    pub accumulator: Word,
    pub queue: u64,
}

impl Point {
    /// Where a machine's next run starts.
    pub fn start(accumulator: Word, queue: u64) -> Self {
        Self { accumulator, queue }
    }

    /// Past a queued message whose commitment is `commitment`.
    pub fn after(self, commitment: &Word) -> Self {
        Self { accumulator: aseity::h(&self.accumulator, commitment), queue: self.queue + 1 }
    }
}
