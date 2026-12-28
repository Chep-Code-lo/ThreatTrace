//! Aggregate clocks for one isolated benchmark process, never enabled by the desktop.
//! Stages can be nested and overlap across the two import workers.
use std::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Instant,
};

macro_rules! stages {
    ($($stage:ident),+ $(,)?) => {
        #[derive(Clone,Copy)]
        pub(crate) enum Stage { $($stage),+ }
        const NAMES: &[&str] = &[$(stringify!($stage)),+];
    };
}
stages!(
    SourceRead,
    SourceHash,
    ChunkSetup,
    Decode,
    Render,
    XmlFields,
    FieldsSize,
    Normalize,
    Timestamp,
    Fingerprint,
    ProducerSend,
    WriterReceive,
    StoreBatch,
    StoreBegin,
    DuplicateCheck,
    FieldsEncode,
    InsertWithIndexesAndFts,
    BinaryProvenance,
    StoreCommit,
    AnalysisBatch,
    AnalysisBegin,
    RuleLoad,
    AnalysisProject,
    ExtractIocs,
    PersistIocs,
    Detect,
    PersistAlerts,
    RuleMetrics,
    AnalysisCommit,
    ImportPoll
);
static CALLS: [AtomicU64; NAMES.len()] = [const { AtomicU64::new(0) }; NAMES.len()];
static NANOS: [AtomicU64; NAMES.len()] = [const { AtomicU64::new(0) }; NAMES.len()];

pub(crate) struct Timer(Stage, Instant);
impl Stage {
    pub(crate) fn start(self) -> Timer {
        Timer(self, Instant::now())
    }
}
impl Drop for Timer {
    fn drop(&mut self) {
        let ns = self.1.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        NANOS[self.0 as usize].fetch_add(ns, Relaxed);
        CALLS[self.0 as usize].fetch_add(1, Relaxed);
    }
}
/// Call before launching the benchmark import, after preview has terminated.
pub fn reset() {
    for value in NANOS.iter().chain(&CALLS) {
        value.store(0, Relaxed);
    }
}
pub fn snapshot(wall_ms: f64) -> serde_json::Value {
    NAMES
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let ms = NANOS[index].load(Relaxed) as f64 / 1e6;
            (
                (*name).to_owned(),
                serde_json::json!({"calls":CALLS[index].load(Relaxed),"ms":ms,
            "wall_pct":100.0*ms/wall_ms.max(0.001)}),
            )
        })
        .collect()
}
