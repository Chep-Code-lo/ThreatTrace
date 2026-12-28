//! Portable offline application services; no WebView or network dependency.
#[cfg(feature = "import-profile")]
pub mod profile;

// Each measured expression still runs exactly once without the optional feature.
macro_rules! timed {
    ($stage:ident, $expr:expr) => {{
        #[cfg(feature = "import-profile")]
        let _timer = $crate::profile::Stage::$stage.start();
        $expr
    }};
}
pub(crate) use timed;

pub mod cases;
pub mod db;
pub mod error;
pub mod export;
pub mod import;
pub mod intelligence;
pub mod jobs;
pub mod models;
pub mod query;
pub mod redteam;
pub mod security;

pub use db::Database;
pub use error::{CoreError, Result};
