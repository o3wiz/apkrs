pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod apk_builder;
pub mod apk_decoder;
pub mod apk_file;
pub mod config;
pub mod dex;
pub mod error;
pub mod log;
pub mod meta;
pub mod res;
pub mod util;
pub mod zip;

pub use apk_builder::ApkBuilder;
pub use apk_decoder::ApkDecoder;
pub use apk_file::ApkFile;
pub use config::{Config, DecodeAssets, DecodeResolve, DecodeResources, DecodeSources};
pub use error::{ApktoolError, Result};
pub use meta::ApkInfo;
pub use res::framework::Framework;
