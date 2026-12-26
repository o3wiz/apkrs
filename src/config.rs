use indexmap::IndexMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeSources {
    Full,
    OnlyMainClasses,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeResources {
    Full,
    OnlyManifest,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeResolve {
    Default,
    Greedy,
    Lazy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeAssets {
    Full,
    None,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub version: String,

    // Common options
    pub jobs: usize,
    pub framework_directory: Option<String>,
    pub framework_tag: Option<String>,
    pub library_files: IndexMap<String, Vec<String>>,
    pub forced: bool,
    pub verbose: bool,

    // Decode options
    pub decode_sources: DecodeSources,
    pub baksmali_debug_mode: bool,
    pub decode_resources: DecodeResources,
    pub decode_resolve: DecodeResolve,
    pub keep_broken_resources: bool,
    pub ignore_raw_values: bool,
    pub analysis_mode: bool,
    pub decode_assets: DecodeAssets,

    // Build options
    pub no_apk: bool,
    pub no_crunch: bool,
    pub copy_original: bool,
    pub debuggable: bool,
    pub net_sec_conf: bool,
    pub aapt_binary: Option<String>,
}

impl Config {
    pub fn new<S: Into<String>>(version: S) -> Self {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        Self {
            version: version.into(),
            jobs: cpus.min(8),
            framework_directory: None,
            framework_tag: None,
            library_files: IndexMap::new(),
            forced: false,
            verbose: false,

            decode_sources: DecodeSources::OnlyMainClasses,
            baksmali_debug_mode: true,
            decode_resources: DecodeResources::Full,
            decode_resolve: DecodeResolve::Default,
            keep_broken_resources: false,
            ignore_raw_values: false,
            analysis_mode: false,
            decode_assets: DecodeAssets::Full,

            no_apk: false,
            no_crunch: false,
            copy_original: false,
            debuggable: false,
            net_sec_conf: false,
            aapt_binary: None,
        }
    }

    pub fn is_decode_sources_full(&self) -> bool {
        self.decode_sources == DecodeSources::Full
    }

    pub fn is_decode_sources_none(&self) -> bool {
        self.decode_sources == DecodeSources::None
    }

    pub fn is_decode_resources_full(&self) -> bool {
        self.decode_resources == DecodeResources::Full
    }

    pub fn is_decode_resources_none(&self) -> bool {
        self.decode_resources == DecodeResources::None
    }

    pub fn is_decode_resolve_lazy(&self) -> bool {
        self.decode_resolve == DecodeResolve::Lazy
    }

    pub fn is_decode_resolve_greedy(&self) -> bool {
        self.decode_resolve == DecodeResolve::Greedy
    }

    pub fn is_decode_assets_none(&self) -> bool {
        self.decode_assets == DecodeAssets::None
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new(crate::VERSION)
    }
}
