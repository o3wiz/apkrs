use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, ApktoolError>;

#[derive(Debug, Error)]
pub enum ApktoolError {
    #[error("Input file ({0}) was not found or was not readable.")]
    InFileNotFound(PathBuf),

    #[error("Input directory ({0}) was not found or was not readable.")]
    InDirNotFound(PathBuf),

    #[error(
        "Destination directory ({0}) already exists. Use -f switch if you want to overwrite it."
    )]
    OutDirExists(PathBuf),

    #[error(
        "Could not find framework resources for package of id: {0}. You must install proper framework files, see project website for more info."
    )]
    FrameworkNotFound(u32),

    #[error("9-patch chunk not found")]
    NinePatchNotFound,

    #[error("Raw XML encountered: {0}")]
    RawXmlEncountered(String),

    #[error("Undefined resource object: {0}")]
    UndefinedResObject(String),

    #[error("No such ZIP entry: {0}")]
    ZipNoSuchEntry(String),

    #[error("Security error: {0}")]
    Security(String),

    #[error("YAML syntax error at line {line}: {message}")]
    YamlSyntax { line: usize, message: String },

    #[error("{0}")]
    Androlib(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ApktoolError {
    pub fn msg<S: Into<String>>(s: S) -> Self {
        Self::Androlib(s.into())
    }
}
