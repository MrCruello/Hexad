//! Errors whose text is written to be shown to the person using the app.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    BadPassphrase,
    NeedsPassphrase,
    NoKey,
    Damaged,
    Unsupported,
    InvalidInput,
}

#[derive(Debug, Clone)]
pub struct Fail {
    pub kind: Kind,
    pub message: String,
}

pub type Res<T> = Result<T, Fail>;

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Fail {}

pub fn fail<T>(kind: Kind, message: impl Into<String>) -> Res<T> {
    Err(Fail { kind, message: message.into() })
}

/// Wraps a library error, keeping only its first line: details can run to pages of packet dumps.
pub fn damaged(what: &str, e: impl std::fmt::Display) -> Fail {
    let text = e.to_string();
    let first: String = text.lines().next().unwrap_or("").chars().take(160).collect();
    Fail { kind: Kind::Damaged, message: format!("{what} ({first}).") }
}
