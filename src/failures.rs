use std::fmt::{Display, Formatter};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultErrorKind {
    Internal,
    Denied,
    NotFound,
}

#[derive(Debug, Clone)]
pub struct VaultError {
    pub kind: VaultErrorKind,
    pub message: String,
}

impl VaultError {
    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            kind: VaultErrorKind::Internal,
            message: message.into(),
        }
    }

    pub fn denied(message: impl Into<String>) -> Self {
        Self {
            kind: VaultErrorKind::Denied,
            message: message.into(),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            kind: VaultErrorKind::NotFound,
            message: message.into(),
        }
    }
}

impl Display for VaultError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for VaultError {}

pub fn js_err(value: impl std::fmt::Debug) -> VaultError {
    VaultError::internal(format!("{value:?}"))
}
