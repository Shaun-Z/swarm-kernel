//! The kernel error model (SPEC §6). Display strings are English, contain no secrets,
//! paths or message content, and are safe to put on the wire.

use std::fmt;

/// Wire error codes, exactly the SPEC §6 table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorCode {
    ProtocolError,
    UnsupportedVersion,
    Unauthenticated,
    UnsupportedCredential,
    Forbidden,
    NotFound,
    InvalidParams,
    Conflict,
    Busy,
    StaleLease,
    CorruptStore,
    Internal,
}

impl ErrorCode {
    pub const ALL: [ErrorCode; 12] = [
        ErrorCode::ProtocolError,
        ErrorCode::UnsupportedVersion,
        ErrorCode::Unauthenticated,
        ErrorCode::UnsupportedCredential,
        ErrorCode::Forbidden,
        ErrorCode::NotFound,
        ErrorCode::InvalidParams,
        ErrorCode::Conflict,
        ErrorCode::Busy,
        ErrorCode::StaleLease,
        ErrorCode::CorruptStore,
        ErrorCode::Internal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::ProtocolError => "protocol_error",
            ErrorCode::UnsupportedVersion => "unsupported_version",
            ErrorCode::Unauthenticated => "unauthenticated",
            ErrorCode::UnsupportedCredential => "unsupported_credential",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::NotFound => "not_found",
            ErrorCode::InvalidParams => "invalid_params",
            ErrorCode::Conflict => "conflict",
            ErrorCode::Busy => "busy",
            ErrorCode::StaleLease => "stale_lease",
            ErrorCode::CorruptStore => "corrupt_store",
            ErrorCode::Internal => "internal",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.as_str() == text)
    }

    /// Codes after which the connection is closed.
    pub const fn closes_connection(self) -> bool {
        matches!(
            self,
            ErrorCode::ProtocolError | ErrorCode::Unauthenticated | ErrorCode::UnsupportedVersion
        )
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refused operation. `Display` is the wire `message`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KernelError {
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    #[error("no common protocol version")]
    UnsupportedVersion { supported: Vec<String> },
    #[error("authentication failed")]
    Unauthenticated,
    #[error("this credential form is not supported")]
    UnsupportedCredential,
    #[error("the operation is not permitted")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("invalid parameters: {0}")]
    InvalidParams(String),
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error("the kernel is busy; retry later")]
    Busy { retry_after_ms: u64 },
    #[error("the lease epoch is not current")]
    StaleLease,
    #[error("stored data failed an integrity check; the operation was refused")]
    CorruptStore,
    #[error("internal error")]
    Internal,
}

impl KernelError {
    pub const fn code(&self) -> ErrorCode {
        match self {
            KernelError::Protocol(_) => ErrorCode::ProtocolError,
            KernelError::UnsupportedVersion { .. } => ErrorCode::UnsupportedVersion,
            KernelError::Unauthenticated => ErrorCode::Unauthenticated,
            KernelError::UnsupportedCredential => ErrorCode::UnsupportedCredential,
            KernelError::Forbidden => ErrorCode::Forbidden,
            KernelError::NotFound => ErrorCode::NotFound,
            KernelError::InvalidParams(_) => ErrorCode::InvalidParams,
            KernelError::Conflict(_) => ErrorCode::Conflict,
            KernelError::Busy { .. } => ErrorCode::Busy,
            KernelError::StaleLease => ErrorCode::StaleLease,
            KernelError::CorruptStore => ErrorCode::CorruptStore,
            KernelError::Internal => ErrorCode::Internal,
        }
    }
}

impl From<crate::traits::StoreError> for KernelError {
    fn from(error: crate::traits::StoreError) -> Self {
        use crate::traits::StoreError;
        match error {
            StoreError::Corrupt => KernelError::CorruptStore,
            StoreError::Conflict => KernelError::Conflict("the stored state changed"),
            StoreError::Exhausted | StoreError::Injected(_) | StoreError::Unavailable => {
                KernelError::Internal
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip() {
        for code in ErrorCode::ALL {
            assert_eq!(ErrorCode::parse(code.as_str()), Some(code));
        }
        assert_eq!(ErrorCode::parse("nope"), None);
    }
}
