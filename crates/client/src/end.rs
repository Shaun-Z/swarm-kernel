//! How a call ended, for a caller that has no eyes for a sentence: a script.

/// The groups of SPEC §12.8. "Nothing was done" and "unknown" are never the same group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The call did what it was asked for.
    Done,
    /// This program failed, and nothing was done.
    Failed,
    /// The input was refused, by this program or by the kernel.
    Input,
    /// The kernel refused, and another try right away does not change that.
    Refused,
    /// The kernel was not reachable, or it refused for a reason that can pass by itself.
    Later,
    /// The kernel may have carried out the call.
    Unknown,
    /// The access has ended, or there is no credential that can be read.
    Access,
}

impl End {
    pub const ALL: [Self; 7] = [
        Self::Done,
        Self::Failed,
        Self::Input,
        Self::Refused,
        Self::Later,
        Self::Unknown,
        Self::Access,
    ];

    /// The exit code of the command.
    pub const fn code(self) -> u8 {
        match self {
            Self::Done => 0,
            Self::Failed => 1,
            Self::Input => 2,
            Self::Refused => 3,
            Self::Later => 4,
            Self::Unknown => 5,
            Self::Access => 6,
        }
    }
}
