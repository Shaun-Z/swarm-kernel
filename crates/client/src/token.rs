//! The credential file: one line with the token of a session (SPEC §12.7).

use std::fmt;
use std::path::Path;

use zeroize::Zeroizing;

use crate::file;

/// The most that a credential file may hold.
pub const MAX_FILE: usize = 1_024;

/// A bearer token. It is wiped when it goes, and `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(Zeroizing<String>);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

/// The file is missing, is not private, or holds no token. It says no more, so that no caller
/// can show a path or a part of the content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoToken;

impl Token {
    /// The text of a token, as the kernel gave it.
    pub fn parse(text: &str) -> Result<Self, NoToken> {
        match swarm_kernel_proto::b64::decode_32(text) {
            Ok(mut bytes) => {
                zeroize::Zeroize::zeroize(&mut bytes);
                Ok(Self(Zeroizing::new(text.to_owned())))
            }
            Err(_) => Err(NoToken),
        }
    }

    /// Reads a credential file: an absolute path, in a directory that is private too.
    pub fn read(path: &Path) -> Result<Self, NoToken> {
        let dir = path
            .parent()
            .filter(|_| path.is_absolute())
            .ok_or(NoToken)?;
        file::check_dir(dir).map_err(|_| NoToken)?;
        let bytes = file::read(path, MAX_FILE, true).map_err(|_| NoToken)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| NoToken)?;
        Self::parse(text.strip_suffix('\n').unwrap_or(text))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}
