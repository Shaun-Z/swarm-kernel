//! What the intents of the extension carry beside the fields of the kernel (SPEC §15.12).

/// Empty for an intent of the kernel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntentPart {
    /// `workspace`: the Project that gets the new Workspace.
    pub project_ref: Option<String>,
    /// `publish`: the digest of the files to write.
    pub publication_digest: Option<[u8; 32]>,
}
