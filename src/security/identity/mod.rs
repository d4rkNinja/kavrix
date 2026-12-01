//! Actor identity vocabulary.

/// Actor class for authorization and audit metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorKind {
    /// Human user.
    User,
    /// Agent process.
    Agent,
}
