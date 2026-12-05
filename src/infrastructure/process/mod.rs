//! Native process runner adapter.
//!
//! The shell-free process port lives in the execution feature module; this
//! infrastructure module owns the platform implementation.

mod local;

pub use local::LocalProcessRunner;
