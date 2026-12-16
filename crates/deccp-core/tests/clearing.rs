//! Protocol tests for the clearing book, grouped by the part of the book
//! they exercise. They build as one test binary; `support` holds the
//! authority fixture, the port stand-ins and the builders they share.

#[path = "clearing/authority.rs"]
mod authority;
#[path = "clearing/cycles.rs"]
mod cycles;
#[path = "clearing/defaults.rs"]
mod defaults;
#[path = "clearing/guarantees.rs"]
mod guarantees;
#[path = "clearing/lifecycle.rs"]
mod lifecycle;
#[path = "clearing/restore.rs"]
mod restore;
#[path = "clearing/support.rs"]
mod support;
