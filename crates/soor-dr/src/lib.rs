//! Library half of `soor-dr`, shared with the all-in-one `soor-server` build.

/// Runs the dr service. Placeholder until the service exists.
pub fn run() -> i32 {
    println!("soor-dr {}", env!("CARGO_PKG_VERSION"));
    0
}
