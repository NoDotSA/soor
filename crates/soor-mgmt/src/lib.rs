//! Library half of `soor-mgmt`, shared with the all-in-one `soor-server` build.

/// Runs the mgmt service. Placeholder until the service exists.
pub fn run() -> i32 {
    println!("soor-mgmt {}", env!("CARGO_PKG_VERSION"));
    0
}
