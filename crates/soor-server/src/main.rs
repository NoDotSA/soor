//! `soor-server`: all-in-one DR node plus dashboard, for home users.

fn main() {
    println!("soor-server {}", env!("CARGO_PKG_VERSION"));
    let dr = soor_dr::run();
    let mgmt = soor_mgmt::run();
    std::process::exit(if dr != 0 { dr } else { mgmt });
}
