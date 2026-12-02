//! `soor-server`: all-in-one DR node plus dashboard, for home users.
//!
//! Until the dashboard exists this runs the DR command line.

fn main() {
    std::process::exit(soor_dr::run());
}
