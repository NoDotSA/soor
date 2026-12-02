//! `soor`: agent daemon and all client/admin CLI commands.

fn main() {
    std::process::exit(soor_agent::cli::run(std::env::args_os()));
}
