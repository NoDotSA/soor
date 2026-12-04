//! `soor-helper`: the SOOR agent's privileged helpers (Linux).
//!
//! ```text
//! soor-helper journal  --config FILE [--socket PATH] [--allow-user USER]
//! soor-helper snapshot --config FILE [--socket PATH] [--allow-user USER] [--mount-dir DIR]
//! soor-helper hook     --config FILE [--socket PATH] [--allow-user USER] [--run-dir DIR]
//! ```
//!
//! Without `--socket` the listening socket comes from systemd (`journal`),
//! or the connection is standard input and output (`snapshot`, `hook`: one
//! process per connection).

#[cfg(target_os = "linux")]
mod linux;

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        linux::main()
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("soor-helper is only needed on Linux");
        std::process::ExitCode::from(2)
    }
}
