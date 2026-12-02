//! 32-byte secret files (node keys, development master keys): created once,
//! readable only by their owner, wiped from memory after use.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use zeroize::Zeroizing;

/// Creates `path` holding `secret`; fails if it exists. On Unix the file is
/// mode 0600. On Windows access follows the directory's ACL, which the
/// caller must restrict.
pub fn create(path: &Path, secret: &[u8; 32]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(secret)?;
    f.sync_all()
}

/// Reads a secret file that must hold exactly 32 bytes.
pub fn read(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(fs::read(path)?);
    let mut out = Zeroizing::new([0u8; 32]);
    if bytes.len() != out.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "secret file must hold exactly 32 bytes",
        ));
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}
