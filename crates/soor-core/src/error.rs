/// Errors from `soor-core`. Every malformed or hostile input maps to one of
/// these; parsing never panics.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("framed chunk is truncated")]
    Truncated,
    #[error("bad magic bytes")]
    BadMagic,
    #[error("unsupported chunk format version {0}")]
    UnsupportedVersion(u16),
    #[error("unknown chunk kind {0}")]
    UnknownKind(u8),
    #[error("unknown compression flag {0}")]
    UnknownCompression(u8),
    #[error("plaintext length {0} exceeds the maximum chunk size")]
    PlainTooLarge(u64),
    #[error("framed chunk lengths are inconsistent")]
    LengthMismatch,
    #[error("no key with key_id {0} in the key ring")]
    UnknownKeyId(u32),
    #[error("key_id {0} already exists or is invalid")]
    InvalidKeyId(u32),
    #[error("chunk failed authentication")]
    Decrypt,
    #[error("signed chunk has a bad signature")]
    BadSignature,
    #[error("chunk is not a signed DR chunk")]
    NotSigned,
    #[error("chunk failed to decompress")]
    Decompress,
    #[error("decrypted plaintext does not match its chunk ID")]
    ChunkIdMismatch,
    #[error("the stored bytes are not the copy that was asked for")]
    WrongCopy,
    #[error("invalid chunking parameters: {0}")]
    InvalidParams(&'static str),
    #[error("compression failed")]
    Compress,
    #[error("invalid catalogue: {0}")]
    InvalidCatalogue(&'static str),
    #[error("encoded tree is {0} bytes, over the maximum chunk size")]
    TreeTooLarge(usize),
    #[error("a single catalogue entry encodes to {0} bytes, over the maximum chunk size")]
    EntryTooLarge(usize),
    #[error("expected a {expected:?} chunk, found {found:?}")]
    WrongKind {
        expected: crate::Kind,
        found: crate::Kind,
    },
    #[error("the operating system's random source failed")]
    Random,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
