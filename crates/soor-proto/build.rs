//! Compiles the wire protocol with protox (pure Rust; no `protoc` needed).
//! Shared IDs come from `soor-core`'s generated types, so a ChunkId is the
//! same Rust type in the catalogue and on the wire.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    println!("cargo:rerun-if-changed=../soor-core/proto");
    let fds = protox::compile(
        ["soor/v1/backup.proto", "soor/v1/cluster.proto"],
        ["proto", "../soor-core/proto"],
    )?;
    tonic_prost_build::configure()
        .extern_path(".soor.v1.ChunkId", "::soor_core::catalogue::pb::ChunkId")
        .extern_path(".soor.v1.NodeId", "::soor_core::catalogue::pb::NodeId")
        .extern_path(".soor.v1.ChunkPtr", "::soor_core::catalogue::pb::ChunkPtr")
        .extern_path(
            ".soor.v1.RetentionPolicy",
            "::soor_core::catalogue::pb::RetentionPolicy",
        )
        .compile_fds(fds)?;
    Ok(())
}
