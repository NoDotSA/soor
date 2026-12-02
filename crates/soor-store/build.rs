//! Compiles the storage records with protox (pure Rust; no `protoc` needed).

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    println!("cargo:rerun-if-changed=../soor-core/proto");
    let fds = protox::compile(["soor/v1/store.proto"], ["proto", "../soor-core/proto"])?;
    prost_build::Config::new()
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
