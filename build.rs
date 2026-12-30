//! Generates the gNMI messages and client from their protobuf definitions.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");

    // protox is a pure Rust compiler: building does not require `protoc`.
    let descriptors = protox::compile(
        ["github.com/openconfig/gnmi/proto/gnmi/gnmi.proto"],
        ["proto"],
    )?;
    tonic_prost_build::configure().compile_fds(descriptors)?;
    Ok(())
}
