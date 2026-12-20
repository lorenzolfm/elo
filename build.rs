const EMBEDDED_ASMAP_PATH: &str = "data/ip_asn.dat";

const EMBEDDED_ASMAP_SHA256: [u8; 32] = [
    0x47, 0x8d, 0x61, 0x98, 0x6c, 0x59, 0x36, 0x5c, 0xf8, 0x6c, 0xd2, 0x44, 0x48, 0x5b, 0xbb, 0xe7,
    0x6a, 0x9c, 0xa0, 0xc6, 0x30, 0x86, 0x47, 0x17, 0x28, 0x6d, 0xd1, 0x99, 0x49, 0x87, 0x90, 0x74,
];

fn main() -> std::process::ExitCode {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        println!("cargo::error=elo supports Linux only");
        return std::process::ExitCode::SUCCESS;
    }
    println!("cargo::rerun-if-changed={EMBEDDED_ASMAP_PATH}");
    let bytes = match std::fs::read(EMBEDDED_ASMAP_PATH) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("failed to read {EMBEDDED_ASMAP_PATH}: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let actual = bitcoin_hashes::sha256::Hash::hash(&bytes).to_byte_array();
    if actual != EMBEDDED_ASMAP_SHA256 {
        eprintln!("sha256 mismatch for {EMBEDDED_ASMAP_PATH}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
