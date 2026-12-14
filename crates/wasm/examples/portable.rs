//! Native conformance driver; not a network service.
use std::io::{Read, Write};
fn main() -> std::io::Result<()> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(unimatrix_wasm::MAX_INPUT as u64 + 1)
        .read_to_end(&mut bytes)?;
    let output = if std::env::args().nth(1).as_deref() == Some("--managed") {
        unimatrix_wasm::managed_registration(&bytes)
    } else {
        unimatrix_wasm::verify(&bytes)
    };
    writeln!(std::io::stdout(), "{}", output)
}
