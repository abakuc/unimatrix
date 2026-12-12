//! Native conformance driver; not a network service.
use std::io::{Read, Write};
fn main() -> std::io::Result<()> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(unimatrix_wasm::MAX_INPUT as u64 + 1)
        .read_to_end(&mut bytes)?;
    writeln!(std::io::stdout(), "{}", unimatrix_wasm::verify(&bytes))
}
