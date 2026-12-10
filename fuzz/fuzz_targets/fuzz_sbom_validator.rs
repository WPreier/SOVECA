#![no_main]

use libfuzzer_sys::fuzz_target;
use soveca_sbom::validate_sbom;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = validate_sbom(&text, false);
    let _ = validate_sbom(&text, true);
});
