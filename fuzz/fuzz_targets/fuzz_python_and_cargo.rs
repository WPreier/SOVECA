#![no_main]

use libfuzzer_sys::fuzz_target;
use soveca_sbom::{PythonScanner, RustCargoScanner};

fuzz_target!(|data: &[u8]| {
    if let Ok(tmp) = tempfile::tempdir() {
        for fname in ["uv.lock", "poetry.lock", "pyproject.toml", "requirements.txt"] {
            let p = tmp.path().join(fname);
            let _ = std::fs::write(&p, data);
            let _ = PythonScanner.collect(&p);
        }

        let lock = tmp.path().join("Cargo.lock");
        let _ = std::fs::write(&lock, data);
        let _ = RustCargoScanner.collect(&lock);
    }
});
