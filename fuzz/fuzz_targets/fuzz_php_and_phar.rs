#![no_main]

use libfuzzer_sys::fuzz_target;
use soveca_sbom::PhpScanner;

fuzz_target!(|data: &[u8]| {
    if let Ok(tmp) = tempfile::tempdir() {
        let p_lock = tmp.path().join("composer.lock");
        let _ = std::fs::write(&p_lock, data);
        let _ = PhpScanner.collect(&p_lock);

        let p_json = tmp.path().join("composer.json");
        let _ = std::fs::write(&p_json, data);
        let _ = PhpScanner.collect(&p_json);

        let phar = tmp.path().join("tool.phar");
        let _ = std::fs::write(&phar, data);
        let _ = PhpScanner.collect(&phar);
    }
});
