#![no_main]

use libfuzzer_sys::fuzz_target;
use soveca_sbom::{JavaScriptScanner, VendoredAssetScanner};

fuzz_target!(|data: &[u8]| {
    if let Ok(tmp) = tempfile::tempdir() {
        for fname in [
            "package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "bun.lock",
            "package.json",
        ] {
            let p = tmp.path().join(fname);
            let _ = std::fs::write(&p, data);
            let _ = JavaScriptScanner.collect(&p);
        }

        let js = tmp.path().join("vendor.min.js");
        let _ = std::fs::write(&js, data);
        let _ = VendoredAssetScanner.collect(&js);
    }
});
