#![no_main]

use libfuzzer_sys::fuzz_target;
use soveca_attest::{verify_sigstore_bundle, SigstoreBundle};
use soveca_core::SovecaConfig;
use soveca_regcorpus::verify_signed_bundle_file;
use soveca_vex::VexPolicyFile;

fuzz_target!(|data: &[u8]| {
    if let Ok(bundle) = serde_json::from_slice::<SigstoreBundle>(data) {
        let _ = verify_sigstore_bundle("artifact.json", data, &bundle, "");
    }
    if let Ok(tmp) = tempfile::tempdir() {
        let yaml_path = tmp.path().join("input.yaml");
        let _ = std::fs::write(&yaml_path, data);
        let _ = SovecaConfig::from_yaml_file(&yaml_path);
        let _ = VexPolicyFile::from_yaml_file(&yaml_path);

        let reg_path = tmp.path().join("bundle.json.gz");
        let _ = std::fs::write(&reg_path, data);
        let _ = verify_signed_bundle_file(&reg_path, "");
    }
});
