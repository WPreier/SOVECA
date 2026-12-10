#![no_main]

use libfuzzer_sys::fuzz_target;
use soveca_core::SovecaConfig;
use soveca_sbom::{
    CmsAdapter, DrupalAdapter, Magento2Adapter, OdooAdapter, Typo3Adapter, ZammadAdapter,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(tmp) = tempfile::tempdir() {
        let root = tmp.path();
        let _ = std::fs::create_dir_all(root.join("typo3conf/ext/demo"));
        let _ = std::fs::write(root.join("typo3conf/PackageStates.php"), data);
        let _ = std::fs::write(root.join("typo3conf/ext/demo/ext_emconf.php"), data);

        let _ = std::fs::create_dir_all(root.join("app/code/Vendor/Mod/etc"));
        let _ = std::fs::create_dir_all(root.join("app/etc"));
        let _ = std::fs::write(root.join("app/etc/config.php"), data);
        let _ = std::fs::write(root.join("app/code/Vendor/Mod/etc/module.xml"), data);

        let _ = std::fs::create_dir_all(root.join("modules/custom"));
        let _ = std::fs::write(root.join("modules/custom/custom.info.yml"), data);

        let _ = std::fs::create_dir_all(root.join("addons/sample"));
        let _ = std::fs::write(root.join("addons/sample/__manifest__.py"), data);
        let _ = std::fs::write(root.join("Gemfile.lock"), data);

        let cfg = SovecaConfig::default();
        let mut bom = soveca_core::InternalBom {
            serial_number: "urn:uuid:00000000-0000-0000-0000-000000000001".to_owned(),
            spec_version: "1.7".to_owned(),
            created_at_utc: "2026-12-10T00:00:00Z".to_owned(),
            tool_name: "soveca".to_owned(),
            tool_version: "1.0.0".to_owned(),
            manufacturer: cfg.product.manufacturer.clone(),
            authors: cfg.product.authors.clone(),
            components: Vec::new(),
            dependencies: Vec::new(),
        };

        for adapter in [
            &Typo3Adapter as &dyn CmsAdapter,
            &Magento2Adapter,
            &DrupalAdapter,
            &OdooAdapter,
            &ZammadAdapter,
        ] {
            let _ = adapter.detect(root);
            let _ = adapter.enrich(root, &mut bom);
        }
    }
});
