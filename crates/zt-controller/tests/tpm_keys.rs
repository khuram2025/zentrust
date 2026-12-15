//! The controller's keys sealed to a real TPM 2.0 (software TPMs from
//! `lab/tpm-test.sh`). Skipped unless ZT_TEST_TPM_TCTI and
//! ZT_TEST_TPM_TCTI_OTHER name two TPMs.
#![cfg(feature = "tpm")]

use std::fs;

#[test]
fn controller_keys_are_sealed_to_the_appliance_tpm() {
    let (Ok(tpm), Ok(other)) = (
        std::env::var("ZT_TEST_TPM_TCTI"),
        std::env::var("ZT_TEST_TPM_TCTI_OTHER"),
    ) else {
        eprintln!("skipped: no TPMs configured (run lab/tpm-test.sh)");
        return;
    };
    let dir = std::env::temp_dir().join(format!("zt-tpm-keys-{}", uuid::Uuid::new_v4()));
    let names = vec!["ctl.test".to_string()];
    // a plain start, then a start with the TPM seals every secret in place
    let plain = zt_controller::keys::load(&dir, &names, None).unwrap();
    let sealed = zt_controller::keys::load(&dir, &names, Some(&tpm)).unwrap();
    assert_eq!(plain.pin, sealed.pin);
    assert_eq!(plain.map_key.as_bytes(), sealed.map_key.as_bytes());
    for f in ["map.key", "device-tls.key", "admin-tls.key"] {
        assert!(
            fs::read(dir.join(f)).unwrap().starts_with(b"ZTSEALED2\n"),
            "{f}"
        );
    }
    let again = zt_controller::keys::load(&dir, &names, Some(&tpm)).unwrap();
    assert_eq!(again.pin, plain.pin);
    // the same files are useless with another TPM or none
    assert!(zt_controller::keys::load(&dir, &names, Some(&other)).is_err());
    assert!(zt_controller::keys::load(&dir, &names, None).is_err());
    fs::remove_dir_all(&dir).unwrap();
}
