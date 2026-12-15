//! Runs against real or software TPMs named in the environment. Skips when
//! they are not set. `lab/tpm-test.sh` starts two software TPMs and runs this.
//!
//! - `ZT_TEST_TPM_TCTI`: the device under test.
//! - `ZT_TEST_TPM_TCTI_OTHER`: a second, different TPM ("another laptop").
#![cfg(feature = "tpm")]

use zt_keystore::Sealer;
use zt_keystore::tpm::TpmSealer;

fn tcti(var: &str) -> Option<String> {
    let v = std::env::var(var).ok();
    if v.is_none() {
        eprintln!("skipping: {var} not set");
    }
    v
}

#[test]
fn seal_and_unseal_on_the_same_tpm() {
    let Some(t) = tcti("ZT_TEST_TPM_TCTI") else {
        return;
    };
    let secret = [0x5Au8; 64];
    let blob = TpmSealer::open(&t).unwrap().seal(&secret).unwrap();
    assert!(
        !blob.windows(8).any(|w| w == [0x5A; 8]),
        "secret must not appear in the blob"
    );
    // A fresh connection (as after a reboot) recovers the same secret.
    let back = TpmSealer::open(&t).unwrap().unseal(&blob).unwrap();
    assert_eq!(back, secret);
}

#[test]
fn tampered_blob_is_refused() {
    let Some(t) = tcti("ZT_TEST_TPM_TCTI") else {
        return;
    };
    let mut s = TpmSealer::open(&t).unwrap();
    let mut blob = s.seal(b"wireguard secret").unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    assert!(s.unseal(&blob).is_err());
    assert!(s.unseal(b"not a blob").is_err());
}

#[test]
fn copied_blob_is_useless_on_another_tpm() {
    let Some(a) = tcti("ZT_TEST_TPM_TCTI") else {
        return;
    };
    let Some(b) = tcti("ZT_TEST_TPM_TCTI_OTHER") else {
        return;
    };
    let blob = TpmSealer::open(&a)
        .unwrap()
        .seal(b"wireguard secret")
        .unwrap();
    let err = TpmSealer::open(&b).unwrap().unseal(&blob).unwrap_err();
    eprintln!("other TPM refused as expected: {err}");
}
