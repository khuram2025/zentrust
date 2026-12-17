fn main() {
    println!("cargo:rerun-if-changed=desktop.manifest");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let arg = |s: &str| println!("cargo:rustc-link-arg-bin=zt-desktop={s}");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        arg("/MANIFEST:EMBED");
        arg("/MANIFESTUAC:NO");
        arg(&format!(
            "/MANIFESTINPUT:{}\\desktop.manifest",
            env!("CARGO_MANIFEST_DIR")
        ));
    } else {
        let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
        let rc = out.join("desktop.rc");
        let obj = out.join("desktop.o");
        // Recent MinGW GCC adds a second asInvoker manifest in its endfiles.
        // Keep the CRT terminator but supply only our own application manifest.
        let specs = out.join("desktop.specs");
        std::fs::write(&specs, "*endfile:\ncrtend.o%s\n\n").unwrap();
        arg(&format!("-specs={}", specs.display()));
        std::fs::write(&rc, "1 24 \"desktop.manifest\"\n").unwrap();
        let status = std::process::Command::new(
            std::env::var_os("WINDRES").unwrap_or_else(|| "windres".into()),
        )
        .arg(&rc)
        .args(["-O", "coff", "-o"])
        .arg(&obj)
        .status()
        .expect("Windows resource compiler");
        assert!(status.success());
        arg(obj.to_str().unwrap());
    }
}
