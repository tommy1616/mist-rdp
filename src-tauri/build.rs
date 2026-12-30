fn main() {
    #[cfg(target_os = "macos")]
    {
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
            println!("cargo:rerun-if-changed=src/macos_biometrics.m");
            cc::Build::new()
                .file("src/macos_biometrics.m")
                .flag("-fobjc-arc")
                .compile("mist_macos_biometrics");
            println!("cargo:rustc-link-lib=framework=LocalAuthentication");
            println!("cargo:rustc-link-lib=framework=Foundation");
        }
    }
    tauri_build::build()
}
