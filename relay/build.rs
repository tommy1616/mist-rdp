fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "MistRelay");
        res.set("FileDescription", "MistRelay — MistStream Relay Server");
        res.set("LegalCopyright", "Copyright (c) SHXJ");
        if let Err(e) = res.compile() {
            println!("cargo:warning=winresource compile skipped: {}", e);
        }
    }
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=frontend/index.html");
}
