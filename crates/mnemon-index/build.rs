fn main() {
    println!("cargo:rerun-if-env-changed=MNEMON_VERSION");
    let ver = std::env::var("MNEMON_VERSION")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "1.0.0".to_string());
    println!("cargo:rustc-env=MNEMON_BUILD_VERSION={ver}");
}
