use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let native_dir = manifest_dir.join("../../native");
    let include_dir = native_dir.join("include");

    println!("cargo:rerun-if-changed={}", native_dir.display());

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .include(&include_dir)
        .file(native_dir.join("common/command_classifier.cpp"));

    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        build.flag("/std:c++20");
    } else {
        build.flag("-std=c++20");
    }

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    match target_os.as_str() {
        "macos" => {
            build.file(native_dir.join("macos/diskarb_hal.cpp"));
            println!("cargo:rustc-link-lib=framework=DiskArbitration");
            println!("cargo:rustc-link-lib=framework=CoreFoundation");
            println!("cargo:rustc-link-lib=framework=IOKit");
        }
        "windows" => {
            build.file(native_dir.join("windows/vds_ioctl_hal.cpp"));
            println!("cargo:rustc-link-lib=wbemuuid");
            println!("cargo:rustc-link-lib=ole32");
            println!("cargo:rustc-link-lib=oleaut32");
            println!("cargo:rustc-link-lib=advapi32");
        }
        _ => {
            build.file(native_dir.join("linux/blockdev_hal.cpp"));
        }
    }

    build.compile("aegis_hal_native");
}
