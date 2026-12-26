use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let sources = [
        ("src/darwin_shim.c", "darwin_shim.o"),
        ("src/darwin_proc_shim.c", "darwin_proc_shim.o"),
        ("src/darwin_attr_shim.c", "darwin_attr_shim.o"),
    ];
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let lib_path = out_dir.join("libdarwin_shim.a");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let clang_arch = match target_arch.as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => other,
    };

    let mut objs = Vec::with_capacity(sources.len());
    for (src, obj_name) in &sources {
        println!("cargo:rerun-if-changed={}", src);
        let obj_path = out_dir.join(obj_name);
        let status = Command::new("clang")
            .args([
                "-O2",
                "-Wall",
                "-Wextra",
                "-arch",
                clang_arch,
                "-mmacosx-version-min=12.0",
                "-c",
                src,
                "-o",
            ])
            .arg(&obj_path)
            .status()
            .expect("failed to invoke clang");
        assert!(status.success(), "clang failed to compile {}", src);
        objs.push(obj_path);
    }

    let mut ar = Command::new("ar");
    ar.args(["crs"]).arg(&lib_path);
    for obj in &objs {
        ar.arg(obj);
    }
    let ar_status = ar.status().expect("failed to invoke ar");
    assert!(ar_status.success(), "ar failed to archive libdarwin_shim.a");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=darwin_shim");
}
