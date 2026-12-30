use std::{env, path::PathBuf, process::Command};

fn manifest_dir() -> PathBuf {
    env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")))
}

fn compile_icons() {
    let assets = manifest_dir().join("assets");
    println!("cargo:rerun-if-changed={}", assets.display());
    println!("cargo:rerun-if-env-changed=RC");
    let host_arch = match env::consts::ARCH {
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => "x64",
    };
    let compiler = env::var_os("RC")
        .map(PathBuf::from)
        .or_else(|| {
            env::split_paths(&env::var_os("PATH")?)
                .map(|p| p.join("rc.exe"))
                .find(|p| p.is_file())
        })
        .or_else(|| {
            let sdk = env::var_os("WindowsSdkDir")
                .map(PathBuf::from)
                .or_else(|| {
                    Some(PathBuf::from(env::var_os("ProgramFiles(x86)")?).join("Windows Kits/10"))
                })?;
            let mut versions: Vec<_> = sdk
                .join("bin")
                .read_dir()
                .ok()?
                .flatten()
                .map(|d| d.path().join(host_arch).join("rc.exe"))
                .filter(|p| p.is_file())
                .collect();
            versions.sort();
            versions.pop()
        })
        .expect("Windows SDK resource compiler rc.exe (or set RC)");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("icons.res");
    let status = Command::new(compiler)
        .current_dir(assets)
        .args(["/nologo", "/fo"])
        .arg(&output)
        .arg("icons.rc")
        .status()
        .expect("run resource compiler");
    assert!(status.success(), "could not compile ProxySwitch icons");
    println!(
        "cargo:rustc-link-arg-bin=proxyswitch-ui={}",
        output.display()
    );
}

fn main() {
    let manifest = manifest_dir().join("app.manifest");
    println!("cargo:rerun-if-changed={}", manifest.display());
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        compile_icons();
        println!("cargo:rustc-link-arg-bin=proxyswitch-ui=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=proxyswitch-ui=/MANIFESTINPUT:{}",
            manifest.display()
        );
        println!("cargo:rustc-link-arg-bin=proxyswitch-ui=/MANIFESTUAC:NO");
    }
}
