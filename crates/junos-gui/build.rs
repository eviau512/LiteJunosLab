use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico_path = manifest_dir
        .join("..")
        .join("..")
        .join("assets")
        .join("icons")
        .join("LiteJunosLab.ico");
    println!("cargo:rerun-if-changed={}", ico_path.display());

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let abs_ico = fs::canonicalize(&ico_path).unwrap_or(ico_path);
    // Strip Windows verbatim prefix `\\?\` so rc.exe / windres.exe handles the path cleanly.
    let ico_str = abs_ico
        .to_string_lossy()
        .trim_start_matches("\\\\?\\")
        .replace('\\', "\\\\");

    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".into());
    let mut parts = pkg_ver.split('.').filter_map(|p| p.parse::<u16>().ok());
    let maj = parts.next().unwrap_or(0);
    let min = parts.next().unwrap_or(1);
    let pat = parts.next().unwrap_or(0);
    let ver_comma = format!("{maj},{min},{pat},0");
    let ver_dot = format!("{maj}.{min}.{pat}.0");

    let rc_content = format!(
        r#"1 ICON "{ico}"

1 VERSIONINFO
FILEVERSION {ver_comma}
PRODUCTVERSION {ver_comma}
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "LiteJunosLab Contributors"
      VALUE "FileDescription", "LiteJunosLab - Junos Network Simulator"
      VALUE "FileVersion", "{ver_dot}"
      VALUE "InternalName", "LiteJunosLab"
      VALUE "OriginalFilename", "LiteJunosLab.exe"
      VALUE "ProductName", "LiteJunosLab"
      VALUE "ProductVersion", "{ver_dot}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0409, 1200
  END
END
"#,
        ico = ico_str,
        ver_comma = ver_comma,
        ver_dot = ver_dot
    );

    let rc_path = out_dir.join("app.rc");
    let res_path = out_dir.join("app.res");
    fs::write(&rc_path, rc_content).expect("write app.rc");

    let compiled = compile_with_rc(&rc_path, &res_path) || compile_with_windres(&rc_path, &res_path);
    if !compiled {
        panic!("Failed to compile Windows icon resource (neither rc.exe nor windres.exe succeeded)");
    }

    println!("cargo:rustc-link-arg-bin=LiteJunosLab={}", res_path.display());
}

fn find_rc_exe() -> Option<PathBuf> {
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(kits_bin) {
        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("x64").join("rc.exe"))
            .filter(|p| p.is_file())
            .collect();
        candidates.sort();
        if let Some(latest) = candidates.pop() {
            return Some(latest);
        }
    }
    None
}

fn compile_with_rc(rc_path: &Path, res_path: &Path) -> bool {
    let Some(rc) = find_rc_exe() else {
        return false;
    };
    Command::new(rc)
        .arg("/nologo")
        .arg("/fo")
        .arg(res_path)
        .arg(rc_path)
        .status()
        .is_ok_and(|s| s.success())
}

fn compile_with_windres(rc_path: &Path, res_path: &Path) -> bool {
    Command::new("windres.exe")
        .args(["--input-format=rc", "--output-format=res", "-O", "res", "-o"])
        .arg(res_path)
        .arg(rc_path)
        .status()
        .is_ok_and(|s| s.success())
}
