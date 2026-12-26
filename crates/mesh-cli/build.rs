use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

fn collect(dir: &Path, paths: &mut Vec<PathBuf>) -> io::Result<()> {
    println!("cargo:rerun-if-changed={}", dir.display());
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(&path, paths)?;
        } else if kind.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
            paths.push(path);
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    };
    for name in [
        "HEAD",
        "packed-refs",
        &git(&["symbolic-ref", "HEAD"]).unwrap_or_default(),
    ] {
        if !name.is_empty()
            && let Some(path) = git(&["rev-parse", "--git-path", name])
            && std::path::Path::new(&path).exists()
        {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    println!(
        "cargo:rustc-env=MESH_GIT_COMMIT={}",
        git(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "unknown".into())
    );
    println!(
        "cargo:rustc-env=MESH_TARGET={}",
        std::env::var("TARGET").unwrap()
    );
    let root = Path::new("../../web/dist");
    println!("cargo:rerun-if-changed={}", root.display());
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut paths = Vec::new();
    if root.try_exists()? {
        collect(root, &mut paths)?;
    } else {
        println!(
            "cargo:warning=web/dist missing; build the frontend before compiling or use --static-dir"
        );
    }
    let mut entries: Vec<(String, PathBuf)> = paths
        .into_iter()
        .map(|path| {
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .expect("UTF-8 asset path")
                .replace(std::path::MAIN_SEPARATOR, "/");
            (name, path)
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let is_release = env::var("PROFILE").as_deref() == Ok("release");
    let br_quality: u32 = if is_release { 11 } else { 6 };

    let mut manifest = fs::File::create(out.join("assets.rs"))?;
    writeln!(manifest, "&[")?;
    for (name, path) in &entries {
        let data = fs::read(path)?;
        let hash = hex::encode(Sha256::digest(&data));
        let br_file = format!("asset-{hash}-q{br_quality}.br");
        let raw_file = format!("asset-{hash}-raw.bin");
        let br_path = out.join(&br_file);
        let raw_path = out.join(&raw_file);
        let (chosen, br) = if br_path.exists() {
            (br_file, true)
        } else if raw_path.exists() {
            (raw_file, false)
        } else {
            let mut compressed = Vec::new();
            io::copy(
                &mut brotli::CompressorReader::new(&data[..], 4096, br_quality, 22),
                &mut compressed,
            )?;
            if compressed.len() < data.len() {
                fs::write(&br_path, &compressed)?;
                (br_file, true)
            } else {
                fs::write(&raw_path, &data)?;
                (raw_file, false)
            }
        };
        writeln!(
            manifest,
            "({name:?}, include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{chosen}\")), {br}, {hash:?}),"
        )?;
    }
    writeln!(manifest, "]")
}
