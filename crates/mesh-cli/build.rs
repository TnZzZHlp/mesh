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

    let mut manifest = fs::File::create(out.join("assets.rs"))?;
    writeln!(manifest, "&[")?;
    for (i, (name, path)) in entries.iter().enumerate() {
        let data = fs::read(path)?;
        let mut compressed = Vec::new();
        io::copy(
            &mut brotli::CompressorReader::new(&data[..], 4096, 11, 22),
            &mut compressed,
        )?;
        let br = compressed.len() < data.len();
        fs::write(
            out.join(format!("asset-{i}")),
            if br { &compressed } else { &data },
        )?;
        let hash = hex::encode(Sha256::digest(&data));
        writeln!(
            manifest,
            "({name:?}, include_bytes!(concat!(env!(\"OUT_DIR\"), \"/asset-{i}\")), {br}, {hash:?}),"
        )?;
    }
    writeln!(manifest, "]")
}
