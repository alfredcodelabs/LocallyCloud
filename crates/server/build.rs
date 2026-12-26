use std::io::Write;
use std::path::{Component, Path, PathBuf};

const TABLE: &str = "src/views/assets.rs";
const MACRO: &str = "gzip!(\"";
const WORKSPACE: &str = "../..";

fn main() {
    println!("cargo:rerun-if-changed={TABLE}");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    build_ec2_image(&out);
    let table = std::fs::read_to_string(TABLE).expect("asset table is readable");
    for (start, _) in table.match_indices(MACRO) {
        let rest = &table[start + MACRO.len()..];
        let name = &rest[..rest.find('"').expect("gzip! path is a string literal")];
        assert!(
            Path::new(name)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
            "embedded asset {name} must be a plain workspace-relative path"
        );
        let source = Path::new(WORKSPACE).join(name);
        println!("cargo:rerun-if-changed={}", source.display());
        let body = std::fs::read(&source).unwrap_or_else(|e| panic!("embedded asset {name}: {e}"));
        let mut encoder = flate2::GzBuilder::new().write(Vec::new(), flate2::Compression::best());
        encoder.write_all(&body).expect("in-memory gzip");
        let mut target = out.join(name);
        std::fs::create_dir_all(target.parent().expect("asset path has a parent"))
            .expect("OUT_DIR is writable");
        target.as_mut_os_string().push(".gz");
        std::fs::write(&target, encoder.finish().expect("in-memory gzip"))
            .expect("OUT_DIR is writable");
    }
}

fn build_ec2_image(out: &Path) {
    const SOURCE: &str = "guest/ec2_http.c";
    const ENTRY: &str = "guest/ec2_entry.S";
    println!("cargo:rerun-if-changed={SOURCE}");
    println!("cargo:rerun-if-changed={ENTRY}");
    let executable = out.join("ec2-httpd");
    let result = cc::Build::new()
        .get_compiler()
        .to_command()
        .args([
            "-Os",
            "-ffreestanding",
            "-fno-stack-protector",
            "-fno-pie",
            "-nostdlib",
            "-static",
            "-Wl,--build-id=none",
            "-Wl,-s",
            "-Wall",
            "-Wextra",
            "-Werror",
            SOURCE,
            ENTRY,
            "-o",
        ])
        .arg(&executable)
        .status()
        .expect("run the target C compiler for the built-in EC2 image");
    assert!(result.success(), "build the built-in EC2 HTTP guest");

    let layer = std::fs::File::create(out.join("ec2-http.tar")).expect("create built-in EC2 layer");
    let mut archive = tar::Builder::new(layer);
    for directory in ["bin", "dev", "proc", "sys", "tmp"] {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_mode(0o755);
        header.set_size(0);
        archive
            .append_data(&mut header, directory, std::io::empty())
            .expect("append EC2 layer directory");
    }
    let guest = std::fs::read(executable).expect("read the built-in EC2 HTTP guest");
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o755);
    header.set_size(guest.len() as u64);
    archive
        .append_data(&mut header, "bin/httpd", guest.as_slice())
        .expect("append EC2 HTTP guest");
    archive.finish().expect("finish built-in EC2 layer");
}
