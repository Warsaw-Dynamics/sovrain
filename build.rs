//! Embeds the static assets at compile time: the Java module's `static/` at the root, the idp-theme webjar and
//! the one vendored htmx file under `/webjars/...`. Emits `$OUT_DIR/assets.rs`, a table sorted by URL path.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const SOURCES: &[(&str, &str)] = &[
    ("assets/static", ""),
    ("assets/idp-theme", "/webjars/idp-theme/2.0.0"),
    // Not under a `dist` folder on disk: the repository's .dockerignore drops every `dist`, and the image was built without htmx.
    ("vendor/htmx.org", "/webjars/htmx.org/4.0.0-beta2/dist"),
];

/// Pages cannot work without these; a build that lost one (an ignore rule, a moved folder) must fail, not ship.
const REQUIRED: &[&str] = &[
    "/webjars/htmx.org/4.0.0-beta2/dist/htmx.min.js",
    "/webjars/idp-theme/2.0.0/theme.css",
    "/styles.css",
];

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by cargo"));
    let mut assets = Vec::new();
    for (dir, prefix) in SOURCES {
        let dir = root.join(dir);
        println!("cargo:rerun-if-changed={}", dir.display());
        collect(&dir, prefix, &mut assets);
    }
    assets.sort();
    for required in REQUIRED {
        assert!(
            assets.iter().any(|(url, _)| url == required),
            "static asset {required} is missing from the build"
        );
    }
    let mut out = String::from("pub static ASSETS: &[(&str, &[u8])] = &[\n");
    for (url, file) in &assets {
        writeln!(out, "    ({url:?}, include_bytes!({:?})),", file.display()).expect("writing to a String");
    }
    out.push_str("];\n");
    let target = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR is set by cargo")).join("assets.rs");
    std::fs::write(&target, out).unwrap_or_else(|e| panic!("writing {}: {e}", target.display()));
}

fn collect(dir: &Path, prefix: &str, assets: &mut Vec<(String, PathBuf)>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("static asset directory {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("reading a directory entry").path();
        let name = path
            .file_name()
            .expect("entry has a name")
            .to_string_lossy()
            .into_owned();
        let url = format!("{prefix}/{name}");
        if path.is_dir() {
            collect(&path, &url, assets);
        } else {
            assets.push((url, path.canonicalize().expect("asset path resolves")));
        }
    }
}
