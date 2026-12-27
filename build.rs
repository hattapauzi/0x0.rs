use std::{env, fs, path::Path, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=migrations");
    println!("cargo:rerun-if-changed=dashboard/dist");
    println!("cargo:rerun-if-env-changed=ZERO_HOST_REQUIRE_DASHBOARD");
    pages();
}

/// Writes `pages::FILES`: the built dashboard, or nothing when it was not built.
fn pages() {
    let dist = Path::new(&env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("dashboard/dist");
    let mut files = Vec::new();
    if dist.exists() {
        list(&dist, &mut files);
    }
    files.sort();

    let mut names = Vec::new();
    let mut code = String::from("pub static FILES: &[PageFile] = &[\n");
    for file in &files {
        let name = file.strip_prefix(&dist).unwrap().to_str();
        let name = format!("/{}", name.expect("dashboard file name is not UTF-8"));
        let content_type = match file.extension().and_then(|extension| extension.to_str()) {
            Some("html") => "text/html; charset=utf-8",
            Some("js") => "text/javascript; charset=utf-8",
            Some("css") => "text/css; charset=utf-8",
            Some("svg") => "image/svg+xml",
            Some("txt") => "text/plain; charset=utf-8",
            _ => panic!("dashboard/dist{name}: file type is not served"),
        };
        code += &format!(
            "PageFile {{ path: {name:?}, content_type: {content_type:?}, \
             bytes: include_bytes!({file:?}) }},\n"
        );
        names.push(name);
    }
    code += "];\n";

    if env::var_os("ZERO_HOST_REQUIRE_DASHBOARD").is_some_and(|value| value == "1") {
        let asset = |end| {
            names
                .iter()
                .any(|name| name.starts_with("/assets/") && name.ends_with(end))
        };
        let complete = names.iter().any(|name| name == "/index.html")
            && names.iter().any(|name| name == "/licenses.txt")
            && asset(".js")
            && asset(".css");
        assert!(
            complete,
            "dashboard/dist is incomplete: run `npm ci --ignore-scripts` and `npm run build` in dashboard/"
        );
    }

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("pages.rs"), code).unwrap();
}

fn list(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("cannot read dashboard/dist") {
        let path = entry.expect("cannot read dashboard/dist").path();
        if path.is_dir() {
            list(&path, files);
        } else if path.file_name().is_some_and(|name| name != ".gitkeep") {
            files.push(path);
        }
    }
}
