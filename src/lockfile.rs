//! Reading the exact package versions a project installs, from its lock
//! files. Only packages from the public registry are returned; git, path,
//! workspace and private-registry entries are counted as skipped.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Dep {
    /// OSV ecosystem name: npm, PyPI, crates.io, RubyGems, Packagist.
    pub eco: &'static str,
    pub name: String,
    pub version: String,
    /// The lock file records that it runs a script when installed.
    pub install_script: bool,
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub deps: Vec<Dep>,
    /// Entries not from the public registry (git, path, private).
    pub skipped: usize,
    /// Lines that don't pin one version (requirements.txt).
    pub unpinned: Vec<String>,
}

/// File names this module reads.
pub const KNOWN: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "Cargo.lock",
    "composer.lock",
    "Gemfile.lock",
];

/// The lock files to read for `path`: the file itself, or the known ones
/// (and `requirements*.txt`) directly inside a directory.
/// True when `path`'s file name is a lock file `parse_file` understands.
pub fn is_known(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    KNOWN.contains(&name) || (name.starts_with("requirements") && name.ends_with(".txt"))
}

pub fn find(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut out = Vec::new();
    for e in fs::read_dir(path).with_context(|| format!("reading {}", path.display()))? {
        let p = e?.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if p.is_file()
            && (KNOWN.contains(&name) || name.starts_with("requirements") && name.ends_with(".txt"))
        {
            out.push(p);
        }
    }
    out.sort();
    if out.is_empty() {
        bail!(
            "no lock file in {} (looked for {})",
            path.display(),
            KNOWN.join(", ")
        );
    }
    Ok(out)
}

pub fn parse_file(path: &Path) -> Result<Parsed> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let p = match name {
        "package-lock.json" | "npm-shrinkwrap.json" => npm_lock(&text)?,
        "yarn.lock" => yarn_lock(&text),
        "pnpm-lock.yaml" => pnpm_lock(&text),
        "poetry.lock" | "uv.lock" => toml_packages(&text, "PyPI"),
        "Cargo.lock" => toml_packages(&text, "crates.io"),
        "Pipfile.lock" => pipfile_lock(&text)?,
        "composer.lock" => composer_lock(&text)?,
        "Gemfile.lock" => gemfile_lock(&text),
        n if n.ends_with(".txt") => requirements(&text),
        _ => bail!("{}: not a lock file redguard reads", path.display()),
    };
    Ok(p)
}

fn dep(eco: &'static str, name: &str, version: &str, install_script: bool) -> Dep {
    Dep {
        eco,
        name: name.to_string(),
        version: version.to_string(),
        install_script,
    }
}

/// A plain registry version, not a URL, path, tag or range.
fn plain_version(v: &str) -> bool {
    !v.is_empty()
        && v.starts_with(|c: char| c.is_ascii_digit())
        && !v.contains([':', '/', ' ', '^', '~', '>', '<', '*'])
}

// ------------------------------------------------------------------- npm

fn npm_registry(resolved: Option<&str>) -> bool {
    resolved.is_none_or(|r| {
        r.starts_with("https://registry.npmjs.org/")
            || r.starts_with("https://registry.yarnpkg.com/")
    })
}

fn npm_lock(text: &str) -> Result<Parsed> {
    let v: Value = serde_json::from_str(text).context("parsing package-lock.json")?;
    let mut p = Parsed::default();
    if let Some(pkgs) = v["packages"].as_object() {
        // lockfileVersion 2 and 3.
        for (key, e) in pkgs {
            let Some(i) = key.rfind("node_modules/") else {
                continue; // "" is the project itself; others are workspaces
            };
            let name = e["name"]
                .as_str()
                .unwrap_or(&key[i + "node_modules/".len()..]);
            let version = e["version"].as_str().unwrap_or("");
            if e["link"] == true || !npm_registry(e["resolved"].as_str()) || !plain_version(version)
            {
                p.skipped += 1;
                continue;
            }
            p.deps
                .push(dep("npm", name, version, e["hasInstallScript"] == true));
        }
    } else {
        // lockfileVersion 1: nested "dependencies".
        fn walk(deps: &Value, p: &mut Parsed) {
            let Some(m) = deps.as_object() else { return };
            for (name, e) in m {
                let version = e["version"].as_str().unwrap_or("");
                if npm_registry(e["resolved"].as_str()) && plain_version(version) {
                    p.deps.push(dep("npm", name, version, false));
                } else {
                    p.skipped += 1;
                }
                walk(&e["dependencies"], p);
            }
        }
        walk(&v["dependencies"], &mut p);
    }
    Ok(p)
}

/// `name` from a spec such as `@scope/x@^1.0.0` or `x@npm:^1`.
fn spec_name(spec: &str) -> &str {
    let s = spec.trim().trim_matches('"');
    if s.len() < 2 {
        return s;
    }
    match s[1..].find('@') {
        Some(i) => &s[..i + 1],
        None => s,
    }
}

fn yarn_lock(text: &str) -> Parsed {
    let mut p = Parsed::default();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut ok = true;
    fn flush(name: &mut Option<String>, version: &mut Option<String>, ok: bool, p: &mut Parsed) {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            if ok && plain_version(&v) {
                p.deps.push(dep("npm", &n, &v, false));
            } else {
                p.skipped += 1;
            }
        }
    }
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            flush(&mut name, &mut version, ok, &mut p);
            let first = line.trim_end_matches(':').split(", ").next().unwrap_or("");
            if first.trim_matches('"') == "__metadata" {
                continue;
            }
            name = Some(spec_name(first).to_string());
            // Berry marks non-registry sources with a protocol after the name.
            ok = ![
                "@workspace:",
                "@patch:",
                "@link:",
                "@portal:",
                "@file:",
                "@exec:",
                "@git+",
                "@git:",
                "@github:",
                "@https:",
                "@http:",
            ]
            .iter()
            .any(|m| first.contains(m));
            continue;
        }
        let t = line.trim();
        if let Some(v) = t
            .strip_prefix("version ")
            .or_else(|| t.strip_prefix("version: "))
        {
            version = Some(v.trim_matches('"').to_string());
        } else if let Some(r) = t.strip_prefix("resolved ") {
            ok &= npm_registry(Some(r.trim_matches('"')));
        } else if let Some(r) = t.strip_prefix("resolution: ") {
            ok &= r.contains("@npm:");
        }
    }
    flush(&mut name, &mut version, ok, &mut p);
    p
}

fn pnpm_lock(text: &str) -> Parsed {
    let mut p = Parsed::default();
    let mut in_packages = false;
    let mut current: Option<usize> = None;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            in_packages = line.trim_end() == "packages:";
            current = None;
            continue;
        }
        if !in_packages {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let t = line.trim();
        if indent == 2 && t.ends_with(':') {
            current = None;
            let key = t.trim_end_matches(':').trim_matches(['\'', '"']);
            let key = key.strip_prefix('/').unwrap_or(key);
            let key = key.split('(').next().unwrap_or(key); // peer suffix
            if [
                "file:",
                "link:",
                "git+",
                "git@",
                "github.com/",
                "https:",
                "http:",
            ]
            .iter()
            .any(|m| key.contains(m))
            {
                p.skipped += 1;
                continue;
            }
            match pnpm_key(key) {
                Some((n, v)) if plain_version(v) => {
                    p.deps.push(dep("npm", n, v, false));
                    current = Some(p.deps.len() - 1);
                }
                _ => p.skipped += 1,
            }
        } else if indent >= 4
            && t == "requiresBuild: true"
            && let Some(i) = current
        {
            p.deps[i].install_script = true;
        }
    }
    p
}

/// `name@version` (v6, v9) or `name/version` (v5), scope kept; v5 writes
/// peers as a `_peer@1.0` suffix, which is dropped (semver has no `_`).
fn pnpm_key(key: &str) -> Option<(&str, &str)> {
    let start = if key.starts_with('@') {
        key.find('/')? + 1
    } else {
        0
    };
    let i = start + key[start..].find(['@', '/'])?;
    let version = &key[i + 1..];
    Some((&key[..i], version.split('_').next().unwrap_or(version)))
}

// ------------------------------------------------------------------ PyPI

fn requirements(text: &str) -> Parsed {
    let mut p = Parsed::default();
    for raw in text.lines() {
        let line = raw.split(" #").next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') {
            continue;
        }
        if line.contains("://") || line.contains(" @ ") {
            p.skipped += 1;
            continue;
        }
        // "numpy == 1.26.4 --hash=sha256:… \\" → "numpy==1.26.4"
        let spec: String = line
            .split(';')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .take_while(|t| !t.starts_with('-') && *t != "\\")
            .collect();
        let spec = spec.trim_end_matches('\\').to_string();
        match spec.split_once("==") {
            Some((n, v)) if !v.contains([',', '*']) => {
                let n = n.split('[').next().unwrap_or(n).trim();
                p.deps.push(dep("PyPI", n, v.trim(), false));
            }
            _ => p.unpinned.push(spec.clone()),
        }
    }
    p
}

fn pipfile_lock(text: &str) -> Result<Parsed> {
    let v: Value = serde_json::from_str(text).context("parsing Pipfile.lock")?;
    let mut p = Parsed::default();
    for section in ["default", "develop"] {
        for (name, e) in v[section].as_object().into_iter().flatten() {
            match e["version"].as_str().and_then(|s| s.strip_prefix("==")) {
                Some(ver) if e.get("git").is_none() && e.get("path").is_none() => {
                    p.deps.push(dep("PyPI", name, ver, false));
                }
                _ => p.skipped += 1,
            }
        }
    }
    Ok(p)
}

/// `[[package]]` blocks of poetry.lock, uv.lock and Cargo.lock.
fn toml_packages(text: &str, eco: &'static str) -> Parsed {
    let mut p = Parsed::default();
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    for line in text.lines() {
        if line.trim() == "[[package]]" {
            blocks.push(Vec::new());
        } else if let Some(b) = blocks.last_mut() {
            b.push(line);
        }
    }
    let field = |b: &[&str], k: &str| {
        b.iter().find_map(|l| {
            let (key, val) = l.split_once('=')?;
            (key.trim() == k).then(|| val.trim().trim_matches('"').to_string())
        })
    };
    for b in blocks {
        // Only the block's own lines, up to a sub-table like [package.extras].
        let own: Vec<&str> = b
            .iter()
            .take_while(|l| !l.trim_start().starts_with('['))
            .copied()
            .collect();
        let (Some(name), Some(version)) = (field(&own, "name"), field(&own, "version")) else {
            continue;
        };
        let source = field(&own, "source").unwrap_or_default();
        let sub_source = b
            .iter()
            .skip_while(|l| l.trim() != "[package.source]")
            .skip(1)
            .take_while(|l| !l.trim_start().starts_with('['))
            .find_map(|l| {
                let (k, v) = l.split_once('=')?;
                (k.trim() == "type").then(|| v.trim().trim_matches('"').to_string())
            });
        let registry = match eco {
            "crates.io" => {
                source.contains("github.com/rust-lang/crates.io-index")
                    || source.contains("index.crates.io")
            }
            // uv: source = { registry = "https://pypi.org/simple" }
            _ if source.starts_with('{') => source.contains("pypi.org"),
            // poetry: no [package.source] means PyPI
            _ => sub_source.is_none(),
        };
        if registry && plain_version(&version) {
            p.deps.push(dep(eco, &name, &version, false));
        } else {
            p.skipped += 1;
        }
    }
    p
}

// ------------------------------------------------------------ PHP, Ruby

fn composer_lock(text: &str) -> Result<Parsed> {
    let v: Value = serde_json::from_str(text).context("parsing composer.lock")?;
    let mut p = Parsed::default();
    for section in ["packages", "packages-dev"] {
        for e in v[section].as_array().into_iter().flatten() {
            let name = e["name"].as_str().unwrap_or("");
            let ver = e["version"].as_str().unwrap_or("");
            let ver = ver.strip_prefix('v').unwrap_or(ver);
            if !name.is_empty() && plain_version(ver) {
                p.deps.push(dep("Packagist", name, ver, false));
            } else {
                p.skipped += 1;
            }
        }
    }
    Ok(p)
}

fn gemfile_lock(text: &str) -> Parsed {
    let mut p = Parsed::default();
    let mut section = "";
    for line in text.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            section = line.trim();
            continue;
        }
        // Gems are exactly 4 spaces in; their dependencies 6.
        if line.starts_with("    ") && !line.starts_with("     ") {
            let t = line.trim();
            let Some((name, rest)) = t.split_once(" (") else {
                continue;
            };
            let ver = rest.trim_end_matches(')');
            // nokogiri (1.16.0-x86_64-linux): drop the platform.
            let ver = ver.split('-').next().unwrap_or(ver);
            if section == "GEM" && plain_version(ver) {
                p.deps.push(dep("RubyGems", name, ver, false));
            } else {
                p.skipped += 1;
            }
        }
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(p: &Parsed) -> Vec<String> {
        let mut v: Vec<String> = p
            .deps
            .iter()
            .map(|d| {
                format!(
                    "{}@{}{}",
                    d.name,
                    d.version,
                    if d.install_script { "!" } else { "" }
                )
            })
            .collect();
        v.sort();
        v
    }

    #[test]
    fn npm_v3_and_v1() {
        let v3 = r#"{"lockfileVersion":3,"packages":{
            "":{"name":"app"},
            "node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
            "node_modules/@scope/x":{"version":"1.0.0"},
            "node_modules/a/node_modules/esbuild":{"version":"0.20.0","hasInstallScript":true},
            "node_modules/alias":{"name":"real-pkg","version":"2.0.0"},
            "node_modules/local":{"resolved":"packages/local","link":true},
            "node_modules/fromgit":{"version":"1.0.0","resolved":"git+ssh://git@github.com/x/y.git"},
            "packages/local":{"version":"0.0.0"}
        }}"#;
        let p = npm_lock(v3).unwrap();
        assert_eq!(
            names(&p),
            vec![
                "@scope/x@1.0.0",
                "esbuild@0.20.0!",
                "lodash@4.17.21",
                "real-pkg@2.0.0"
            ]
        );
        assert_eq!(p.skipped, 2);
        let v1 = r#"{"lockfileVersion":1,"dependencies":{
            "a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},
            "c":{"version":"github:x/c#abc"}
        }}"#;
        let p = npm_lock(v1).unwrap();
        assert_eq!(names(&p), vec!["a@1.0.0", "b@2.0.0"]);
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn yarn_classic_and_berry() {
        let classic = r#"# yarn lockfile v1

"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.24.0"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.24.0.tgz#abc"
  dependencies:
    debug "^4.1.0"

lodash@^4.17.21:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"

private@^1.0.0:
  version "1.0.0"
  resolved "https://npm.example.com/private/-/private-1.0.0.tgz"
"#;
        let p = yarn_lock(classic);
        assert_eq!(names(&p), vec!["@babel/core@7.24.0", "lodash@4.17.21"]);
        assert_eq!(p.skipped, 1);
        let berry = r#"__metadata:
  version: 8

"lodash@npm:^4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
"#;
        let p = yarn_lock(&format!(
            "{berry}\n\"@gitbeaker/core@npm:^40\":\n  version: 40.0.0\n  resolution: \"@gitbeaker/core@npm:40.0.0\"\n"
        ));
        assert!(names(&p).contains(&"@gitbeaker/core@40.0.0".to_string()));
        let p = yarn_lock(berry);
        assert_eq!(names(&p), vec!["lodash@4.17.21"]);
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn pnpm_v6_v9_v5() {
        let v6 = "lockfileVersion: '6.0'\n\npackages:\n\n  /lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n    dev: false\n\n  /@esbuild/linux-x64@0.20.0:\n    resolution: {integrity: sha512-y}\n    requiresBuild: true\n\n  /react-dom@18.2.0(react@18.2.0):\n    resolution: {integrity: sha512-z}\n\n  /local@file:packages/local:\n    resolution: {directory: packages/local}\n";
        let p = pnpm_lock(v6);
        assert_eq!(
            names(&p),
            vec![
                "@esbuild/linux-x64@0.20.0!",
                "lodash@4.17.21",
                "react-dom@18.2.0"
            ]
        );
        assert_eq!(p.skipped, 1);
        let tricky = "packages:\n  /http-errors@2.0.0:\n    resolution: {integrity: x}\n  /@gitbeaker/core@40.0.0:\n    resolution: {integrity: y}\n";
        assert_eq!(
            names(&pnpm_lock(tricky)),
            vec!["@gitbeaker/core@40.0.0", "http-errors@2.0.0"],
            "names that contain git or http"
        );
        let v9 = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      lodash:\n        version: 4.17.21\n\npackages:\n\n  '@babel/core@7.24.0':\n    resolution: {integrity: sha512-a}\n\n  lodash@4.17.21:\n    resolution: {integrity: sha512-b}\n\nsnapshots:\n\n  lodash@4.17.21: {}\n";
        assert_eq!(
            names(&pnpm_lock(v9)),
            vec!["@babel/core@7.24.0", "lodash@4.17.21"]
        );
        let v5 = "lockfileVersion: 5.4\n\npackages:\n\n  /lodash/4.17.21:\n    resolution: {integrity: sha512-c}\n";
        assert_eq!(names(&pnpm_lock(v5)), vec!["lodash@4.17.21"]);
        let v5peers = "lockfileVersion: 5.4\n\npackages:\n\n  /react-dom/17.0.2_react@17.0.2:\n    resolution: {integrity: x}\n\n  /@babel/core/7.0.0_supports-color@5.5.0:\n    resolution: {integrity: y}\n";
        assert_eq!(
            names(&pnpm_lock(v5peers)),
            vec!["@babel/core@7.0.0", "react-dom@17.0.2"],
            "v5 peer suffix"
        );
    }

    #[test]
    fn python_files() {
        let req = "# comment\nrequests==2.32.3 \\\n    --hash=sha256:abc\nDjango[argon2]==5.0.1 ; python_version >= \"3.10\"\nflask>=2\n-r other.txt\ngit+https://github.com/x/y.git\nmypkg @ https://example.com/x.whl\nnumpy == 1.26.4  # pinned\nevilpkg==1.2.3 --hash=sha256:abcd\n";
        let p = requirements(req);
        assert_eq!(
            names(&p),
            vec![
                "Django@5.0.1",
                "evilpkg@1.2.3",
                "numpy@1.26.4",
                "requests@2.32.3"
            ]
        );
        assert_eq!(p.unpinned, vec!["flask>=2"]);
        assert_eq!(p.skipped, 2);

        let poetry = "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n\n[package.dependencies]\ncertifi = \">=2017\"\n\n[[package]]\nname = \"mylib\"\nversion = \"0.1.0\"\n\n[package.source]\ntype = \"git\"\nurl = \"https://github.com/x/mylib\"\n";
        let p = toml_packages(poetry, "PyPI");
        assert_eq!(names(&p), vec!["requests@2.32.3"]);
        assert_eq!(p.skipped, 1);

        let uv = "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[[package]]\nname = \"httpx\"\nversion = \"0.27.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        let p = toml_packages(uv, "PyPI");
        assert_eq!(names(&p), vec!["httpx@0.27.0"]);
        assert_eq!(p.skipped, 1);

        let pipfile = r#"{"default":{"requests":{"version":"==2.32.3"},"mine":{"git":"https://x","ref":"abc"}},"develop":{"pytest":{"version":"==8.0.0"}}}"#;
        let p = pipfile_lock(pipfile).unwrap();
        assert_eq!(names(&p), vec!["pytest@8.0.0", "requests@2.32.3"]);
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn cargo_composer_gemfile() {
        let cargo = "version = 4\n\n[[package]]\nname = \"redguard\"\nversion = \"0.1.0\"\ndependencies = [\n \"serde\",\n]\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.229\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n";
        let p = toml_packages(cargo, "crates.io");
        assert_eq!(names(&p), vec!["serde@1.0.229"]);
        assert_eq!(p.skipped, 1, "the workspace crate");

        let composer = r#"{"packages":[{"name":"monolog/monolog","version":"3.5.0"},{"name":"x/y","version":"dev-main"}],"packages-dev":[{"name":"phpunit/phpunit","version":"v10.5.0"}]}"#;
        let p = composer_lock(composer).unwrap();
        assert_eq!(
            names(&p),
            vec!["monolog/monolog@3.5.0", "phpunit/phpunit@10.5.0"]
        );
        assert_eq!(p.skipped, 1);

        let gem = "GIT\n  remote: https://github.com/x/y.git\n  specs:\n    mygem (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.16.0-x86_64-linux)\n      racc (~> 1.4)\n    rails (7.1.3)\n\nPLATFORMS\n  x86_64-linux\n";
        let p = gemfile_lock(gem);
        assert_eq!(names(&p), vec!["nokogiri@1.16.0", "rails@7.1.3"]);
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn finds_lock_files_in_a_dir() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
        fs::write(dir.path().join("requirements-dev.txt"), "").unwrap();
        fs::write(dir.path().join("README.md"), "").unwrap();
        let found = find(dir.path()).unwrap();
        assert_eq!(found.len(), 2);
        assert!(
            find(&dir.path().join("README.md")).is_ok(),
            "a file is taken as is"
        );
        let empty = tempfile::tempdir().unwrap();
        assert!(find(empty.path()).is_err());
    }
}
