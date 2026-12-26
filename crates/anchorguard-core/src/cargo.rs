use std::fs;
use std::path::{Path, PathBuf};

/// Directory of the nearest package manifest above a source file, or the file's own directory.
/// A virtual workspace manifest does not make one crate of everything below it.
pub fn crate_root(file: &Path) -> PathBuf {
    file.ancestors()
        .skip(1)
        .find(|dir| {
            fs::read_to_string(dir.join("Cargo.toml")).is_ok_and(|m| has_section(&m, "[package]"))
        })
        .or(file.parent())
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

/// Reads `overflow-checks` for the release profile. Cargo ignores profiles outside the
/// workspace root, so a member's own setting only counts when it has no workspace.
pub fn overflow_checks(crate_root: &Path) -> bool {
    if crate_root.as_os_str().is_empty() {
        return false;
    }
    let root = crate_root
        .canonicalize()
        .unwrap_or_else(|_| crate_root.to_path_buf());
    let manifests: Vec<String> = root
        .ancestors()
        .filter_map(|dir| fs::read_to_string(dir.join("Cargo.toml")).ok())
        .collect();
    manifests
        .iter()
        .find(|m| has_section(m, "[workspace"))
        .or(manifests.first())
        .is_some_and(|m| release_overflow_checks(m))
}

fn has_section(manifest: &str, prefix: &str) -> bool {
    manifest.lines().any(|l| l.trim().starts_with(prefix))
}

fn release_overflow_checks(manifest: &str) -> bool {
    let mut in_release = false;
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.starts_with('[') {
            in_release = line == "[profile.release]";
        } else if let Some((key, value)) = line.split_once('=') {
            if in_release && key.trim() == "overflow-checks" {
                return value.trim() == "true";
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_the_release_profile() {
        assert!(release_overflow_checks(
            "[workspace]\n[profile.release]\noverflow-checks = true # abort\n"
        ));
        assert!(!release_overflow_checks(
            "[profile.dev]\noverflow-checks = true\n[profile.release]\nlto = \"fat\"\n"
        ));
    }
}
