use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo::rerun-if-env-changed=IWAY_GIT_COMMIT");
    println!("cargo::rerun-if-env-changed=GITHUB_SHA");
    println!("cargo::rerun-if-env-changed=TARGET");

    emit_git_rerun_hints();

    let (short_commit, full_commit) = resolve_git_commit();
    println!("cargo::rustc-env=IWAY_GIT_COMMIT={short_commit}");
    println!("cargo::rustc-env=IWAY_GIT_COMMIT_FULL={full_commit}");

    let build_target = env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo::rustc-env=IWAY_BUILD_TARGET={build_target}");
}

fn emit_git_rerun_hints() {
    let Some(git_dir) = git_stdout(&["rev-parse", "--git-dir"]).map(PathBuf::from) else {
        return;
    };
    let common_dir = git_stdout(&["rev-parse", "--git-common-dir"])
        .map(PathBuf::from)
        .unwrap_or_else(|| git_dir.clone());

    let head_path = git_dir.join("HEAD");
    if head_path.exists() {
        println!("cargo::rerun-if-changed={}", head_path.display());
        if let Ok(head_contents) = fs::read_to_string(&head_path)
            && let Some(ref_rel) = head_contents.trim().strip_prefix("ref: ")
        {
            let ref_path = common_dir.join(ref_rel.trim());
            if ref_path.exists() {
                println!("cargo::rerun-if-changed={}", ref_path.display());
            }
        }
    }

    let packed_refs = common_dir.join("packed-refs");
    if packed_refs.exists() {
        println!("cargo::rerun-if-changed={}", packed_refs.display());
    }

    let index_path = git_dir.join("index");
    if index_path.exists() {
        println!("cargo::rerun-if-changed={}", index_path.display());
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|s| {
            s.trim()
                .chars()
                .filter(|c| !matches!(c, '\r' | '\n'))
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
}

fn resolve_git_commit() -> (String, String) {
    if let Some(env_commit) =
        non_empty_env("IWAY_GIT_COMMIT").or_else(|| non_empty_env("GITHUB_SHA"))
    {
        let short = env_commit.chars().take(7).collect::<String>();
        return (short, env_commit);
    }

    let Some(full) = git_stdout(&["rev-parse", "HEAD"]) else {
        return ("unknown".to_string(), "unknown".to_string());
    };
    let mut short = git_stdout(&["rev-parse", "--short=7", "HEAD"])
        .unwrap_or_else(|| full.chars().take(7).collect());

    let is_dirty = git_stdout(&["status", "--porcelain", "--untracked-files=no"])
        .is_some_and(|out| !out.is_empty());
    if is_dirty {
        short.push_str("-dirty");
    }

    (short, full)
}

fn git_stdout(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    Some(text.trim().to_string())
}
