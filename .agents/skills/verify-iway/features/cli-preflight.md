# CLI preflight and config validation

CLI preflight lets an operator inspect the installed `iway` version and usage, validate a TOML configuration and its TLS certificate/key pair before starting or reloading, and safely bootstrap a `0600` config template when a path is missing.

## Sub-features

- `cli-version` prints the exact version and git commit with exit code `0`.
- `cli-help` prints usage and supported flags with exit code `0`.
- `cli-check-valid` validates `config.toml` syntax, schema, and TLS cert/key files with exit code `0`.
- `cli-check-invalid` rejects unknown fields or missing cert/key files with non-zero exit code.
- `cli-missing-template` creates a `0600` starter config when invoked with a nonexistent config path and exits non-zero asking the operator to configure it.

## How to get to it (user POV)

- Run `iway --version` or `iway -V` in a terminal.
- Run `iway --help` or `iway -h` in a terminal.
- Run `iway --check <config_path>` (or `-t` / `--test-config`) in a terminal.
- Run `iway <nonexistent_config_path>` in a terminal to bootstrap a starter template.

## Driving it with control-iway

Preconditions:

- `target/debug/iway` is built (`cargo build --offline --bin iway`).
- An isolated instance has been launched with `--run-id <id>` (providing a valid disposable config at `/tmp/iway-verify-<id>/config.toml`) or you pass the repository `config.toml`.
- Evidence directory `/tmp/iway-verify-evidence-<id>/cli-preflight/` is outside `/tmp/iway-verify-<id>/`.

- **Version check.** Run `.agents/skills/verify-iway/scripts/control-iway cli --evidence /tmp/iway-verify-evidence-<id>/cli-preflight/version.json -- --version`. Exit code `0` and stdout starts with `iway <version> (<commit>)`.
- **Help output.** Run `.agents/skills/verify-iway/scripts/control-iway cli --evidence /tmp/iway-verify-evidence-<id>/cli-preflight/help.json -- --help`. Exit code `0` and stdout documents `-t, --check`, `-V, --version`, and `-h, --help`.
- **Valid config and cert check.** Run `.agents/skills/verify-iway/scripts/control-iway cli --evidence /tmp/iway-verify-evidence-<id>/cli-preflight/check-valid.json -- --check /tmp/iway-verify-<id>/config.toml`. Exit code `0` and stdout prints `Configuration OK` with Trojan, TUIC, and Monitor summaries.
- **Invalid config rejection.** Write an invalid TOML file `/tmp/iway-verify-<id>/bad.toml` containing `unknown_field = 1`, then run `.agents/skills/verify-iway/scripts/control-iway cli --evidence /tmp/iway-verify-evidence-<id>/cli-preflight/check-invalid.json -- --check /tmp/iway-verify-<id>/bad.toml`. Exit code is non-zero (`1`) and stderr reports `Configuration check failed`.
- **Missing config template bootstrap.** Run `.agents/skills/verify-iway/scripts/control-iway cli --evidence /tmp/iway-verify-evidence-<id>/cli-preflight/missing-template.json -- /tmp/iway-verify-<id>/generated.toml`. Exit code is `1`, stderr says a template was created, and `stat -f '%Lp' /tmp/iway-verify-<id>/generated.toml` (macOS) or `stat -c '%a' /tmp/iway-verify-<id>/generated.toml` (Linux) prints `600`.

## Gotchas

- The repository root `config.toml` references `server.crt` and `server.key` which are intentionally not committed. Passing `config.toml` to `--check` succeeds only because `validate_config_and_certs` skips missing certs for disabled/template checks or fails if TLS files are missing for enabled protocols. Always test live cert validation against the generated `/tmp/iway-verify-<id>/config.toml`.
- Put temporary `bad.toml` and `generated.toml` inside `/tmp/iway-verify-<id>/` so `cleanup` deletes them while leaving `/tmp/iway-verify-evidence-<id>/` intact.
