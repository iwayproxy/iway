# SIGHUP hot-reload

On Unix, sending `SIGHUP` to a running `iway` process reloads users (including `admin` privileges), TLS certificates, `[outbound]` bindings, and `[monitor]` theme and refresh interval in place without restarting the PID or dropping listeners, while keeping the previous configuration intact if the edited file is invalid.

## Sub-features

- `reload-theme-and-interval` updates `[monitor].theme` and `[monitor].refresh_interval_ms` live on `SIGHUP` with the same PID.
- `reload-add-user` adds a new Trojan user on `SIGHUP` and immediately accepts connections with the new password.
- `reload-invalid-keeps-previous` rejects malformed TOML on `SIGHUP`, logs `keeping previous configuration`, keeps the process alive, and preserves previous working users and theme.

## How to get to it (user POV)

- Edit `config.toml` on disk and send `kill -HUP <pid>`.
- Refresh Monitor at `/` or connect with a newly added user to observe the reloaded configuration.

## Driving it with control-iway

Preconditions:

- Unix host (macOS or Linux) with isolated instance launched via `--run-id <id>` (`IWAY_NO_SUPERVISOR=1`).
- `control-iway doctor --run-id <id>` returns `ok: true`.
- Evidence directory `/tmp/iway-verify-evidence-<id>/hot-reload/` is outside `/tmp/iway-verify-<id>/`.

- **Reload theme and new admin user.** Run `.agents/skills/verify-iway/scripts/control-iway reload --run-id <id> --theme nord --refresh-ms 750 --add-user "11111111222243338444555566667777:verify-reloaded-pass:true" --evidence /tmp/iway-verify-evidence-<id>/hot-reload/reload-ok.json`. Returns `ok: true`, `pid_still_alive: true`, and `log_delta` contains `Configuration hot-reloaded successfully`.
- **Verify theme from read-only HTTP view.** Run `.agents/skills/verify-iway/scripts/control-iway http --run-id <id> GET / --evidence /tmp/iway-verify-evidence-<id>/hot-reload/root-after-reload.json`. HTML contains `data-theme="nord"`.
- **Verify new user over Trojan TCP.** Run `.agents/skills/verify-iway/scripts/control-iway trojan-tcp --run-id <id> --password verify-reloaded-pass --target monitor --evidence /tmp/iway-verify-evidence-<id>/hot-reload/new-user-tcp.json`. Response contains `HTTP/1.1 200 OK` and `"status":"ok"`.
- **Verify invalid config resilience.** Run `.agents/skills/verify-iway/scripts/control-iway reload --run-id <id> --corrupt-config --evidence /tmp/iway-verify-evidence-<id>/hot-reload/reload-corrupt.json`. Returns `ok: true` with `pid_still_alive: true` and `log_delta` containing `keeping previous configuration`.
- **Confirm instance remains healthy with same PID.** Run `.agents/skills/verify-iway/scripts/control-iway doctor --run-id <id> --evidence /tmp/iway-verify-evidence-<id>/hot-reload/doctor-after.json`. Returns `ok: true` with the unchanged original PID.

## Gotchas

- `SIGHUP` hot-reload is Unix-only; on Windows, mark this feature skipped due to platform precondition rather than simulating it.
- Changing `[monitor].enabled` from `true` to `false` or changing listening ports is intentionally rejected during hot-reload and requires a full restart.
- `control-iway reload --corrupt-config` restores the valid `config.toml` after verifying the warning log so subsequent commands keep a consistent state directory.
