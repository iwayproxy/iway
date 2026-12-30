#!/usr/bin/env python3
"""Static repo invariant checker for recurring cross-OS, cfg, and test mistakes.

Run locally and in CI via:
    python3 scripts/check_invariants.py

Each check corresponds to a real recurring bug class from git history and names
the exact file, type, or function to use instead.

Line-level exceptions require reason, ISO expiry date, and human approval:
    // iway-allow: <rule-id> (reason, expires YYYY-MM-DD, approved: <name>)
"""

from __future__ import annotations

import datetime
import pathlib
import re
import sys
from typing import Iterable

ALLOW_RE = re.compile(
    r"iway-allow:\s*([a-z0-9-]+)\s*\(([^,]+),\s*expires\s+(\d{4}-\d{2}-\d{2}),\s*approved:\s*([^)]+)\)"
)
RAW_ALLOW_RE = re.compile(r"iway-allow:")


def line_allows(line: str, rule_id: str) -> bool:
    for m in ALLOW_RE.finditer(line):
        if m.group(1) == rule_id:
            return True
    return False


def strip_comments(line: str) -> str:
    idx = line.find("//")
    return line if idx < 0 else line[:idx]


def iter_rs_files(root: pathlib.Path, subdirs: Iterable[str]) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for sub in subdirs:
        base = root / sub
        if base.is_dir():
            files.extend(sorted(base.rglob("*.rs")))
    return files


def check_allow_annotations(root: pathlib.Path, files: list[pathlib.Path]) -> list[str]:
    errors: list[str] = []
    today = datetime.date.today()
    for path in files:
        rel = path.relative_to(root)
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not RAW_ALLOW_RE.search(line):
                continue
            m = ALLOW_RE.search(line)
            if not m:
                errors.append(
                    f"[expired-invariant-allow] {rel}:{lineno}: malformed `iway-allow:` comment; "
                    "required format: `// iway-allow: <rule-id> (<reason>, expires YYYY-MM-DD, approved: <name>)`"
                )
                continue
            expiry = datetime.date.fromisoformat(m.group(3))
            if expiry < today:
                errors.append(
                    f"[expired-invariant-allow] {rel}:{lineno}: exception for `{m.group(1)}` expired on {expiry}"
                )
    return errors


def check_linux_errno_alias(root: pathlib.Path, src_files: list[pathlib.Path]) -> list[str]:
    """Past bug (ca2e0d4): matching both `libc::EAGAIN` and `libc::EWOULDBLOCK` fails `-D unreachable-patterns` on Linux."""
    errors: list[str] = []
    for path in src_files:
        rel = path.relative_to(root)
        lines = path.read_text(encoding="utf-8").splitlines()
        code_lines = [strip_comments(l) for l in lines]
        # Scan sliding window of 4 lines to catch multiline `matches!(errno, libc::EAGAIN | libc::EWOULDBLOCK)`
        for i in range(len(code_lines)):
            if line_allows(lines[i], "linux-errno-alias"):
                continue
            window = "\n".join(code_lines[i : min(i + 4, len(code_lines))])
            if "libc::EAGAIN" in code_lines[i] and "libc::EWOULDBLOCK" in window:
                if "|" in window:
                    errors.append(
                        f"[linux-errno-alias] {rel}:{i + 1}: do not match both `libc::EAGAIN` and `libc::EWOULDBLOCK` "
                        "(they share a value on Linux and fail `-D unreachable-patterns`); "
                        "match `libc::EAGAIN` alone or use `std::io::ErrorKind::WouldBlock`"
                    )
    return errors


def check_bytesmut_split_off_zero(root: pathlib.Path, src_files: list[pathlib.Path]) -> list[str]:
    """Past bug (ca2e0d4): `BytesMut::split_off(0)` transfers all spare capacity out of a reusable slab."""
    errors: list[str] = []
    pat = re.compile(r"\.split_off\s*\(\s*0\s*\)")
    for path in src_files:
        rel = path.relative_to(root)
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line_allows(line, "bytesmut-split-off-zero"):
                continue
            if pat.search(strip_comments(line)):
                errors.append(
                    f"[bytesmut-split-off-zero] {rel}:{lineno}: `.split_off(0)` strips spare capacity from reusable `BytesMut` slabs; "
                    "use `.split().freeze()` or `.split_to(len).freeze()` instead"
                )
    return errors


def check_linux_monitor_cfg_gate(root: pathlib.Path, src_files: list[pathlib.Path]) -> list[str]:
    """Past bug (f08348e): Linux-only monitor telemetry re-exported/defined under `#[cfg(target_os = \"linux\")]` without `feature = \"monitor\"`."""
    errors: list[str] = []
    telemetry_symbols = re.compile(
        r"\b(pub(?:\([^)]*\))?\s+(?:use\s+[^;]*\b(?:total_bytes|splice_bytes_total|IoUringStats|stats_for)\b|fn\s+(?:total_bytes|splice_bytes_total|stats_for)\b))"
    )
    linux_only_cfg = re.compile(r'#\[cfg\(\s*target_os\s*=\s*"linux"\s*\)\]')
    for path in src_files:
        rel = path.relative_to(root)
        lines = path.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            if line_allows(line, "linux-monitor-cfg-gate"):
                continue
            code = strip_comments(line)
            if not telemetry_symbols.search(code):
                continue
            # Inspect up to 4 preceding attribute lines on the item.
            attrs: list[str] = []
            j = i - 1
            while j >= 0 and (
                lines[j].strip().startswith("#[")
                or lines[j].strip().startswith("///")
                or lines[j].strip() == ""
            ):
                if lines[j].strip().startswith("#["):
                    attrs.append(lines[j].strip())
                j -= 1
            attr_blob = " ".join(attrs)
            if linux_only_cfg.search(attr_blob) and 'feature = "monitor"' not in attr_blob:
                errors.append(
                    f"[linux-monitor-cfg-gate] {rel}:{i + 1}: Linux telemetry item is gated with `#[cfg(target_os = \"linux\")]` "
                    "without `feature = \"monitor\"`; use `#[cfg(all(target_os = \"linux\", feature = \"monitor\"))]` so Linux headless builds stay warning-free"
                )
    return errors


def _extract_use_identifiers(use_stmt: str) -> list[str]:
    """Extracts the bound symbol names from a single Rust `use ...;` statement."""
    stmt = use_stmt.strip().removeprefix("use ").rstrip(";").strip()
    if stmt.endswith("::*"):
        return []
    # Expand `{A, B as C, foo::Bar}` leaf groups.
    names: list[str] = []
    if "{" in stmt and "}" in stmt:
        inner = stmt[stmt.index("{") + 1 : stmt.rindex("}")]
        parts = [p.strip() for p in inner.split(",") if p.strip()]
    else:
        parts = [stmt]
    for part in parts:
        if part == "self":
            continue
        if " as " in part:
            alias = part.split(" as ", 1)[1].strip()
            if alias != "_":
                names.append(alias)
        else:
            leaf = part.split("::")[-1].strip()
            if leaf and leaf != "*" and leaf != "_":
                names.append(leaf)
    return names


def _strip_cfg_os_blocks(text: str) -> str:
    """Removes items directly annotated with OS-specific `#[cfg(unix)]`, `#[cfg(windows)]`, or `#[cfg(target_os = ...)]`."""
    lines = text.splitlines()
    out: list[str] = []
    cfg_os_re = re.compile(
        r'#\[cfg\([^)]*(?:\bunix\b|\bwindows\b|target_os\s*=)[^)]*\)\]'
    )
    i = 0
    while i < len(lines):
        if cfg_os_re.search(lines[i]):
            # Skip attribute lines until item body starts, then skip balanced `{ ... }` or `;`.
            i += 1
            depth = 0
            started = False
            while i < len(lines):
                code = strip_comments(lines[i])
                if "{" in code:
                    started = True
                depth += code.count("{") - code.count("}")
                if started and depth <= 0:
                    i += 1
                    break
                if not started and ";" in code and not code.strip().startswith("#["):
                    i += 1
                    break
                i += 1
            continue
        out.append(lines[i])
        i += 1
    return "\n".join(out)


def check_tests_cfg_scoped_imports(root: pathlib.Path, test_files: list[pathlib.Path]) -> list[str]:
    """Past bug (5893640): top-level `use` in `tests/*.rs` only referenced inside `#[cfg(unix)]`/`#[cfg(windows)]` fails `-D unused-imports` on other OSes."""
    errors: list[str] = []
    for path in test_files:
        rel = path.relative_to(root)
        raw = path.read_text(encoding="utf-8")
        lines = raw.splitlines()
        unconditional_body = _strip_cfg_os_blocks(raw)

        # Remove top-level use statements themselves from the searchable body.
        body_no_uses_lines: list[str] = []
        top_uses: list[tuple[int, str, str]] = []
        i = 0
        brace_depth = 0
        while i < len(lines):
            line = lines[i]
            stripped = line.strip()
            if brace_depth == 0 and stripped.startswith("use "):
                # Check if immediately preceded by a #[cfg(...)] attribute.
                has_cfg = False
                k = i - 1
                while k >= 0 and (lines[k].strip().startswith("#[") or lines[k].strip() == ""):
                    if lines[k].strip().startswith("#[cfg("):
                        has_cfg = True
                        break
                    k -= 1
                stmt_lines = [line]
                start_line = i + 1
                while ";" not in strip_comments(lines[i]) and i + 1 < len(lines):
                    i += 1
                    stmt_lines.append(lines[i])
                full_stmt = " ".join(s.strip() for s in stmt_lines)
                if not has_cfg and not any(
                    line_allows(s, "tests-cfg-scoped-imports") for s in stmt_lines
                ):
                    top_uses.append((start_line, full_stmt, lines[start_line - 1]))
                i += 1
                continue
            code = strip_comments(line)
            brace_depth += code.count("{") - code.count("}")
            i += 1

        # Build searchable text from unconditional_body minus all top-level use lines.
        for line in unconditional_body.splitlines():
            if not line.strip().startswith("use "):
                body_no_uses_lines.append(strip_comments(line))
        searchable = "\n".join(body_no_uses_lines)

        for lineno, stmt, _ in top_uses:
            for ident in _extract_use_identifiers(stmt):
                # Ignore trait-only imports typically called via method syntax (AsyncReadExt, BufMut, Digest, etc.).
                if ident.endswith("Ext") or ident in {
                    "BufMut",
                    "Buf",
                    "Digest",
                    "StreamExt",
                    "SinkExt",
                }:
                    continue
                if not re.search(rf"\b{re.escape(ident)}\b", searchable):
                    errors.append(
                        f"[tests-cfg-scoped-imports] {rel}:{lineno}: unconditional top-level import `{ident}` "
                        "is unused outside OS-gated `#[cfg(unix)]`/`#[cfg(windows)]` blocks; "
                        "move `use` inside the gated test or annotate it with the matching `#[cfg(...)]`"
                    )
    return errors


def check_http1_premature_half_close(root: pathlib.Path, test_files: list[pathlib.Path]) -> list[str]:
    """Past bug (5d883b2): calling `.finish()` / `.shutdown().await` right after writing an HTTP/1.1 request races with response writes on Windows."""
    errors: list[str] = []
    http1_req_re = re.compile(r"\b(?:GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS)\s+\S+\s+HTTP/1\.1")
    half_close_re = re.compile(r"\.(?:finish\(\)|shutdown\(\)\.await)")
    read_re = re.compile(r"\.(?:read_to_end|read_exact|read_to_string|read\()")
    for path in test_files:
        rel = path.relative_to(root)
        lines = path.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            if not http1_req_re.search(line):
                continue
            # Look ahead up to 8 lines for a write followed immediately by half-close before any read.
            saw_write = "write_all" in line or "put_slice" in line
            for j in range(i + 1, min(i + 9, len(lines))):
                if line_allows(lines[j], "http1-premature-half-close"):
                    break
                code = strip_comments(lines[j])
                if read_re.search(code):
                    break
                if "write_all" in code or "put_slice" in code:
                    saw_write = True
                if saw_write and half_close_re.search(code):
                    errors.append(
                        f"[http1-premature-half-close] {rel}:{j + 1}: premature client half-close after HTTP/1.1 request before reading response; "
                        "read the HTTP/1.1 response first (with `Connection: close`) before calling `.finish()`/`.shutdown()` to avoid Windows IOCP FIN races"
                    )
                    break
    return errors


def check_windows_udp_burst_buffers(root: pathlib.Path, all_files: list[pathlib.Path]) -> list[str]:
    """Past bug (93f7273): default `UdpSocket::bind` has only 64 KiB SO_RCVBUF on Windows and drops burst datagrams."""
    errors: list[str] = []
    test_fn_re = re.compile(r"^\s*(?:async\s+)?fn\s+([a-zA-Z0-9_]+)\s*\(")
    burst_const_re = re.compile(r"\bCOUNT\s*:\s*usize\s*=\s*(\d+)")
    bare_bind_re = re.compile(r"\bUdpSocket::bind\s*\(")
    for path in all_files:
        rel = path.relative_to(root)
        lines = path.read_text(encoding="utf-8").splitlines()
        i = 0
        while i < len(lines):
            if "#[tokio::test]" not in lines[i] and "#[test]" not in lines[i]:
                i += 1
                continue
            # Find the function body.
            j = i + 1
            while j < len(lines) and not test_fn_re.match(lines[j]):
                j += 1
            if j >= len(lines):
                break
            fn_name = test_fn_re.match(lines[j]).group(1)
            depth = 0
            started = False
            k = j
            fn_lines: list[tuple[int, str]] = []
            while k < len(lines):
                code = strip_comments(lines[k])
                if "{" in code:
                    started = True
                depth += code.count("{") - code.count("}")
                fn_lines.append((k + 1, lines[k]))
                k += 1
                if started and depth <= 0:
                    break
            body = "\n".join(strip_comments(l) for _, l in fn_lines)
            # Flag tests that send a >=64 KiB UDP burst (>64 packets of >=512 B) into a bare UdpSocket::bind.
            has_large_burst = any(int(m.group(1)) >= 64 for m in burst_const_re.finditer(body)) and (
                "1024" in body or "512" in body or "1200" in body or "1400" in body
            )
            if has_large_burst:
                for lineno, raw_line in fn_lines:
                    if line_allows(raw_line, "windows-udp-burst-buf"):
                        continue
                    if bare_bind_re.search(strip_comments(raw_line)):
                        errors.append(
                            f"[windows-udp-burst-buf] {rel}:{lineno} (`{fn_name}`): bare `UdpSocket::bind` in a large UDP burst test uses Windows' 64 KiB default `SO_RCVBUF` and flakes under CI; "
                            "bind with `crate::net::util::bind_tuned_udp_socket(..., UDP_PROXY_SOCKET_BUF_BYTES)` instead"
                        )
            i = k
    return errors


def check_repo(root: pathlib.Path) -> list[str]:
    src_files = iter_rs_files(root, ["src"])
    test_files = iter_rs_files(root, ["tests"])
    all_files = src_files + test_files
    errors: list[str] = []
    errors.extend(check_allow_annotations(root, all_files))
    errors.extend(check_linux_errno_alias(root, src_files))
    errors.extend(check_bytesmut_split_off_zero(root, src_files))
    errors.extend(check_linux_monitor_cfg_gate(root, src_files))
    errors.extend(check_tests_cfg_scoped_imports(root, test_files))
    errors.extend(check_http1_premature_half_close(root, test_files))
    errors.extend(check_windows_udp_burst_buffers(root, all_files))
    return errors


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1]).resolve() if len(argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
    errors = check_repo(root)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"\nFound {len(errors)} repo invariant violation(s).", file=sys.stderr)
        return 1
    print("Repo invariant checks passed (7 rules, 0 violations).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
