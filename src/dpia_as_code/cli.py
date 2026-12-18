"""Command-line interface (`dpia`) for DPIA-as-Code."""

from __future__ import annotations

import ipaddress
import sys
from datetime import date
from pathlib import Path

import click

from dpia_as_code.config import load_config
from dpia_as_code.engines import assess_dataflow, detect_drift, diff_dataflows
from dpia_as_code.loader import DataFlowValidationError, load_dataflow
from dpia_as_code.reporter import (
    render_diff_json,
    render_diff_markdown,
    render_diff_pr_comment,
    render_drift_json,
    render_drift_markdown,
    render_drift_pr_comment,
    render_json_report,
    render_markdown_report,
    render_pr_comment,
)
from dpia_as_code.rules_loader import load_rule_bundle


@click.group()
def main() -> None:
    """DPIA-as-Code: Architecture-driven DPIA/PIA/FRIA & LINDDUN privacy gate CLI."""


@main.command()
@click.argument("dataflow_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def validate(dataflow_path: Path) -> None:
    """Validate a `dataflow.yaml` file against the Pydantic v2 specification."""
    try:
        model = load_dataflow(dataflow_path)
    except DataFlowValidationError as exc:
        click.echo(f"[ERROR] {exc}", err=True)
        sys.exit(2)

    click.echo(
        f"[OK] '{dataflow_path}' validated successfully "
        f"(system={model.metadata.system_id}, assets={len(model.data_assets)}, "
        f"processes={len(model.processes)}, flows={len(model.flows)})."
    )
    for warning in model.topology_warnings():
        click.echo(f"[WARN] {warning}", err=True)


@main.command()
@click.argument("dataflow_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["md", "json", "pr-comment"], case_sensitive=False),
    default="md",
    show_default=True,
    help="Output report format.",
)
@click.option(
    "--output",
    "-o",
    "output_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write report to a file instead of stdout.",
)
@click.option(
    "--rules-dir",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=None,
    help="Optional custom directory containing Policy-as-Code rules/*.yaml.",
)
@click.option(
    "--as-of",
    "as_of_str",
    type=str,
    default=None,
    help="Reference date (YYYY-MM-DD) for evaluating RiskWaiver expiration.",
)
@click.option(
    "--no-fail",
    is_flag=True,
    default=False,
    help="Always exit 0 even when CI gate status is BLOCK (useful for report generation only).",
)
def assess(
    dataflow_path: Path,
    output_format: str,
    output_path: Path | None,
    rules_dir: Path | None,
    as_of_str: str | None,
    no_fail: bool,
) -> None:
    """Run full DPIA/PIA/FRIA & LINDDUN assessment and evaluate CI/CD gate."""
    try:
        model = load_dataflow(dataflow_path)
    except DataFlowValidationError as exc:
        click.echo(f"[ERROR] {exc}", err=True)
        sys.exit(2)

    as_of = date.fromisoformat(as_of_str) if as_of_str else None
    bundle = load_rule_bundle(rules_dir)
    report = assess_dataflow(model, rule_bundle=bundle, as_of=as_of)

    fmt = output_format.lower()
    if fmt == "json":
        rendered = render_json_report(report)
    elif fmt == "pr-comment":
        rendered = render_pr_comment(model, report)
    else:
        rendered = render_markdown_report(model, report)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        click.echo(
            f"[GATE: {report.gate.status.upper()}] Report written to {output_path} "
            f"(findings={report.risk_summary.total_findings}, "
            f"max_residual={report.risk_summary.max_residual_score})."
        )
    else:
        click.echo(rendered, nl=False)

    if not no_fail and report.gate.exit_code != 0:
        sys.exit(report.gate.exit_code)


def _is_loopback_bind_host(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return ip.is_loopback or (
        isinstance(ip, ipaddress.IPv6Address)
        and ip.ipv4_mapped is not None
        and ip.ipv4_mapped.is_loopback
    )


@main.command()
@click.option(
    "--host",
    default=None,
    help="Bind host address (defaults to DPIA_HOST or 127.0.0.1).",
)
@click.option(
    "--port",
    default=None,
    type=int,
    help="Bind port number (defaults to DPIA_PORT or 8000).",
)
@click.option("--reload", "reload_server", is_flag=True, default=False, help="Enable auto-reload.")
def serve(host: str | None, port: int | None, reload_server: bool) -> None:
    """Launch the interactive DPIA-as-Code Governance Workbench web UI."""
    try:
        import uvicorn
    except ImportError as exc:
        click.echo(
            "[ERROR] Web UI requires `fastapi` and `uvicorn`. "
            "Install them with: pip install fastapi uvicorn",
            err=True,
        )
        raise SystemExit(2) from exc

    from dpia_as_code.storage import SqliteRepository

    cfg = load_config()
    bind_host = host or cfg.host
    bind_port = port if port is not None else cfg.port

    repo = SqliteRepository(
        cfg.db_path,
        encryption_key=cfg.encryption_key,
        previous_encryption_keys=cfg.previous_encryption_keys,
    )
    if not _is_loopback_bind_host(bind_host) and repo.user_count() == 0:
        click.echo(
            f"[SECURITY BLOCK] Refusing to bind non-loopback host '{bind_host}' while "
            "no users exist (unauthenticated first-run setup window). Initialize an admin "
            "locally first (`dpia create-user` or `dpia serve --host 127.0.0.1`) before "
            "exposing behind a TLS reverse proxy.",
            err=True,
        )
        sys.exit(2)

    if not _is_loopback_bind_host(bind_host):
        click.echo(
            "[SECURITY NOTICE] Non-loopback bind detected; ensure traffic is terminated "
            "behind an HTTPS/TLS reverse proxy.",
            err=True,
        )

    click.echo(f"Starting DPIA-as-Code Governance Workbench at http://{bind_host}:{bind_port}")
    uvicorn.run(
        "dpia_as_code.web.api:app",
        host=bind_host,
        port=bind_port,
        reload=reload_server,
    )


@main.command("create-user")
@click.option("--username", prompt=True, help="Login username.")
@click.option("--display-name", default="", help="Display name (defaults to username).")
@click.option(
    "--role",
    type=click.Choice(["dpo", "reporter", "auditor"], case_sensitive=False),
    default="dpo",
    show_default=True,
    help="User role (1LoD reporter / 2LoD dpo / 3LoD auditor).",
)
@click.option(
    "--password-env",
    default=None,
    help="Optional environment variable name holding the password (avoids interactive prompt).",
)
def create_user_cmd(
    username: str,
    display_name: str,
    role: str,
    password_env: str | None,
) -> None:
    """Provision a local Workbench user with scrypt password hashing (no default passwords)."""
    import os

    from dpia_as_code.storage import SqliteRepository

    if password_env:
        password = os.environ.get(password_env, "")
        if not password:
            click.echo(f"[ERROR] Environment variable '{password_env}' is empty or unset.", err=True)
            sys.exit(2)
    else:
        password = click.prompt("Password (>=10 chars, >=2 char classes)", hide_input=True, confirmation_prompt=True)

    cfg = load_config()
    repo = SqliteRepository(
        cfg.db_path,
        encryption_key=cfg.encryption_key,
        previous_encryption_keys=cfg.previous_encryption_keys,
    )
    try:
        user = repo.create_user(
            username=username,
            display_name=display_name or username,
            role=role.lower(),  # type: ignore[arg-type]
            password=password,
            actor="cli:create-user",
        )
    except ValueError as exc:
        click.echo(f"[ERROR] {exc}", err=True)
        sys.exit(2)
    click.echo(f"[OK] Created user '{user.username}' (role={user.role}) in {cfg.db_path}.")


@main.command("rotate-keys")
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Inspect how many rows need re-encryption without modifying SQLite.",
)
def rotate_keys_cmd(dry_run: bool) -> None:
    """Re-encrypt legacy v1 or retired-kid v2 assessments under the active AES-256-GCM key."""
    import sqlite3

    from dpia_as_code.security import CipherError
    from dpia_as_code.storage import SqliteRepository

    cfg = load_config()
    repo = SqliteRepository(
        cfg.db_path,
        encryption_key=cfg.encryption_key,
        previous_encryption_keys=cfg.previous_encryption_keys,
    )
    try:
        res = repo.rotate_encryption_keys(actor="cli:rotate-keys", dry_run=dry_run)
    except (CipherError, ValueError, sqlite3.Error) as exc:
        click.echo(f"[ERROR] Key rotation failed: {exc}", err=True)
        sys.exit(2)

    prefix = "[DRY-RUN]" if dry_run else "[OK]"
    click.echo(
        f"{prefix} algorithm={res.algorithm} active_kid={res.active_kid} "
        f"total={res.total_rows} reencrypted={res.reencrypted_rows} skipped={res.skipped_rows}"
    )


@main.command()
@click.argument("base_yaml", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("head_yaml", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["md", "json", "pr-comment"], case_sensitive=False),
    default="md",
    show_default=True,
    help="Output diff format.",
)
@click.option(
    "--output",
    "-o",
    "output_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write diff report to a file instead of stdout.",
)
@click.option(
    "--rules-dir",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=None,
    help="Optional custom directory containing Policy-as-Code rules/*.yaml.",
)
@click.option(
    "--as-of",
    "as_of_str",
    type=str,
    default=None,
    help="Reference date (YYYY-MM-DD) for evaluating RiskWaiver expiration.",
)
@click.option(
    "--fail-on-regression",
    is_flag=True,
    default=False,
    help="Exit 1 when risk regression or new red-line violation is detected.",
)
def diff(
    base_yaml: Path,
    head_yaml: Path,
    output_format: str,
    output_path: Path | None,
    rules_dir: Path | None,
    as_of_str: str | None,
    fail_on_regression: bool,
) -> None:
    """Compare two `dataflow.yaml` specs semantically and detect privacy/risk regressions."""
    try:
        base_model = load_dataflow(base_yaml)
        head_model = load_dataflow(head_yaml)
    except DataFlowValidationError as exc:
        click.echo(f"[ERROR] {exc}", err=True)
        sys.exit(2)

    as_of = date.fromisoformat(as_of_str) if as_of_str else None
    bundle = load_rule_bundle(rules_dir)
    diff_report = diff_dataflows(base_model, head_model, rule_bundle=bundle, as_of=as_of)

    fmt = output_format.lower()
    if fmt == "json":
        rendered = render_diff_json(diff_report)
    elif fmt == "pr-comment":
        rendered = render_diff_pr_comment(diff_report)
    else:
        rendered = render_diff_markdown(diff_report)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        click.echo(
            f"[DIFF: {'REGRESSION' if diff_report.has_regression else 'OK'}] "
            f"Report written to {output_path} "
            f"(gate={diff_report.base_gate_status}->{diff_report.head_gate_status}, "
            f"max_residual_delta={diff_report.max_residual_delta:+d})."
        )
    else:
        click.echo(rendered, nl=False)

    if fail_on_regression and diff_report.has_regression:
        sys.exit(1)


@main.command()
@click.argument("dataflow_yaml", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--scan-path",
    "scan_paths",
    multiple=True,
    type=click.Path(exists=True, path_type=Path),
    help="Code directory or OpenAPI/JSON Schema file(s) to scan (repeatable).",
)
@click.option(
    "--changed-file",
    "changed_files",
    multiple=True,
    type=str,
    help="Changed file path from git diff for Path Drift Guard (repeatable).",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["md", "json", "pr-comment"], case_sensitive=False),
    default="md",
    show_default=True,
    help="Output drift report format.",
)
@click.option(
    "--output",
    "-o",
    "output_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write drift report to a file instead of stdout.",
)
@click.option(
    "--rules-dir",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=None,
    help="Optional custom directory containing Policy-as-Code rules/*.yaml.",
)
@click.option(
    "--fail-on-drift",
    is_flag=True,
    default=False,
    help="Exit 1 when undeclared sensitive data categories are detected.",
)
def drift(
    dataflow_yaml: Path,
    scan_paths: tuple[Path, ...],
    changed_files: tuple[str, ...],
    output_format: str,
    output_path: Path | None,
    rules_dir: Path | None,
    fail_on_drift: bool,
) -> None:
    """Detect undeclared sensitive data fields in Python models / OpenAPI schemas vs `dataflow.yaml`."""
    try:
        model = load_dataflow(dataflow_yaml)
    except DataFlowValidationError as exc:
        click.echo(f"[ERROR] {exc}", err=True)
        sys.exit(2)

    bundle = load_rule_bundle(rules_dir)
    report = detect_drift(
        model=model,
        scan_paths=list(scan_paths),
        changed_files=list(changed_files),
        rule_bundle=bundle,
        skip_paths={dataflow_yaml},
    )

    fmt = output_format.lower()
    if fmt == "json":
        rendered = render_drift_json(report)
    elif fmt == "pr-comment":
        rendered = render_drift_pr_comment(report)
    else:
        rendered = render_drift_markdown(report)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        click.echo(
            f"[DRIFT: {'DETECTED' if report.has_drift else 'CLEAN'}] "
            f"Report written to {output_path} "
            f"(scanned={report.scanned_files_count}, undeclared={len(report.undeclared_categories)})."
        )
    else:
        click.echo(rendered, nl=False)

    if fail_on_drift and report.has_drift:
        sys.exit(1)


if __name__ == "__main__":
    main()
