"""Summarize source scan findings using an explicitly chosen LiteLLM profile."""

from pathlib import Path

import typer

from flican.reporting.ai import dependency_remediation, explainable_findings, load_ai_profile, request_summary


def explain(
    run_path: Path = typer.Argument(..., exists=True, file_okay=False),
    scanner_position: int | None = typer.Option(
        None, "--finding", min=1,
        help="One-based position in the report's scanners list. By default, summarize findings from every scanner.",
    ),
    profile: str = typer.Option(..., "--profile", help="LiteLLM profile from ai.profiles in the scanned project's flican.yaml."),
) -> None:
    """Summarize findings from an attested source scan."""
    try:
        project_path, findings = explainable_findings(run_path, scanner_position)
        if not findings:
            selection = f" for scanner {scanner_position}" if scanner_position is not None else ""
            typer.echo(f"No findings{selection} in this run.")
            return
        remediation = dependency_remediation(findings)
        if remediation:
            typer.echo("\n".join(remediation))
        selected_profile = load_ai_profile(project_path, profile)
        summary, steps = request_summary(selected_profile, findings)
    except (OSError, ValueError, RuntimeError) as error:
        typer.echo(f"Cannot explain findings: {error}", err=True)
        raise typer.Exit(code=2)

    if remediation:
        typer.echo()
    typer.echo(f"AI summary ({selected_profile.model})")
    typer.echo(f"Findings in selection: {len(findings)}")
    typer.echo(summary)
    if steps and any(finding["scanner"] != "trivy" for finding in findings):
        typer.echo("\nAI suggestions for other scanners" if remediation else "\nAI suggested next steps")
        for number, step in enumerate(steps, start=1):
            typer.echo(f"{number}. {step}")
