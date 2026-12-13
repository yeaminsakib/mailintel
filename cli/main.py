"""
cli/main.py
Typer-based CLI for MailIntel.
Headless scanning of email folders (with optional threat-intel lookups) and the
evaluation harness.  Each scan is saved as two CSV files (mail + IOC) in the
central data folder unless ``--no-save`` is given.
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path

# Ensure UTF-8 output encoding on Windows consoles
if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table

from core.correlation.campaign_clustering import CampaignClusterer
from core.detection.engine import Detection, DetectionEngine
from core.enrichment.manager import EnrichmentManager
from core.enrichment.store import lookup_store
from core.ioc.defang import defang
from core.scan import MAX_EML_BYTES, FileProblem, discover_eml_files, scan_folder
from core.scan_csv import save_scan
from core.scoring.mail_score import score_emails
from core.scoring.risk_score import EmailScore, RiskScorer

app = typer.Typer(
    name="mailintel",
    help="MailIntel - Email DFIR & Threat Intelligence Command-Line Interface",
    add_completion=False,
)
console = Console()
logger = logging.getLogger("mailintel.cli")


def _print_problems(problems: list[FileProblem], *, skipped: int = 0, failed: int = 0, show: int = 10) -> None:
    """Print which files were not read and why (nothing is dropped silently)."""
    if not problems:
        return
    table = Table(title=f"Files not read ({len(problems)})", border_style="yellow")
    table.add_column("Kind", style="yellow", no_wrap=True)
    table.add_column("File")
    table.add_column("Reason")
    for problem in problems[:show]:
        table.add_row(problem.kind, problem.name, problem.reason)
    console.print(table)
    if len(problems) > show:
        console.print(f"[dim]... and {len(problems) - show} more[/dim]")
    if skipped or failed:
        console.print(f"[yellow]{skipped} skipped (empty / too large), {failed} failed.[/yellow]")


def _print_detections(results: dict[int, EmailScore], show: int = 15) -> None:
    """Which detection rules matched, in how many mails, and if they give points."""
    mails: dict[str, int] = {}
    first: dict[str, Detection] = {}
    for result in results.values():
        for rule in dict.fromkeys(d.rule for d in result.detections):
            mails[rule] = mails.get(rule, 0) + 1
        for d in result.detections:
            first.setdefault(d.rule, d)
    if not mails:
        return
    table = Table(title="Detection rules that matched", border_style="cyan")
    table.add_column("Rule")
    table.add_column("Severity")
    table.add_column("Mails", justify="right")
    table.add_column("Example")
    order = {"High": 0, "Medium": 1, "Low": 2}
    ranked = sorted(mails, key=lambda r: (order.get(first[r].severity, 3), -mails[r]))
    for rule in ranked[:show]:
        d = first[rule]
        table.add_row(escape(d.name), d.severity, str(mails[rule]), escape(defang(d.evidence)[:70]))
    console.print(table)
    if len(ranked) > show:
        console.print(f"[dim]... and {len(ranked) - show} more rules[/dim]")


@app.command()
def scan(
    folder: Path = typer.Argument(
        ...,
        help="Path to folder containing .eml files to analyze",
        exists=True,
        file_okay=False,
        dir_okay=True,
        readable=True,
    ),
    enrich: bool = typer.Option(
        False,
        "--enrich",
        "-e",
        help="Run live threat intelligence enrichment on extracted indicators",
    ),
    limit: int = typer.Option(
        0,
        "--limit",
        "-l",
        help="Limit number of .eml files to scan (0 = all)",
    ),
    recursive: bool = typer.Option(
        True,
        "--recursive/--no-recursive",
        help="Also scan sub-folders (default) or only the given folder",
    ),
    save: bool = typer.Option(
        True,
        "--save/--no-save",
        help="Save the scan as mail + IOC CSV files in the data folder (default) or not",
    ),
    data_dir: Path | None = typer.Option(
        None,
        "--data-dir",
        help="Central folder for the CSV files (default: scan_data/ in the project)",
    ),
    max_size_mb: float = typer.Option(
        MAX_EML_BYTES / 1_048_576,
        "--max-size-mb",
        min=0.001,
        help="Skip .eml files larger than this many MB (protects memory)",
    ),
) -> None:
    """Scan and parse a directory of .eml email messages for threat intelligence."""
    console.print(
        Panel.fit(
            "[bold cyan]MailIntel[/bold cyan] [bold white]DFIR & Threat Intelligence Engine[/bold white]\n"
            f"[dim]Analyzing target folder: {folder}[/dim]",
            border_style="cyan",
        )
    )

    # 1. Discover .eml files (recursive by default, case-insensitive, symlinks not followed)
    problems: list[FileProblem] = []
    eml_files = discover_eml_files(folder, recursive=recursive, limit=limit, problems=problems)

    total_files = len(eml_files)
    if total_files == 0:
        console.print(f"[yellow]No .eml files found in {folder}[/yellow]")
        _print_problems(problems)
        return

    console.print(f"[green]Found {total_files:,} .eml files to process.[/green]")

    # 2. Scan (in memory) with the user's detection rules and lists
    engine = DetectionEngine()
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("({task.completed}/{task.total})"),
        console=console,
    ) as progress:
        task = progress.add_task("[cyan]Reading emails...", total=total_files)
        session = scan_folder(
            folder,
            files=eml_files,
            engine=engine,
            max_file_bytes=int(max_size_mb * 1024 * 1024),
            progress=lambda current, total, name: progress.update(task, completed=current),
        )
        progress.update(task, completed=total_files)

    report = session.report
    report.problems = problems + report.problems
    iocs_list = session.find_iocs()

    console.print(
        f"[bold green]✓ Scan Complete:[/bold green] {report.new_emails:,} emails read"
        + (f" ({report.duplicates:,} duplicate files skipped)" if report.duplicates else "")
        + f", {len(iocs_list):,} unique IOCs extracted."
    )
    if report.problems:
        _print_problems(report.problems, skipped=report.skipped, failed=report.failed)
    if save and session.mail_count:
        saved = save_scan(session, data_dir, engine=engine)
        console.print(f"[green]Saved:[/green] {saved.mail_csv}\n[green]Saved:[/green] {saved.ioc_csv}")

    # 3. Enrichment (optional; saved lookups of IPs are used first)
    if enrich and iocs_list:
        console.print("[cyan]Running threat intelligence enrichment...[/cyan]")
        store = lookup_store(data_dir)
        manager = EnrichmentManager(session, store=store)
        enriched_count = 0
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            console=console,
        ) as progress:
            task_enr = progress.add_task("[cyan]Querying feeds...", total=len(iocs_list))
            for ioc in iocs_list:
                try:
                    if manager.enrich_ioc(int(ioc["id"]), ioc["type"], ioc["value"]):
                        enriched_count += 1
                except Exception:
                    pass
                progress.update(task_enr, advance=1)
        console.print(f"[bold green]✓ Enriched {enriched_count:,} indicators across feeds.[/bold green]")
        console.print(f"[dim]IP lookups are kept in {store.path}; a known IP is not asked online again.[/dim]")
        if store.problem:
            console.print(f"[yellow]{store.problem}[/yellow]")

    # 4. Campaign Clustering
    scorer = RiskScorer(engine=engine)
    clusterer = CampaignClusterer(risk_scorer=scorer)
    # same as the Graph page: a campaign is as risky as its riskiest mail
    results = score_emails(scorer, session, session.mails)
    mail_scores = {mid: s.score for mid, s in results.items()}
    campaigns = clusterer.cluster_emails(session.mails, session.iocs_by_mail(), mail_scores)
    if clusterer.last_truncated:
        console.print(
            f"[yellow]Clustering covered the {clusterer.max_emails:,} most recent emails; "
            f"{clusterer.last_truncated:,} older ones were left out (memory cap).[/yellow]"
        )

    # 5. Print Terminal Summary Table
    table = Table(title="Top Correlated Threat Indicators", border_style="cyan")
    table.add_column("Type", style="cyan", no_wrap=True)
    table.add_column("Defanged Indicator", style="white")
    table.add_column("Risk Score", justify="right", style="bold")
    table.add_column("Severity", style="bold")
    table.add_column("Frequency", justify="right")
    table.add_column("List")

    for ioc in iocs_list[:15]:
        itype = ioc["type"]
        val = ioc["value"]
        freq = int(ioc.get("frequency") or 1)
        score_res = scorer.score_ioc(itype, val, enrichment_results=session.enrichments_for(ioc["id"]),
                                     frequency=freq)
        sev = scorer.rules.level(score_res.score)
        sev_color = {"HIGH": "red", "MEDIUM": "yellow"}.get(sev, "green")
        table.add_row(
            itype.upper(),
            escape(defang(val)),               # "[@]" and "[.]" must not be read as Rich markup
            f"{score_res.score:.1f}",
            f"[{sev_color}]{sev}[/{sev_color}]",
            f"{freq}x",
            {"whitelist": "[green]Whitelisted[/green]", "blacklist": "[red]Blacklisted[/red]"}.get(
                score_res.classification, "-"),
        )
    console.print(table)
    _print_detections(results)
    groups = [c for c in campaigns if len(c.email_ids) > 1]
    linked = sum(len(c.email_ids) for c in groups)
    high = sum(1 for x in mail_scores.values() if scorer.rules.is_high(x))
    console.print(f"[dim]{len(groups)} campaigns ({linked} of {session.mail_count} mails linked, "
                  f"{session.mail_count - linked} stand alone); {high} high-risk mails "
                  f"(score >= {scorer.rules.high_min})[/dim]")
    console.print()


@app.command()
def evaluate(
    output: Path = typer.Option(Path("evaluation/output"), "--output", "-o", help="Folder for the result files"),
    plots: bool = typer.Option(True, "--plots/--no-plots", help="Also draw the precision / recall chart"),
) -> None:
    """Measure IOC extraction (precision, recall, F1) on the hand-written benchmark of 14 mails."""
    from evaluation.run_evaluation import run_pipeline
    run_pipeline(output_dir=output, generate_plots=plots)


if __name__ == "__main__":
    app()
