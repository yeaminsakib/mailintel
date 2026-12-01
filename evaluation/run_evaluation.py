"""
evaluation/run_evaluation.py
============================
Measures IOC extraction on the hand-written benchmark (evaluation/dataset.py) and writes
the results to the output folder: ioc_metrics.csv, results_summary.json and a bar chart.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from core.ioc.whitelist import WhitelistPolicy

from .dataset import load_ioc_benchmark
from .ioc_evaluator import IocEvaluationResult, evaluate_ioc_extraction
from .plots import plot_ioc_metrics

console = Console()
DEFAULT_OUTPUT = Path(__file__).resolve().parent / "output"


def write_results(ioc_res: IocEvaluationResult, out_dir: Path) -> dict[str, Path]:
    """Save the metrics as CSV and JSON."""
    csv_path = out_dir / "ioc_metrics.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["IOC_Category", "True_Positives", "False_Positives", "False_Negatives",
                         "Precision", "Recall", "F1_Score"])
        rows = [*ioc_res.categories.items(), ("overall", ioc_res.overall_metrics)]
        for name, m in rows:
            writer.writerow([name.upper(), m.true_positives, m.false_positives, m.false_negatives,
                             f"{m.precision:.4f}", f"{m.recall:.4f}", f"{m.f1_score:.4f}"])
    json_path = out_dir / "results_summary.json"
    json_path.write_text(json.dumps({"benchmark": "hand-written IOC benchmark (14 mails)",
                                     "ioc_extraction": ioc_res.to_dict()}, indent=2), encoding="utf-8")
    return {"ioc_metrics_csv": csv_path, "results_summary_json": json_path}


def run_pipeline(output_dir: Path | None = None, generate_plots: bool = True) -> dict[str, Any]:
    """Run the IOC extraction benchmark and write the result files."""
    out_dir = Path(output_dir) if output_dir else DEFAULT_OUTPUT
    out_dir.mkdir(parents=True, exist_ok=True)
    console.print(Panel.fit(
        "[bold cyan]MailIntel[/bold cyan] [bold white]IOC extraction benchmark[/bold white]\n"
        "[dim]14 hand-written mails with every expected indicator listed[/dim]\n"
        f"[dim]Output: {out_dir}[/dim]", border_style="cyan"))

    samples = load_ioc_benchmark()
    ioc_res = evaluate_ioc_extraction(samples, whitelist=WhitelistPolicy.load())

    # Print IOC extraction table
    ioc_table = Table(title="IOC Extraction Performance (Hand-Labelled Ground Truth)", border_style="cyan")
    ioc_table.add_column("Category", style="cyan", no_wrap=True)
    ioc_table.add_column("Expected", justify="right")
    ioc_table.add_column("Extracted", justify="right")
    ioc_table.add_column("TP", justify="right", style="green")
    ioc_table.add_column("FP", justify="right", style="red")
    ioc_table.add_column("FN", justify="right", style="yellow")
    ioc_table.add_column("Precision", justify="right", style="bold")
    ioc_table.add_column("Recall", justify="right", style="bold")
    ioc_table.add_column("F1-Score", justify="right", style="bold magenta")

    for cat_name, m in ioc_res.categories.items():
        ioc_table.add_row(
            cat_name.upper(),
            str(m.total_expected),
            str(m.total_extracted),
            str(m.true_positives),
            str(m.false_positives),
            str(m.false_negatives),
            f"{m.precision * 100:.1f}%",
            f"{m.recall * 100:.1f}%",
            f"{m.f1_score * 100:.1f}%",
        )
    ov = ioc_res.overall_metrics
    ioc_table.add_row(
        "[bold]OVERALL[/bold]",
        f"[bold]{ov.total_expected}[/bold]",
        f"[bold]{ov.total_extracted}[/bold]",
        f"[bold]{ov.true_positives}[/bold]",
        f"[bold]{ov.false_positives}[/bold]",
        f"[bold]{ov.false_negatives}[/bold]",
        f"[bold]{ov.precision * 100:.1f}%[/bold]",
        f"[bold]{ov.recall * 100:.1f}%[/bold]",
        f"[bold]{ov.f1_score * 100:.1f}%[/bold]",
    )
    console.print(ioc_table)

    files = write_results(ioc_res, out_dir)
    if generate_plots:
        files["ioc_chart_png"] = plot_ioc_metrics(ioc_res, out_dir)
    console.print(f"\n[bold green][+] Results written to {out_dir}:[/bold green]")
    for name, path in files.items():
        console.print(f"  - [bold cyan]{name}[/bold cyan]: {path.name}")
    return {"ioc": ioc_res, "files": files}


def main() -> None:
    parser = argparse.ArgumentParser(description="MailIntel IOC extraction benchmark")
    parser.add_argument("--output-dir", type=Path, default=None, help="Folder for the result files")
    parser.add_argument("--no-plots", action="store_true", help="Skip the chart")
    args = parser.parse_args()
    run_pipeline(output_dir=args.output_dir, generate_plots=not args.no_plots)


if __name__ == "__main__":
    main()
