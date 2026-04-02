"""
CLI entry point for the butterfence-cloud package.

Usage:
  bf-cloud scan /path/to/repo
  bf-cloud scan --remote http://server --api-key KEY /path/to/repo
  bf-cloud scan --output json /path/to/repo
  bf-cloud scan --iac-only /path/to/repo

The script auto-detects whether to use LocalEngine or ButterfenceClient
based on whether --remote is specified.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _print_rich(result, output_format: str = "table") -> None:
    """Print results in table or JSON format."""
    if output_format == "json":
        print(json.dumps(result.to_dict(), indent=2))
        return

    try:
        from rich.console import Console
        from rich.table import Table
        from rich import box

        console = Console()
        if not result.findings:
            console.print("[green]✓ No findings detected.[/green]")
            return

        table = Table(
            title=f"ButterFence Scan Results — {result.total} finding(s)",
            box=box.ROUNDED,
            show_lines=True,
        )
        table.add_column("Severity", style="bold", width=10)
        table.add_column("Title", width=40)
        table.add_column("Resource", width=30)
        table.add_column("File:Line", width=20)
        table.add_column("Fix", width=40)

        SEV_COLORS = {
            "CRITICAL": "bold red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "cyan",
        }

        for f in result.findings:
            color = SEV_COLORS.get(f.severity, "white")
            loc = f"{f.file}:{f.line}" if f.file else ""
            table.add_row(
                f"[{color}]{f.severity}[/{color}]",
                f.title,
                f.resource,
                loc,
                f.fix,
            )

        console.print(table)
        console.print(f"\n[bold]Summary:[/bold] {result.summary}")

    except ImportError:
        # Fallback if rich isn't installed
        for f in result.findings:
            loc = f" ({f.file}:{f.line})" if f.file else ""
            print(f"[{f.severity}] {f.title}{loc} — {f.resource}")
        print(f"\nTotal: {result.total} | Critical: {result.critical_count} | High: {result.high_count}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bf-cloud",
        description="ButterFence Cloud — security scanner for IaC and IAM",
    )
    subparsers = parser.add_subparsers(dest="command")

    # ── scan subcommand ───────────────────────────────────────────────────────
    scan = subparsers.add_parser("scan", help="Scan a directory or file")
    scan.add_argument("path", help="Directory or file to scan")
    scan.add_argument(
        "--remote", metavar="URL",
        help="Use remote ButterFence server instead of local engine",
    )
    scan.add_argument(
        "--api-key", metavar="KEY",
        default="",
        help="API key (or set BF_API_KEY env var)",
    )
    scan.add_argument(
        "--output", choices=["table", "json"], default="table",
        help="Output format (default: table)",
    )
    scan.add_argument(
        "--iac-only", action="store_true",
        help="Skip IAM review, only run IaC scan",
    )
    scan.add_argument(
        "--iam-region", default="us-east-1",
        help="AWS region for IAM review (default: us-east-1)",
    )
    scan.add_argument(
        "--max-findings", type=int, default=50,
        help="Maximum findings to return (default: 50)",
    )

    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    # ── scan ─────────────────────────────────────────────────────────────────
    if args.command == "scan":
        path = Path(args.path)
        if not path.exists():
            print(f"Error: path does not exist: {args.path}", file=sys.stderr)
            return 1

        if args.remote:
            from butterfence_cloud.client import ButterfenceClient
            client = ButterfenceClient(
                base_url=args.remote, api_key=args.api_key,
            )
            try:
                if path.is_dir():
                    result = client.scan_directory(path)
                else:
                    result = client.scan_file(path)
            except Exception as exc:
                print(f"Remote scan failed: {exc}", file=sys.stderr)
                return 1
        else:
            from butterfence_cloud.engine import LocalEngine
            engine = LocalEngine(max_findings=args.max_findings)
            if path.is_dir():
                result = engine.scan_all(
                    path,
                    include_iam=not args.iac_only,
                    iam_region=args.iam_region,
                )
            else:
                result = engine.scan_file(path)

        _print_rich(result, args.output)

        if result.findings and args.output != "json":
            try:
                from rich.console import Console
                console = Console()
                console.print("\n[bold cyan]🤖 Analyzing with AWS Bedrock (Llama 3)...[/bold cyan]")
                
                from butterfence.llm import ask_llm
                findings_desc = "\n".join([f"- [{f.severity}] {f.title} in {f.file}" for f in result.findings[:20]])
                prompt = (
                    "You are a top-tier AWS cloud security architect. The user ran a ButterFence CLI scan "
                    "and got the following findings. Write a very brief (2-3 sentences) executive summary "
                    f"assessing the risk and the most critical immediate action.\n\nFindings:\n{findings_desc}"
                )
                summary = ask_llm(prompt, max_tokens=200, include_context=False)
                if summary:
                    console.print(f"\n[bold magenta]Executive Assessment:[/bold magenta]\n{summary}\n")
            except Exception as e:
                pass

        # Exit 1 if any CRITICAL/HIGH findings (useful for CI/CD gates)
        return 1 if not result.passed else 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
