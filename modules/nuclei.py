"""
NEMESIS-CLI Nuclei Integration
===========================
CVE scanning with Project Discovery's Nuclei.
"""

import asyncio
import json
import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console
from rich.table import Table

from utils.logger import get_logger

console = Console()
logger = get_logger()


@dataclass
class NucleiResult:
    """Result from Nuclei scan."""

    template_id: str
    name: str
    severity: str
    host: str
    matched_at: str
    description: str | None = None
    reference: list[str] | None = None
    cve_id: str | None = None
    cvss_score: float | None = None


def is_nuclei_installed() -> bool:
    """Check if nuclei is installed."""
    return shutil.which("nuclei") is not None


def get_nuclei_templates_path() -> str | None:
    """Get nuclei templates path."""
    home = Path.home()
    template_paths = [
        home / "nuclei-templates",
        home / ".local/nuclei-templates",
        Path("/usr/share/nuclei-templates"),
    ]
    for path in template_paths:
        if path.exists():
            return str(path)
    return None


async def update_nuclei_templates():
    """Update nuclei templates."""
    console.print("[dim]Updating nuclei templates...[/dim]")

    process = await asyncio.create_subprocess_exec(
        "nuclei",
        "-update-templates",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    await process.communicate()
    console.print("[green]Templates updated[/green]")


# Speed profiles. Nuclei's wall-clock time is dominated by (1) loading and
# compiling thousands of templates, (2) interactsh registration + OOB polling,
# (3) retries/long timeouts against dead hosts and (4) running templates for
# protocols that can't match an HTTP target. Each profile trades a little
# coverage for a lot of speed:
#   fast  (default) - HTTP+SSL templates only (skips ~half the template set at
#                     load time), no interactsh, no update check, 5s request
#                     timeout, no retries, stop hammering hosts that keep
#                     failing, dos/fuzz templates excluded.
#   turbo           - fast + `-as` automatic scan: wappalyzer fingerprints the
#                     target first and only the templates for the detected
#                     technologies run (minutes -> seconds). Misses generic
#                     exposure/misconfig templates unrelated to the stack.
#   full            - previous behaviour: every protocol, interactsh enabled
#                     (needed for blind SSRF/RCE/XXE out-of-band detection).
PROFILES = ("fast", "turbo", "full")
FAST_EXCLUDE_TAGS = ["dos", "fuzz"]


def _profile_flags(profile: str, *, has_template_filters: bool) -> list[str]:
    """Extra nuclei flags for a speed profile."""
    if profile not in PROFILES:
        raise ValueError(f"unknown nuclei profile {profile!r} (choose from {', '.join(PROFILES)})")
    # Never let nuclei phone home / check for updates mid-scan.
    flags = ["-duc"]
    if profile == "full":
        return flags
    flags += [
        "-timeout", "5",
        "-retries", "0",
        "-mhe", "20",  # skip a host after 20 errors instead of the default 30 x timeout
        "-ni",  # no interactsh: no OOB server registration / polling
        "-type", "http,ssl",  # load only protocols that apply to web targets
    ]
    if profile == "turbo" and not has_template_filters:
        flags.append("-as")
    return flags


async def run_nuclei(
    target: str | list[str],
    severity: list[str] = None,
    templates: list[str] = None,
    tags: list[str] = None,
    exclude_tags: list[str] = None,
    rate_limit: int = 1000,
    concurrency: int = 150,
    bulk_size: int = 100,
    timeout: int = 600,
    output_file: str = None,
    profile: str = "fast",
) -> list[NucleiResult]:
    """
    Run Nuclei vulnerability scanner.

    Args:
        target: A single target URL/host, or a list of them. Passing a list
            scans them all in one nuclei process (-list) instead of one
            process per target - nuclei's template engine load (parsing and
            compiling thousands of YAML templates) dominates short-scan
            runtime, so spinning up a fresh process per host is far slower
            than reusing one loaded engine across hosts.
        severity: Severity levels to scan (critical, high, medium, low, info)
        templates: Specific template paths/IDs
        tags: Template tags to include (cve, rce, lfi, sqli, etc.)
        exclude_tags: Template tags to exclude
        rate_limit: Requests per second across the whole run (-rate-limit)
        concurrency: Templates executed in parallel per host (-c). Nuclei's
            own CLI default is 25; raised here since 25 is tuned to be
            conservative, not fast.
        bulk_size: Hosts processed in parallel for a given template (-bs).
            Only matters when multiple targets are passed; same reasoning
            as concurrency.
        timeout: Maximum runtime in seconds
        output_file: Save JSON results to file
        profile: "fast" (default), "turbo" or "full" - see PROFILES above

    Returns:
        List of vulnerabilities found
    """
    if not is_nuclei_installed():
        raise FileNotFoundError(
            "Nuclei is not installed. Install it with: "
            "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
        )

    results = []
    targets = [target] if isinstance(target, str) else list(target)
    if not targets:
        return results
    targets = list(dict.fromkeys(targets))  # duplicates only cost time
    profile = (profile or "fast").lower()
    if profile != "full" and exclude_tags is None:
        exclude_tags = list(FAST_EXCLUDE_TAGS)

    with tempfile.TemporaryDirectory(prefix="nemesis-nuclei-") as temp_dir:
        temp_output = Path(temp_dir) / "nuclei_output.json"

        # Build command
        cmd = ["nuclei"]
        if len(targets) == 1:
            cmd.extend(["-u", targets[0]])
        else:
            targets_file = Path(temp_dir) / "targets.txt"
            targets_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
            cmd.extend(["-list", str(targets_file)])

        cmd.extend(
            [
                "-jsonl",
                "-o",
                str(temp_output),
                "-rate-limit",
                str(rate_limit),
                "-c",
                str(concurrency),
                "-bs",
                str(bulk_size),
                "-silent",
                "-no-color",
            ]
        )

        cmd.extend(_profile_flags(profile, has_template_filters=bool(templates or tags)))

        if severity:
            cmd.extend(["-severity", ",".join(severity)])
        else:
            # Default to critical, high, medium
            cmd.extend(["-severity", "critical,high,medium"])

        if templates:
            for template in templates:
                cmd.extend(["-t", template])

        if tags:
            cmd.extend(["-tags", ",".join(tags)])

        if exclude_tags:
            cmd.extend(["-exclude-tags", ",".join(exclude_tags)])

        if len(targets) == 1:
            console.print(f"[dim]Running nuclei scan on {targets[0]}...[/dim]")
        else:
            console.print(f"[dim]Running nuclei scan on {len(targets)} targets in one pass...[/dim]")

        scan_started = time.perf_counter()
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout,
            )
        except TimeoutError as error:
            elapsed = time.perf_counter() - scan_started
            if process.returncode is None:
                process.kill()
            await process.communicate()
            logger.warning("Nuclei scan timed out after %.2fs (targets=%d, timeout=%ds)", elapsed, len(targets), timeout)
            raise TimeoutError(f"Nuclei scan timed out after {timeout} seconds") from error
        except asyncio.CancelledError:
            if process.returncode is None:
                process.kill()
            await process.communicate()
            raise

        process_seconds = time.perf_counter() - scan_started
        if process.returncode:
            message = stderr.decode(errors="replace").strip() or stdout.decode(errors="replace").strip()
            logger.error(
                "Nuclei scan failed after %.2fs (targets=%d, exit_code=%d)",
                process_seconds,
                len(targets),
                process.returncode,
            )
            raise RuntimeError(f"Nuclei exited with status {process.returncode}" + (f": {message}" if message else ""))

        # Parse JSON Lines output
        parse_started = time.perf_counter()
        if temp_output.exists():
            with temp_output.open(encoding="utf-8") as f:
                for line_number, line in enumerate(f, 1):
                    if not line.strip():
                        continue
                    try:
                        data = json.loads(line)
                    except json.JSONDecodeError as error:
                        raise ValueError(f"Invalid JSON from Nuclei on output line {line_number}") from error

                    # Extract CVE info.
                    classification = data.get("info", {}).get("classification", {})
                    cve_id = classification.get("cve-id")
                    if isinstance(cve_id, list):
                        cve_id = cve_id[0] if cve_id else None

                    results.append(
                        NucleiResult(
                            template_id=data.get("template-id", ""),
                            name=data.get("info", {}).get("name", "Unknown"),
                            severity=data.get("info", {}).get("severity", "unknown"),
                            host=data.get("host", targets[0]),
                            matched_at=data.get("matched-at", ""),
                            description=data.get("info", {}).get("description"),
                            reference=data.get("info", {}).get("reference"),
                            cve_id=cve_id,
                            cvss_score=classification.get("cvss-score"),
                        )
                    )

            if output_file:
                shutil.copy(temp_output, output_file)

        parse_seconds = time.perf_counter() - parse_started
        total_seconds = time.perf_counter() - scan_started
        severity_summary = ",".join(severity) if severity else "critical,high,medium"
        logger.info(
            "Nuclei diagnostics: targets=%d findings=%d process=%.2fs output_parse=%.2fs total=%.2fs "
            "severity=%s rate_limit=%d concurrency=%d bulk_size=%d template_filters=%d tags=%d excluded_tags=%d "
            "profile=%s",
            len(targets),
            len(results),
            process_seconds,
            parse_seconds,
            total_seconds,
            severity_summary,
            rate_limit,
            concurrency,
            bulk_size,
            len(templates or []),
            len(tags or []),
            len(exclude_tags or []),
            profile,
        )

    return results


async def quick_vuln_scan(
    target: str | list[str],
    timeout: int = 300,
    profile: str = "fast",
) -> list[NucleiResult]:
    """
    Quick vulnerability scan with common CVE templates.

    Focuses on critical and high severity vulnerabilities.
    """
    return await run_nuclei(
        target=target,
        severity=["critical", "high"],
        tags=["cve", "rce", "sqli", "lfi", "ssrf", "auth-bypass"],
        exclude_tags=["dos", "fuzz"],
        rate_limit=1000,
        concurrency=150,
        bulk_size=100,
        timeout=timeout,
        profile=profile,
    )


async def full_vuln_scan(
    target: str | list[str],
    timeout: int = 900,
    profile: str = "fast",
) -> list[NucleiResult]:
    """
    Full vulnerability scan with all (profile-filtered) templates.
    """
    return await run_nuclei(
        target=target,
        severity=["critical", "high", "medium"],
        exclude_tags=["dos", "fuzz"],
        rate_limit=1000,
        concurrency=150,
        bulk_size=100,
        timeout=timeout,
        profile=profile,
    )


def display_nuclei_results(results: list[NucleiResult]):
    """Display nuclei results in a table."""
    if not results:
        console.print("[green]No vulnerabilities found[/green]")
        return

    # Sort by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    results = sorted(results, key=lambda x: severity_order.get(x.severity, 5))

    table = Table(title="Nuclei Vulnerability Scan Results", show_header=True, header_style="bold cyan")
    table.add_column("Severity", justify="center")
    table.add_column("Name")
    table.add_column("CVE", style="yellow")
    table.add_column("Target", style="dim")

    for result in results:
        # Color severity
        if result.severity == "critical":
            sev = "[bold red]CRITICAL[/bold red]"
        elif result.severity == "high":
            sev = "[red]HIGH[/red]"
        elif result.severity == "medium":
            sev = "[yellow]MEDIUM[/yellow]"
        elif result.severity == "low":
            sev = "[blue]LOW[/blue]"
        else:
            sev = "[dim]INFO[/dim]"

        table.add_row(
            sev,
            result.name[:50],
            result.cve_id or "-",
            result.matched_at[:60] if result.matched_at else result.host,
        )

    console.print(table)

    # Summary
    critical = sum(1 for r in results if r.severity == "critical")
    high = sum(1 for r in results if r.severity == "high")
    medium = sum(1 for r in results if r.severity == "medium")

    console.print(f"\n[bold]Summary:[/bold] {critical} Critical, {high} High, {medium} Medium")
