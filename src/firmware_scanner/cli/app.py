"""CLI application root using Typer."""

import asyncio
import json
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .. import __version__
from ..arch.detector import ArchDetector
from ..core.config import AnalysisConfig
from ..core.context import AnalysisContext
from ..core.plugin_manager import PluginManager
from ..core.user_config import DependencyChecker, init_config, print_dependency_report
from ..extraction.deep_scanner import ComponentDatabase, DeepScanner
from ..extraction.orchestrator import ExtractionOrchestrator
from ..firmware.loader import FirmwareLoader
from ..firmware.recursive_unpacker import RecursiveUnpacker
from ..firmware.unpacker import FirmwareUnpacker
from ..rtos.registry import RTOSRegistry

# Suppress lief's verbose warnings about malformed/truncated ELFs
try:
    import lief as _lief
    _lief.logging.disable()
except ImportError:
    pass

app = typer.Typer(
    name="firmware-scanner",
    help="Firmware security analysis tool - recursive unpacking, component extraction, and SBOM generation.",
    no_args_is_help=True,
)

console = Console(stderr=True)


@app.command()
def analyze(
    firmware: Path = typer.Argument(..., help="Path to firmware file", exists=True),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Output directory or file path"),
    format: Optional[list[str]] = typer.Option(None, "-f", "--format", help="Output formats: sbom (CycloneDX 1.6), spdx (SPDX 3.0.1), html, json (multiple allowed)"),
    rtos_hint: Optional[str] = typer.Option(None, "--rtos", help="Expected RTOS type"),
    arch_hint: Optional[str] = typer.Option(None, "--arch", help="Expected architecture"),
    extractors: Optional[list[str]] = typer.Option(None, "-e", "--extractor", help="Specific extractors to use"),
    skip_extractors: Optional[list[str]] = typer.Option(None, "--skip-extractor", help="Extractors to skip"),
    r2_path: Optional[str] = typer.Option(None, "--r2-path", help="Path to radare2"),
    ghidra_path: Optional[str] = typer.Option(None, "--ghidra-path", help="Path to Ghidra"),
    plugin_dir: Optional[Path] = typer.Option(None, "--plugin-dir", help="Directory with custom plugins"),
    timeout: int = typer.Option(300, "--timeout", help="Analysis timeout in seconds"),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="Verbose output"),
    deep: bool = typer.Option(True, "--deep/--no-deep", help="Enable deep per-section scanning"),
    android_max_apks: int = typer.Option(500, "--android-max-apks", help="Max APKs to scan in Android images"),
    android_max_libs: int = typer.Option(2000, "--android-max-libs", help="Max native libs to scan in Android images"),
    android_max_total_files: int = typer.Option(
        100000,
        "--android-max-total-files",
        help="Max classified Android candidate files to scan before reporting a limit",
    ),
    android_max_kernel_modules: int = typer.Option(
        5000,
        "--android-max-kernel-modules",
        help="Max kernel modules to scan in Android images",
    ),
    android_tools_dir: Optional[Path] = typer.Option(None, "--android-tools", help="Dir with Android image tools (simg2img, lpunpack)"),
    android_source_manifest: Optional[Path] = typer.Option(
        None,
        "--android-source-manifest",
        exists=True,
        help="JSON provenance pack with image_sha256 and source projects",
    ),
    blint_db: Optional[Path] = typer.Option(
        None,
        "--blint-db",
        exists=True,
        help="Pinned BLintDB SQLite database for symbol attribution evidence",
    ),
    nsrl_db: Optional[Path] = typer.Option(
        None,
        "--nsrl-db",
        exists=True,
        help="Pinned NIST NSRL RDSv3 SQLite database for exact-file evidence",
    ),
    verify_database_integrity: bool = typer.Option(
        True,
        "--verify-database-integrity/--skip-database-integrity",
        help="Verify external database size and SHA-256 before scanning",
    ),
    max_size: int = typer.Option(4096, "--max-size", help="Max firmware file size in MB (default 4096)"),
    log_dir: Optional[Path] = typer.Option("./logs", "--log-dir", help="Scan telemetry log directory"),
    no_log: bool = typer.Option(False, "--no-log", help="Disable scan telemetry logging"),
):
    """Perform full firmware analysis and generate reports.

    Output formats (use -f multiple times for multiple outputs):
      sbom  - CycloneDX 1.6 JSON SBOM
      spdx  - SPDX 3.0.1 JSON-LD SBOM
      html  - Standalone HTML report
      json  - Raw JSON analysis data
      all   - All formats at once (CycloneDX 1.6, SPDX 3.0.1, HTML, JSON)

    If -o is a directory, files are named automatically.
    If -o is a file path, format is inferred from extension.
    """
    config = AnalysisConfig(
        radare2_path=r2_path or "r2",
        ghidra_path=ghidra_path or "",
        timeout=timeout,
        extractors=extractors or [],
        skip_extractors=skip_extractors or [],
        rtos_hint=rtos_hint or "",
        arch_hint=arch_hint or "",
        verbose=verbose,
        android_max_apks=android_max_apks,
        android_max_libs=android_max_libs,
        android_max_total_files=android_max_total_files,
        android_max_kernel_modules=android_max_kernel_modules,
        android_external_tools_dir=str(android_tools_dir) if android_tools_dir else "",
        android_source_manifest=str(android_source_manifest) if android_source_manifest else "",
        blintdb_path=str(blint_db) if blint_db else "",
        nsrl_db_path=str(nsrl_db) if nsrl_db else "",
        verify_database_integrity=verify_database_integrity,
        max_file_size=max_size * 1024 * 1024,
    )

    from ..core.scan_log import ScanLog
    scan_log = ScanLog() if not no_log else None

    context = _run_analysis(firmware, config, plugin_dir=plugin_dir, deep_scan=deep, scan_log=scan_log)

    # Determine output formats
    formats = _resolve_formats(format, output)

    # Generate outputs
    _export_results(context, formats, output, firmware)

    if verbose:
        _print_summary(context)

    # Save scan telemetry
    if scan_log:
        log_path = scan_log.save(log_dir or Path("./logs"))
        console.print(f"[dim]Scan log: {log_path}[/dim]")


@app.command()
def batch(
    source: Path = typer.Argument(..., exists=True, help="Directory or tar of partition images"),
    output: Path = typer.Option(..., "-o", "--output", help="Output directory for per-image and merged BOMs"),
    deep: bool = typer.Option(True, "--deep/--no-deep", help="Enable deep per-section scanning"),
    android_max_apks: int = typer.Option(500, "--android-max-apks", help="Max APKs to scan per image"),
    android_max_libs: int = typer.Option(2000, "--android-max-libs", help="Max native libs to scan per image"),
    android_max_total_files: int = typer.Option(
        100000,
        "--android-max-total-files",
        help="Max classified Android candidate files to scan per image",
    ),
    android_max_kernel_modules: int = typer.Option(
        5000,
        "--android-max-kernel-modules",
        help="Max kernel modules to scan per image",
    ),
    r2_path: Optional[str] = typer.Option(None, "--r2-path", help="Path to radare2"),
    ghidra_path: Optional[str] = typer.Option(None, "--ghidra-path", help="Path to Ghidra"),
    max_size: int = typer.Option(4096, "--max-size", help="Max image size in MB"),
    no_log: bool = typer.Option(
        False,
        "--no-log",
        help="Accepted for parity with analyze; batch writes batch-summary.json instead",
    ),
):
    """Scan a directory or tar of images sequentially and merge the BOMs."""
    from ..batch import run_batch

    del no_log
    config = AnalysisConfig(
        radare2_path=r2_path or "r2",
        ghidra_path=ghidra_path or "",
        android_max_apks=android_max_apks,
        android_max_libs=android_max_libs,
        android_max_total_files=android_max_total_files,
        android_max_kernel_modules=android_max_kernel_modules,
        max_file_size=max_size * 1024 * 1024,
    )
    summary = run_batch(
        source,
        output,
        config,
        deep_scan=deep,
        max_image_bytes=max_size * 1024 * 1024,
    )
    console.print(
        f"[green]Processed {summary['image_count']} images; "
        f"merged {summary['merged']['component_count']} components into {output}[/green]"
    )


@app.command()
def unpack(
    firmware: Path = typer.Argument(..., help="Path to firmware file", exists=True),
    output_dir: Path = typer.Option("./unpacked", "-o", "--output-dir", help="Output directory"),
    verbose: bool = typer.Option(False, "-v", "--verbose"),
):
    """Unpack firmware into constituent sections."""
    config = AnalysisConfig(verbose=verbose)
    loader = FirmwareLoader(config)
    unpacker = FirmwareUnpacker()

    console.print("[*] Loading firmware...")
    data, sha256, md5 = loader.load(firmware)
    console.print("[*] Detecting format...")
    result, format_name = unpacker.unpack(data, firmware)

    console.print(f"[bold]Format:[/bold] {format_name}")
    console.print(f"[bold]Sections:[/bold] {len(result.sections)}")

    if result.entry_point:
        console.print(f"[bold]Entry point:[/bold] {result.entry_point:#010x}")

    output_dir.mkdir(parents=True, exist_ok=True)
    for section in result.sections:
        section_path = output_dir / f"{section.name}.bin"
        section_path.write_bytes(section.data)
        console.print(
            f"  [{section.section_type}] {section.name}: "
            f"{section.size} bytes @ {section.offset:#x} -> {section_path}"
        )

    console.print(f"\n[green]Unpacked {len(result.sections)} sections to {output_dir}[/green]")


@app.command()
def detect(
    firmware: Path = typer.Argument(..., help="Path to firmware file", exists=True),
    verbose: bool = typer.Option(False, "-v", "--verbose"),
):
    """Detect architecture and RTOS type."""
    config = AnalysisConfig(verbose=verbose)
    loader = FirmwareLoader(config)
    data, sha256, md5 = loader.load(firmware)

    # Architecture detection
    arch_detector = ArchDetector()
    arch_info = arch_detector.detect(data)

    # RTOS detection
    context = AnalysisContext(
        firmware_path=firmware,
        raw_data=data,
        arch_info=arch_info,
    )

    # Extract symbols if ELF for RTOS detection
    if data[:4] == b"\x7fELF":
        try:
            import lief
            binary = lief.parse(list(data))
            if binary and hasattr(binary, "symbols"):
                context.elf_symbols = [s.name for s in binary.symbols if s.name]
        except Exception:
            pass

    rtos_results = RTOSRegistry.detect(context)

    # Display results
    table = Table(title="Firmware Analysis Results")
    table.add_column("Property", style="cyan")
    table.add_column("Value", style="green")
    table.add_column("Confidence", style="yellow")

    table.add_row("File", str(firmware.name), "")
    table.add_row("Size", f"{len(data):,} bytes", "")
    table.add_row("SHA-256", sha256[:16] + "...", "")
    table.add_row("CPU Family", arch_info.cpu_family.value, f"{arch_info.confidence:.0%}")
    table.add_row("Endianness", arch_info.endianness.value, "")
    table.add_row("Word Size", f"{arch_info.word_size}-bit", "")
    table.add_row("File Type", arch_info.file_type.value, "")

    if arch_info.specific_model:
        table.add_row("Specific Model", arch_info.specific_model, "")

    if rtos_results:
        for plugin, confidence in rtos_results[:3]:
            table.add_row("Detected RTOS", plugin.rtos_name, f"{confidence:.0%}")
    else:
        table.add_row("Detected RTOS", "Unknown", "0%")

    console.print(table)


@app.command()
def plugins():
    """List available analysis plugins and extractors."""
    table = Table(title="Available RTOS Plugins")
    table.add_column("RTOS", style="cyan")
    table.add_column("Vendor", style="green")
    table.add_column("Status", style="yellow")

    for plugin_cls in RTOSRegistry.get_all():
        plugin = plugin_cls()
        table.add_row(plugin.rtos_name, plugin.vendor, "active")

    console.print(table)

    # Extractors
    ext_table = Table(title="Available Extractors")
    ext_table.add_column("Extractor", style="cyan")
    ext_table.add_column("Available", style="green")
    ext_table.add_column("Priority", style="yellow")

    from ..extraction.extractors.string_patterns import StringPatternExtractor
    from ..extraction.extractors.symbol_table import SymbolTableExtractor
    from ..extraction.extractors.disassembly import DisassemblyExtractor
    from ..extraction.extractors.binary_signatures import BinarySignatureExtractor
    from ..extraction.extractors.radare2_ext import Radare2Extractor
    from ..extraction.extractors.ghidra_ext import GhidraExtractor

    all_ext = [
        StringPatternExtractor(),
        SymbolTableExtractor(),
        DisassemblyExtractor(),
        BinarySignatureExtractor(),
        Radare2Extractor(),
        GhidraExtractor(),
    ]

    for ext in all_ext:
        available = "[green]Yes[/green]" if ext.is_available() else "[red]No[/red]"
        ext_table.add_row(ext.name, available, str(ext.priority))

    console.print(ext_table)


@app.command(name="check-deps")
def check_deps():
    """Check availability of all dependencies and show status."""
    checker = DependencyChecker()
    results = checker.check_all()
    report = print_dependency_report(results)
    console.print(report)


@app.command(name="database-audit")
def database_audit(
    blint_db: Optional[Path] = typer.Option(
        None,
        "--blint-db",
        exists=True,
        help="Pinned BLintDB SQLite database to audit",
    ),
    nsrl_db: Optional[Path] = typer.Option(
        None,
        "--nsrl-db",
        exists=True,
        help="Pinned NIST NSRL RDSv3 SQLite database to audit",
    ),
    output: Optional[Path] = typer.Option(
        None,
        "-o",
        "--output",
        help="Write the machine-readable audit report to this JSON file",
    ),
    verify_database_integrity: bool = typer.Option(
        True,
        "--verify-database-integrity/--skip-database-integrity",
        help="Verify database size and SHA-256 before auditing",
    ),
):
    """Validate database integrity, schemas and production query controls."""
    if blint_db is None and nsrl_db is None:
        raise typer.BadParameter("at least one of --blint-db or --nsrl-db is required")

    from ..databases import DatabaseEnricher

    started = time.perf_counter()
    report = {
        "schema_version": 1,
        "scanner_version": __version__,
        "status": "failed",
        "database_provenance": {"schema_version": 1, "databases": []},
        "self_checks": {},
        "errors": [],
    }
    enricher = None
    try:
        enricher = DatabaseEnricher.from_paths(
            blint_path=blint_db,
            nsrl_path=nsrl_db,
            verify_hash=verify_database_integrity,
        )
        report.update(
            {
                "status": "passed",
                "database_provenance": enricher.stats.database_provenance,
                "self_checks": enricher.stats.self_checks,
                "errors": enricher.stats.errors,
            }
        )
    except Exception as exc:  # noqa: BLE001 - audit failures are serialized for operators
        report["errors"] = [f"{type(exc).__name__}: {exc}"]
    finally:
        if enricher is not None:
            enricher.close()
        report["duration_seconds"] = round(time.perf_counter() - started, 6)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    console.print_json(data=report)
    if output is not None:
        console.print(f"[green]Database audit written to {output}[/green]")
    if report["status"] != "passed":
        raise typer.Exit(code=1)


@app.command(name="init")
def init_command():
    """Initialize configuration file with default settings."""
    config = init_config()
    console.print(f"Config file created at: {config.config_path}")
    console.print("Edit this file to configure tool paths (leave empty to skip):")
    console.print(f"  radare2_path: path to r2 binary")
    console.print(f"  ghidra_path: path to Ghidra installation directory")
    console.print(f"  binwalk_path: path to binwalk binary")
    console.print("")
    console.print("Running dependency check...")
    checker = DependencyChecker()
    results = checker.check_all()
    report = print_dependency_report(results)
    console.print(report)


@app.command(name="vuln-scan")
def vuln_scan(
    input_file: Path = typer.Argument(..., help="Firmware file or CycloneDX SBOM JSON to scan", exists=True),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Output file or directory"),
    format: Optional[list[str]] = typer.Option(None, "-f", "--format", help="Output formats: vuln-json, vuln-html, vex (default: vuln-json)"),
    rtos_hint: Optional[str] = typer.Option(None, "--rtos", help="Expected RTOS type (firmware mode only)"),
    arch_hint: Optional[str] = typer.Option(None, "--arch", help="Expected architecture (firmware mode only)"),
    timeout: int = typer.Option(300, "--timeout", help="Analysis timeout in seconds"),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="Verbose output"),
    deep: bool = typer.Option(True, "--deep/--no-deep", help="Enable deep scanning (firmware mode only)"),
    max_size: int = typer.Option(4096, "--max-size", help="Max firmware file size in MB (default 4096)"),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="HTTP proxy for OSV API (e.g. http://127.0.0.1:7890)"),
):
    """Scan for known CVE vulnerabilities via OSV database.

    Accepts either a firmware binary or an existing CycloneDX SBOM JSON.
    The input type is auto-detected: if the file is valid CycloneDX JSON,
    components are extracted directly; otherwise a full firmware analysis
    is performed first.

    Output formats (use -f, default vuln-json):
      vuln-json - Detailed JSON vulnerability report
      vuln-html - Standalone HTML vulnerability report
      vex       - CycloneDX 1.6 SBOM with embedded VEX (vulnerabilities)
    """
    from ..vuln.matcher import VulnMatcher
    from ..vuln.osv_client import OSVClient
    from ..vuln.sbom_parser import parse_sbom_to_components, is_sbom_file

    # Auto-detect input type
    build_info = None
    if is_sbom_file(input_file):
        with open(input_file, encoding="utf-8") as _f:
            _head = _f.read(1024)
        _sbom_type = "SPDX 3.0.1" if ("@graph" in _head or "spdx" in _head.lower()) else "CycloneDX"
        console.print(f"[*] Detected {_sbom_type} SBOM input: {input_file.name}")
        components, sbom_meta = parse_sbom_to_components(input_file)
        firmware_path = sbom_meta.get("firmware_path", str(input_file))
        firmware_sha256 = sbom_meta.get("firmware_sha256", "")
        build_info = sbom_meta.get("build_info")
        console.print(f"    Components in SBOM: {len(components)}")
    else:
        console.print(f"[*] Detected firmware input: {input_file.name}")
        config = AnalysisConfig(
            timeout=timeout,
            rtos_hint=rtos_hint or "",
            arch_hint=arch_hint or "",
            verbose=verbose,
            max_file_size=max_size * 1024 * 1024,
        )
        context = _run_analysis(input_file, config, deep_scan=deep)
        components = context.components
        firmware_path = str(context.firmware_path)
        firmware_sha256 = context.file_hash_sha256
        build_info = context.metadata.get("android_build_info")
        console.print(f"    Extracted {len(components)} components from firmware")

    # Determine output formats
    formats = _resolve_vuln_formats(format, output)

    # Run vulnerability scan
    console.print("[*] Querying OSV vulnerability database...")
    client = OSVClient(proxy=proxy)

    is_fresh, age = client.check_cache_freshness()
    if age is not None and not is_fresh:
        console.print(f"[yellow]    Cache is {age:.1f}h old (>24h), refreshing...[/yellow]")
    elif age is None:
        console.print("    First scan - building local vulnerability cache...")

    # Show how many components will actually be queried
    from ..vuln.matcher import _is_scannable, _normalize_name
    scannable = [c for c in components if _is_scannable(c)]
    console.print(f"    Components with valid versions: {len(scannable)}/{len(components)}")
    if verbose and scannable:
        console.print("    [dim]Sample queries (first 10):[/dim]")
        for c in scannable[:10]:
            norm = _normalize_name(c.name)
            console.print(f"      [dim]{c.name} v{c.resolved_version} -> {norm}[/dim]")

    def _progress(done: int, total: int, detail: str) -> None:
        if done >= total:
            console.print(f"    Queried {total} packages.                              ")
        elif done % 10 == 0 or done == 1:
            console.print(f"    [{done}/{total}] {detail[:50]}", highlight=False, end="\r")

    matcher = VulnMatcher(client=client, progress_callback=_progress)
    try:
        vuln_result = matcher.scan(components)
    except Exception as e:
        console.print(f"[yellow]    Warning: Vulnerability scan error: {e}[/yellow]")
        return

    # Show errors from the scan (e.g., API timeout)
    if vuln_result.errors:
        for err in vuln_result.errors:
            console.print(f"[yellow]    Warning: {err}[/yellow]")

    vuln_result.firmware_path = firmware_path
    vuln_result.firmware_sha256 = firmware_sha256

    if vuln_result.duplicate_component_records:
        console.print(
            f"    Consolidated {vuln_result.duplicate_component_records} duplicate component "
            f"records ({vuln_result.total_components_scanned} unique component identities)"
        )
    console.print(
        f"    [bold]Found {vuln_result.total_vulnerabilities} component-vulnerability matches"
        f"[/bold] across {vuln_result.unique_vulnerability_count} unique advisories"
    )
    console.print(
        f"    High-confidence: {vuln_result.high_confidence_finding_count} | "
        f"Distribution/heuristic candidates: {vuln_result.distribution_candidate_finding_count}"
    )
    console.print(
        f"    Severity: {vuln_result.critical_count} critical, {vuln_result.high_count} high, "
        f"{vuln_result.medium_count} medium, {vuln_result.low_count} low, "
        f"{vuln_result.unknown_count} unknown"
    )

    # Export results
    _export_vuln_results(vuln_result, formats, output, input_file, build_info=build_info)


@app.command(name="vuln-update")
def vuln_update(
    proxy: Optional[str] = typer.Option(None, "--proxy", help="HTTP proxy for OSV API (e.g. http://127.0.0.1:7890)"),
    clear: bool = typer.Option(False, "--clear", help="Clear all cached entries instead of refreshing"),
):
    """Update the local vulnerability cache from OSV database.

    Refreshes all cached vulnerability entries by re-querying OSV.
    Use --clear to purge the cache entirely.
    """
    from ..vuln.osv_client import OSVClient
    from ..vuln.cache import get_cache_dir, get_cache_age_hours, list_cached_entries, clear_cache

    cache_dir = get_cache_dir()
    age = get_cache_age_hours(cache_dir)

    if age is not None:
        console.print(f"[*] Current cache age: {age:.1f} hours")
    else:
        console.print("[*] No existing vulnerability cache found.")

    if clear:
        count = clear_cache(cache_dir)
        console.print(f"[green]Cleared {count} cached entries.[/green]")
        return

    entries = list_cached_entries(cache_dir)
    if not entries:
        console.print("[yellow]No cached entries to refresh. Run vuln-scan first to populate the cache.[/yellow]")
        return

    console.print(f"[*] Refreshing {len(entries)} cached entries from OSV...")

    client = OSVClient(proxy=proxy)
    try:
        results = client.query_batch(entries)
        console.print(f"[green]Successfully refreshed {len(results)} entries.[/green]")
    except Exception as e:
        console.print(f"[red]Error refreshing cache: {e}[/red]")
        return

    age = get_cache_age_hours(cache_dir)
    if age is not None:
        console.print(f"[green]Cache updated. Current age: {age:.1f} hours[/green]")


def _resolve_vuln_formats(format_list: list[str] | None, output: Path | None) -> list[str]:
    """Determine vulnerability output formats."""
    if format_list:
        formats = []
        for f in format_list:
            for part in f.split(","):
                part = part.strip().lower()
                if part in ("vuln-json", "vuln_json", "json"):
                    formats.append("vuln-json")
                elif part in ("vuln-html", "vuln_html", "html"):
                    formats.append("vuln-html")
                elif part in ("vex", "cyclonedx-vex", "cdx-vex"):
                    formats.append("vex")
                elif part == "all":
                    return ["vuln-json", "vuln-html", "vex"]
        return formats if formats else ["vuln-json"]

    if output:
        suffix = output.suffix.lower()
        if suffix == ".html":
            return ["vuln-html"]
        elif suffix == ".json":
            return ["vuln-json"]
    return ["vuln-json"]


def _export_vuln_results(
    vuln_result,
    formats: list[str],
    output: Path | None,
    input_file: Path,
    build_info: dict | None = None,
) -> None:
    """Export vulnerability scan results."""
    from ..vuln.report_json import generate_vuln_json
    from ..vuln.report_html import generate_vuln_html
    from ..vuln.report_vex import generate_cyclonedx_vex

    base_name = input_file.stem

    if output and output.suffix == "" and len(formats) > 1:
        output.mkdir(parents=True, exist_ok=True)

    for fmt in formats:
        if fmt == "vuln-json":
            content = generate_vuln_json(vuln_result)
            if output and output.is_dir():
                out_path = output / f"{base_name}_vuln.json"
            elif output:
                out_path = output if len(formats) == 1 else output.with_suffix(".vuln.json")
            else:
                print(content)
                continue
            out_path.write_text(content, encoding="utf-8")
            console.print(f"[green]Vulnerability JSON written to {out_path}[/green]")

        elif fmt == "vuln-html":
            content = generate_vuln_html(vuln_result)
            if output and output.is_dir():
                out_path = output / f"{base_name}_vuln_report.html"
            elif output:
                out_path = output if len(formats) == 1 else output.with_suffix(".vuln.html")
            else:
                print(content)
                continue
            out_path.write_text(content, encoding="utf-8")
            console.print(f"[green]Vulnerability HTML report written to {out_path}[/green]")

        elif fmt in ("vex", "cyclonedx-vex"):
            content_15 = generate_cyclonedx_vex(vuln_result, build_info=build_info, spec_version="1.5")
            content_16 = generate_cyclonedx_vex(vuln_result, build_info=build_info, spec_version="1.6")
            if output and output.is_dir():
                out_path_15 = output / f"{base_name}_vex.json"
                out_path_16 = output / f"{base_name}_cyclonedx_1.6_vex.json"
                out_path_15.write_text(content_15, encoding="utf-8")
                out_path_16.write_text(content_16, encoding="utf-8")
                console.print(f"[green]CycloneDX 1.5 VEX written to {out_path_15}[/green]")
                console.print(f"[green]CycloneDX 1.6 VEX written to {out_path_16}[/green]")
            elif output:
                out_path = output
                out_path.write_text(content_15, encoding="utf-8")
                console.print(f"[green]CycloneDX 1.5 VEX written to {out_path}[/green]")
            else:
                print(content_15)
                continue


def _resolve_formats(format_list: list[str] | None, output: Path | None) -> list[str]:
    """Determine which output formats to generate."""
    if format_list:
        formats = []
        for f in format_list:
            for part in f.split(","):
                part = part.strip().lower()
                if part == "all":
                    return ["sbom", "spdx", "html", "json"]
                if part in ("sbom", "cyclonedx", "cdx", "cyclonedx-1.6", "cyclonedx1.6", "cdx-1.6", "cyclonedx-json"):
                    formats.append("sbom")
                elif part in ("spdx", "spdx3", "spdx-3.0.1", "spdx3.0.1", "spdx-json"):
                    formats.append("spdx")
                elif part in ("html", "report"):
                    formats.append("html")
                elif part == "json":
                    formats.append("json")
        return formats if formats else ["sbom"]

    # Infer from output file extension
    if output:
        name_lower = output.name.lower()
        suffix = output.suffix.lower()
        if "spdx" in name_lower:
            return ["spdx"]
        elif suffix == ".html":
            return ["html"]
        elif suffix == ".json":
            return ["sbom"]
        # If output is a directory, default to CycloneDX and SPDX
        if output.is_dir() or not suffix:
            return ["sbom", "spdx"]
    return ["sbom"]


def _export_results(context: AnalysisContext, formats: list[str], output: Path | None, firmware: Path) -> None:
    """Export analysis results in requested formats."""
    from ..sbom.html_report import generate_html_report
    from ..sbom.generator import SBOMGenerator

    base_name = firmware.stem

    # If output is a directory or path without suffix, ensure parent/directory exists
    if output and (output.is_dir() or output.suffix == ""):
        output.mkdir(parents=True, exist_ok=True)

    generator = SBOMGenerator()

    for fmt in formats:
        if fmt == "sbom":
            sbom_content_15 = generator.generate_cyclonedx(context, spec_version="1.5")
            sbom_content_16 = generator.generate_cyclonedx(context, spec_version="1.6")
            if output and (output.is_dir() or len(formats) > 1):
                out_path_15 = (output / f"{base_name}_sbom.json") if output.is_dir() else output.with_suffix(".sbom.json")
                out_path_16 = (output / f"{base_name}_cyclonedx_1.6.json") if output.is_dir() else output.with_suffix(".cdx.json")
                out_path_15.write_text(sbom_content_15, encoding="utf-8")
                out_path_16.write_text(sbom_content_16, encoding="utf-8")
                console.print(f"[bold green]✔ CycloneDX 1.5 SBOM (Recommended for ATV-SBOM platforms): {out_path_15}[/bold green]")
                console.print(f"[cyan]✔ CycloneDX 1.6 SBOM (with CBOM crypto assets): {out_path_16}[/cyan]")
            elif output:
                output.write_text(sbom_content_15, encoding="utf-8")
                console.print(f"[green]CycloneDX 1.5 SBOM written to {output}[/green]")
            else:
                print(sbom_content_15)
                continue

        elif fmt == "spdx":
            spdx_content = generator.generate_spdx(context)
            if output and (output.is_dir() or len(formats) > 1):
                out_path = (output / f"{base_name}_spdx_3.0.1.json") if output.is_dir() else output.with_suffix(".spdx.json")
            elif output:
                out_path = output
            else:
                print(spdx_content)
                continue
            out_path.write_text(spdx_content, encoding="utf-8")
            console.print(f"[green]SPDX 3.0.1 SBOM written to {out_path}[/green]")

        elif fmt == "html":
            html_content = generate_html_report(context)
            if output and (output.is_dir() or len(formats) > 1):
                out_path = (output / f"{base_name}_report.html") if output.is_dir() else output.with_suffix(".html")
            elif output:
                out_path = output
            else:
                console.print(html_content)
                continue
            out_path.write_text(html_content, encoding="utf-8")
            console.print(f"[green]HTML report written to {out_path}[/green]")

        elif fmt == "json":
            _output_json_report(context, output if (len(formats) == 1 and output and not output.is_dir()) else
                               ((output / f"{base_name}_analysis.json") if output and output.is_dir() else
                                (output.with_suffix(".analysis.json") if output else None)))



def _run_analysis(
    firmware: Path,
    config: AnalysisConfig,
    plugin_dir: Path | None = None,
    deep_scan: bool = True,
    scan_log=None,
) -> AnalysisContext:
    """Run the full analysis pipeline."""
    loader = FirmwareLoader(config)
    unpacker = FirmwareUnpacker()
    arch_detector = ArchDetector()

    # Initialize plugin manager
    plugin_mgr = PluginManager()
    if plugin_dir:
        plugin_mgr.add_plugin_dir(plugin_dir)
        plugin_mgr.load_plugins()
        loaded = plugin_mgr.get_loaded_plugins()
        if loaded:
            console.print(f"[*] Loaded {len(loaded)} plugins from {plugin_dir}")

    # Load
    console.print("[*] Loading firmware...")
    data, sha256, md5 = loader.load(firmware)
    console.print(f"    Size: {len(data):,} bytes")

    if scan_log:
        scan_log.set_meta(str(firmware), len(data), sha256, md5)
        scan_log.set_config(config, deep_scan=deep_scan, plugin_dir=plugin_dir)

    context = AnalysisContext(
        firmware_path=firmware,
        raw_data=data,
        file_hash_sha256=sha256,
        file_hash_md5=md5,
    )
    from ..core.rules_manifest import verify_builtin_rule_lock

    rules = verify_builtin_rule_lock()
    context.metadata["rules"] = {
        "release": rules["release"],
        "lock_sha256": rules["lock_sha256"],
        "file_count": len(rules["files"]),
    }

    # Unpack
    console.print("[*] Unpacking firmware...")
    if scan_log:
        scan_log.start_stage("format_detection")
    result, format_name = unpacker.unpack(data, firmware)
    context.unpack_result = result
    context.metadata["format"] = format_name
    if result.metadata:
        context.metadata["image_metadata"] = result.metadata
    if scan_log:
        scan_log.end_stage("format_detection", format=format_name, sections=len(result.sections))
    console.print(f"    Format: {format_name}")
    if result.sections:
        console.print(f"    Sections: {len(result.sections)}")

    if format_name == "F2FS Image":
        warning = (
            "Unsupported filesystem: F2FS image contents were not extracted; "
            "no filesystem-level component claims were produced"
        )
        context.warnings.append(warning)
        context.metadata["os_type"] = "unknown"
        context.metadata["coverage"] = {
            "files_seen": 0,
            "files_indexed": 0,
            "apk_files_scanned": 0,
            "lib_files_scanned": 0,
            "bin_files_scanned": 0,
            "ko_files_scanned": 0,
            "limit_reached": False,
            "limits_reached": [],
            "skipped_counts": {"unsupported_filesystem": 1},
            "unsupported_filesystem": [dict(result.metadata)],
            "fallback_reason": "unsupported_filesystem",
        }
        console.print(f"[yellow]    {warning}[/yellow]")
        return context

    # Determine if this is an Android system image
    is_android_system = format_name in (
        "Android System Image",
        "Android OTA Payload",
        "Android Block OTA",
        "Android Super Image",
        "Android Boot Image",
    ) or (
        format_name == "Allwinner Firmware Image"
        and any(
            s.section_type in ("filesystem", "boot_image")
            and any(k in s.name.lower() for k in ("system", "boot", "recovery"))
            for s in result.sections
        )
    )
    # OS / RTOS detection
    if is_android_system:
        console.print("[*] Detecting OS type...")
        console.print("    OS: Android (identified from image format)")
        context.detected_rtos = "Android"
        context.rtos_confidence = 0.98
        context.metadata["os_type"] = "android"
        if scan_log:
            scan_log.end_stage("rtos_detection", detected="Android", confidence=0.98)
    else:
        # Arch detection
        console.print("[*] Detecting architecture...")
        if scan_log:
            scan_log.start_stage("architecture")
        arch_info = arch_detector.detect(data)
        context.arch_info = arch_info
        if scan_log:
            scan_log.end_stage("architecture",
                              cpu_family=arch_info.cpu_family.value,
                              endianness=arch_info.endianness.value)
        console.print(f"    Arch: {arch_info.cpu_family.value} {arch_info.endianness.value}-endian")

        # Symbol extraction for ELF
        if data[:4] == b"\x7fELF":
            try:
                import lief
                binary = lief.parse(list(data))
                if binary and hasattr(binary, "symbols"):
                    context.elf_symbols = [s.name for s in binary.symbols if s.name]
                    console.print(f"    ELF symbols: {len(context.elf_symbols)}")
            except Exception:
                pass

        # RTOS detection (only for non-Android images)
        console.print("[*] Detecting RTOS...")
        if scan_log:
            scan_log.start_stage("rtos_detection")
        rtos_results = RTOSRegistry.detect(context)
        if rtos_results:
            best_plugin, best_confidence = rtos_results[0]
            context.detected_rtos = best_plugin.rtos_name
            context.rtos_confidence = best_confidence
            console.print(f"    RTOS: {best_plugin.rtos_name} ({best_confidence:.0%})")
            if scan_log:
                all_scores = [{"name": p.rtos_name, "score": round(s, 3)} for p, s in rtos_results]
                scan_log.end_stage("rtos_detection",
                                   detected=best_plugin.rtos_name,
                                   confidence=round(best_confidence, 3),
                                   all_scores=all_scores)
        else:
            console.print("    RTOS: Unknown")
            if scan_log:
                scan_log.end_stage("rtos_detection", detected="Unknown", confidence=0.0)

    # =========================================================================
    # Android-specific scanning path
    # =========================================================================
    components: list = []
    generic_database_enricher = None

    if is_android_system:
        import time as _time
        scan_start = _time.time()

        console.print("[*] Running Android system image analysis...")
        console.print(f"    Image size: {len(data)/1024/1024:.1f} MB")

        # Strategy 1: Try filesystem-level scan (fast if reader works)
        console.print("[*] Strategy 1: Filesystem-level scan...")
        android_components = _run_android_system_scan(data, result, config, context)
        components.extend(android_components)
        if android_components:
            console.print(f"    Filesystem scan found: {len(android_components)} components")

        # Strategy 2: Scan each unpacked section individually (skip if filesystem scan worked)
        if result.sections and len(android_components) < 10:
            console.print(f"[*] Strategy 2: Scanning {len(result.sections)} extracted sections...")
            from ..extraction.smart_analyzer import SmartSectionAnalyzer
            smart = SmartSectionAnalyzer()
            section_components = []
            for i, section in enumerate(result.sections):
                if len(section.data) > 16:
                    try:
                        found = smart.analyze_section(section.name, section.data)
                        section_components.extend(found)
                    except Exception:
                        pass
                    if section.section_type == "apk" or section.name.lower().endswith('.apk'):
                        apk_comps = _scan_apk_section(section.name, section.data)
                        section_components.extend(apk_comps)
                if (i + 1) % 20 == 0:
                    console.print(f"    ... {i + 1}/{len(result.sections)} sections ({len(section_components)} components so far)")
            console.print(f"    Section scan found: {len(section_components)} components")
            components.extend(section_components)
        elif len(android_components) >= 10:
            console.print("[*] Strategy 2: Skipped (filesystem scan was successful)")

        # Strategy 3: Raw binary scan (slowest but most thorough - skip if filesystem scan worked well)
        if len(android_components) < 10:
            console.print("[*] Strategy 3: Raw binary scan for embedded APKs and ELFs...")
            raw_components = _scan_raw_android_image(data, config)
            if raw_components:
                console.print(f"    Raw scan found: {len(raw_components)} components")
                components.extend(raw_components)
        else:
            console.print("[*] Strategy 3: Skipped (filesystem scan was successful)")

        total_elapsed = _time.time() - scan_start
        console.print(f"[*] Android scan complete ({total_elapsed:.1f}s total)")

    # =========================================================================
    # Standard firmware scanning path (also runs for Android as supplementary)
    # =========================================================================
    else:
        # Component extraction (original extractors)
        console.print("[*] Running extraction engines...")
        if scan_log:
            scan_log.start_stage("extraction_engines")
        orchestrator = ExtractionOrchestrator(
            r2_path=config.radare2_path,
            ghidra_path=config.ghidra_path,
            enabled_extractors=config.extractors or None,
            skip_extractors=config.skip_extractors or None,
        )
        ext_components = asyncio.run(orchestrator.run_all(context))
        console.print(f"    Extractors found: {len(ext_components)} hits")
        components.extend(ext_components)
        if scan_log:
            engines_run = [e.name for e in orchestrator._extractors]
            scan_log.end_stage("extraction_engines",
                              components_found=len(ext_components),
                              engines_run=engines_run)

        # Deep scanning (new exhaustive per-section scanner)
        if deep_scan:
            console.print("[*] Deep scanning all sections...")
            if scan_log:
                scan_log.start_stage("deep_scan")
            comp_db = ComponentDatabase()
            plugin_mgr.enrich_database(comp_db)

            def _deep_progress(done: int, total: int, detail: str) -> None:
                if total > 1:
                    pct = done / total * 100
                    bar_w = 30
                    filled = int(bar_w * done / total)
                    bar = "#" * filled + "-" * (bar_w - filled)
                    sys.stderr.write(f"\r    [{bar}] {pct:5.1f}% ({done}/{total}) {detail[:40]}")
                    sys.stderr.flush()
                    if done >= total:
                        sys.stderr.write("\n")
                        sys.stderr.flush()

            deep_scanner = DeepScanner(
                comp_db,
                max_threads=config.max_threads if hasattr(config, 'max_threads') else 4,
                progress_callback=_deep_progress,
            )
            deep_components = deep_scanner.scan(context)
            console.print(f"    Deep scan found: {len(deep_components)} components")
            components.extend(deep_components)
            if scan_log:
                scan_log.end_stage("deep_scan",
                                   sections_scanned=len(result.sections),
                                   components_found=len(deep_components))

        # Recursive unpacking + smart analysis
        console.print("[*] Recursive unpacking & smart analysis...")
        if scan_log:
            scan_log.start_stage("recursive_unpack")
        from ..extraction.smart_analyzer import SmartSectionAnalyzer
        recursive = RecursiveUnpacker(max_depth=3)
        recursive.unpack(data, firmware.name)
        all_files = recursive.get_all_files()
        summary = recursive.get_summary()
        console.print(f"    Recursively unpacked: {summary['total_files']} files (max depth {summary['max_depth']})")
        if scan_log:
            type_counts = {}
            for uf in all_files:
                type_counts[uf.file_type] = type_counts.get(uf.file_type, 0) + 1
            scan_log.end_stage("recursive_unpack",
                               total_files=summary['total_files'],
                               max_depth=summary['max_depth'],
                               file_types=type_counts)

        if scan_log:
            scan_log.start_stage("smart_analyzer")
        with _external_database_enricher(config) as generic_database_enricher:
            smart = SmartSectionAnalyzer(database_enricher=generic_database_enricher)
            smart_components = []
            for uf in all_files:
                if len(uf.data) > 16:
                    try:
                        smart_components.extend(smart.analyze_section(uf.name, uf.data))
                    except Exception:
                        pass
            if smart_components:
                console.print(f"    Smart analyzer found: {len(smart_components)} components")
                components.extend(smart_components)
            if scan_log:
                scan_log.end_stage("smart_analyzer",
                                   files_analyzed=len(all_files),
                                   components_found=len(smart_components))
            if generic_database_enricher is not None:
                database_stats = smart.database_stats
                context.metadata["database_stats"] = database_stats
                context.metadata["database_provenance"] = database_stats.get(
                    "database_provenance", {}
                )
                context.metadata["analysis_stats"] = smart.analysis_stats

        # Run EMBA rules on extracted binary files (catches versions in decompressed content)
        from ..extraction.emba_rules import scan_binary_with_rules
        if scan_log:
            scan_log.start_stage("emba_rules")
        emba_extra = []
        emba_files_scanned = 0
        emba_upgraded = 0
        existing_names = {c.name.lower(): c for c in components}
        for uf in all_files:
            if uf.file_type in ("elf", "binary") and len(uf.data) > 64:
                emba_files_scanned += 1
                for ec in scan_binary_with_rules(uf.data, uf.name):
                    key = ec.name.lower()
                    if key not in existing_names:
                        emba_extra.append(ec)
                        existing_names[key] = ec
                    elif ec.resolved_version and not existing_names[key].resolved_version:
                        # Upgrade existing component with actual version
                        existing_names[key].resolved_version = ec.resolved_version
                        existing_names[key].versions.extend(ec.versions)
                        if ec.purl:
                            existing_names[key].purl = ec.purl
                        emba_upgraded += 1
        if emba_extra:
            console.print(f"    EMBA rules (on extracted files): {len(emba_extra)} components")
            components.extend(emba_extra)
        if scan_log:
            scan_log.end_stage("emba_rules",
                               files_scanned=emba_files_scanned,
                               components_found=len(emba_extra),
                               upgraded_versions=emba_upgraded)

        # Extract versions from config/text files (opkg lists, version files, etc.)
        if scan_log:
            scan_log.start_stage("config_files")
        config_components = _extract_from_config_files(all_files)
        new_config = []
        if config_components:
            existing_names = {c.name.lower() for c in components}
            new_config = [c for c in config_components if c.name.lower() not in existing_names]
            if new_config:
                console.print(f"    Config file versions: {len(new_config)} components")
                components.extend(new_config)
        if scan_log:
            scan_log.end_stage("config_files", components_found=len(new_config))

        # RTOS plugin analysis
        if not is_android_system and rtos_results:
            best_plugin, _ = rtos_results[0]
            try:
                rtos_components = asyncio.run(best_plugin.analyze(context))
                components.extend(rtos_components)
            except Exception:
                pass

    # Plugin analysis
    if plugin_mgr.get_loaded_plugins():
        console.print("[*] Running plugin analysis...")
        if scan_log:
            scan_log.start_stage("plugins")
        plugin_components = asyncio.run(plugin_mgr.run_all_plugins(context))
        components.extend(plugin_components)
        if scan_log:
            scan_log.end_stage("plugins",
                               plugins_loaded=[p.name for p in plugin_mgr.get_loaded_plugins()],
                               components_found=len(plugin_components))

    from ..android.provenance import apply_component_taxonomy
    from ..extraction.family_provenance import apply_family_version_provenance

    if generic_database_enricher is not None:
        generic_database_enricher.reconcile(components)
        database_stats = generic_database_enricher.stats.as_dict()
        context.metadata["database_stats"] = database_stats
        context.metadata["database_provenance"] = database_stats.get(
            "database_provenance", {}
        )
    context.metadata["family_provenance_stats"] = apply_family_version_provenance(components)
    apply_component_taxonomy(components)
    total_before_dedup = len(components)
    context.components = _deduplicate_components(components)
    from ..sbom.license_compliance import audit_firmware_licenses
    context.metadata["license_stats"] = audit_firmware_licenses(
        context.components
    ).as_dict()
    console.print(f"[+] Total unique components: {len(context.components)}")

    if scan_log:
        scan_log.set_final_results(total_before_dedup, context.components)

    return context


def _extract_from_config_files(all_files) -> list:
    """Parse version info from config/text files extracted from firmware."""
    import re
    from ..extraction.models import Component, VersionConfidence, ExtractionMethod

    components = []

    # Patterns for opkg status/list files
    opkg_re = re.compile(r"^Package:\s*(.+)", re.MULTILINE)
    opkg_ver_re = re.compile(r"^Version:\s*(.+)", re.MULTILINE)

    # OpenWrt release info
    distrib_re = re.compile(r'^DISTRIB_RELEASE="([^"]+)"', re.MULTILINE)

    for uf in all_files:
        if uf.file_type not in ("text", "config"):
            continue
        name_lower = uf.name.lower()

        try:
            text = uf.data.decode("utf-8", errors="ignore")
        except Exception:
            continue

        # Parse opkg status file (contains full package inventory)
        if "opkg" in name_lower or "status" in name_lower.split("/")[-1:]:
            packages = opkg_re.findall(text)
            versions = opkg_ver_re.findall(text)
            for pkg, ver in zip(packages, versions):
                pkg = pkg.strip()
                ver = ver.strip().split("-")[0]  # Strip build revision (e.g., "1.0.1j-1")
                if pkg and ver and "." in ver:
                    components.append(Component(
                        name=pkg,
                        vendor="",
                        component_type="library",
                        resolved_version=ver,
                        versions=[VersionConfidence(
                            version=ver,
                            confidence=0.92,
                            method=ExtractionMethod.STRING_PATTERN,
                            evidence=f"opkg: {pkg} {ver}",
                        )],
                        purl=f"pkg:opkg/{pkg}@{ver}",
                    ))

        # OpenWrt release/version file
        elif "openwrt_release" in name_lower:
            # Prefer numeric version from DISTRIB_DESCRIPTION
            desc_m = re.search(r'DISTRIB_DESCRIPTION="[^"]*?(\d+\.\d+[\.\d]*)"', text)
            m = distrib_re.search(text)
            ver = desc_m.group(1) if desc_m else (m.group(1) if m else None)
            if ver:
                components.append(Component(
                    name="openwrt",
                    vendor="openwrt",
                    component_type="operating-system",
                    resolved_version=ver,
                    versions=[VersionConfidence(
                        version=ver,
                        confidence=0.95,
                        method=ExtractionMethod.STRING_PATTERN,
                        evidence=f"openwrt_release: {ver}",
                    )],
                    purl=f"pkg:generic/openwrt/openwrt@{ver}",
                ))

        # BusyBox version from banner or --help output captured in configs
        elif "banner" in name_lower:
            m = re.search(r"BusyBox v(\d+\.\d+\.\d+)", text)
            if m:
                components.append(Component(
                    name="busybox",
                    vendor="busybox",
                    component_type="application",
                    resolved_version=m.group(1),
                    versions=[VersionConfidence(
                        version=m.group(1),
                        confidence=0.95,
                        method=ExtractionMethod.STRING_PATTERN,
                        evidence=f"banner: BusyBox v{m.group(1)}",
                    )],
                    purl=f"pkg:generic/busybox/busybox@{m.group(1)}",
                ))

    return components


def _scan_apk_section(name: str, data: bytes) -> list:
    """Scan an APK (ZIP) section to extract manifest info."""
    from ..android.axml import AXMLParser
    from ..extraction.models import Component, VersionConfidence, ExtractionMethod
    import zipfile
    import io

    if data[:2] != b'PK':
        return []

    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return []

    components = []
    axml_parser = AXMLParser()

    # Extract AndroidManifest.xml
    try:
        if 'AndroidManifest.xml' in zf.namelist():
            manifest_data = zf.read('AndroidManifest.xml')
            info = axml_parser.get_manifest_info(manifest_data)

            # If binary AXML parse failed, try text XML fallback
            if not info.package_name:
                info = _parse_text_manifest(manifest_data)

            if info.package_name:
                version = info.version_name or (str(info.version_code) if info.version_code else "")
                confidence = 0.95 if version else 0.80
                components.append(Component(
                    name=info.package_name,
                    component_type="application",
                    resolved_version=version,
                    versions=[VersionConfidence(
                        version=version if version else "detected",
                        confidence=confidence,
                        method=ExtractionMethod.MANIFEST_BINARY,
                        evidence=f"AndroidManifest.xml in {name}",
                    )],
                    purl=f"pkg:apk/{info.package_name}@{version}" if version else "",
                    description=f"targetSdk={info.target_sdk_version}" if info.target_sdk_version else "",
                ))
    except Exception:
        pass

    # Also scan .so files inside the APK
    try:
        for entry in zf.namelist():
            if entry.endswith('.so') and 'lib/' in entry:
                so_data = zf.read(entry)
                if so_data and so_data[:4] == b'\x7fELF':
                    from ..extraction.smart_analyzer import SmartSectionAnalyzer
                    analyzer = SmartSectionAnalyzer()
                    so_comps = analyzer.analyze_section(f"{name}/{entry}", so_data)
                    components.extend(so_comps)
    except Exception:
        pass

    try:
        zf.close()
    except Exception:
        pass

    return components


def _parse_text_manifest(data: bytes):
    """Fallback: parse AndroidManifest.xml as plain text XML."""
    from ..android.axml import AndroidManifestInfo
    import re

    info = AndroidManifestInfo()

    try:
        text = data.decode('utf-8', errors='ignore')
    except Exception:
        return info

    # Not XML-like? Give up.
    if '<manifest' not in text and '<Manifest' not in text:
        return info

    # Extract package name
    m = re.search(r'package\s*=\s*"([^"]+)"', text)
    if m:
        info.package_name = m.group(1)

    # Extract versionName
    m = re.search(r'versionName\s*=\s*"([^"]+)"', text)
    if m:
        info.version_name = m.group(1)

    # Extract versionCode
    m = re.search(r'versionCode\s*=\s*"(\d+)"', text)
    if m:
        info.version_code = int(m.group(1))

    # Extract targetSdkVersion
    m = re.search(r'targetSdkVersion\s*=\s*"(\d+)"', text)
    if m:
        info.target_sdk_version = int(m.group(1))

    return info


def _scan_raw_android_image(data: bytes, config: AnalysisConfig) -> list:
    """Scan raw image binary data to find embedded APKs, build.prop, and ELFs.

    This is a fallback for when filesystem readers fail on the image.
    It searches for known magic bytes and file signatures directly in the raw data.
    """
    import struct
    import time
    import zipfile
    import io
    from ..extraction.smart_analyzer import SmartSectionAnalyzer

    components: list = []
    max_apks = config.android_max_apks
    max_elfs = config.android_max_libs
    image_size_mb = len(data) / (1024 * 1024)

    # 1. Scan for build.prop content patterns in raw data
    console.print("    [1/3] Searching for build.prop metadata...")
    build_prop_components = _find_build_prop_in_raw(data)
    components.extend(build_prop_components)
    if build_prop_components:
        console.print(f"          Found {len(build_prop_components)} OS-level components from build.prop")

    # 2. Find APKs by searching for PK local file headers
    console.print(f"    [2/3] Scanning {image_size_mb:.0f} MB for APK files (max {max_apks})...")
    scanned_apks = 0
    offset = 0
    start_time = time.time()

    while offset < len(data) - 30 and scanned_apks < max_apks:
        pos = data.find(b'PK\x03\x04', offset)
        if pos == -1:
            break

        if scanned_apks > 0 and scanned_apks % 50 == 0:
            elapsed = time.time() - start_time
            pct = pos / len(data) * 100
            console.print(
                f"          ... {scanned_apks} APKs found at {pct:.0f}% of image ({elapsed:.1f}s)"
            )

        # Quick local file header sanity check
        if pos + 30 > len(data):
            break
        fname_len = int.from_bytes(data[pos + 26:pos + 28], 'little')
        if fname_len == 0 or fname_len > 512:
            offset = pos + 4
            continue

        # Find the nearest EOCD (End of Central Directory)
        # Most APKs are < 10MB; use a 10MB search window
        eocd_search_end = min(pos + 10 * 1024 * 1024, len(data))
        eocd_pos = data.find(b'PK\x05\x06', pos + 22, eocd_search_end)

        if eocd_pos != -1 and eocd_pos + 22 <= len(data):
            total_entries = int.from_bytes(data[eocd_pos + 10:eocd_pos + 12], 'little')
            cd_offset = int.from_bytes(data[eocd_pos + 16:eocd_pos + 20], 'little')

            # Basic validity: has entries and CD offset is within ZIP bounds
            if total_entries > 0 and cd_offset < (eocd_pos - pos):
                zip_end = eocd_pos + 22
                comment_len = int.from_bytes(data[eocd_pos + 20:eocd_pos + 22], 'little')
                zip_end = min(zip_end + comment_len, len(data))
                zip_data = data[pos:zip_end]

                if len(zip_data) > 200:
                    try:
                        zf = zipfile.ZipFile(io.BytesIO(zip_data))
                        names = zf.namelist()

                        if 'AndroidManifest.xml' in names:
                            apk_comps = _scan_apk_section(
                                f"raw_offset_{pos:#x}.apk", zip_data
                            )
                            components.extend(apk_comps)
                            scanned_apks += 1
                            # Jump past this APK entirely
                            offset = zip_end
                            zf.close()
                            continue

                        zf.close()
                    except Exception:
                        pass

        offset = pos + 4

    elapsed = time.time() - start_time
    if scanned_apks > 0:
        console.print(f"          Found {scanned_apks} APK files ({elapsed:.1f}s)")
    else:
        console.print(f"          No valid APK files found ({elapsed:.1f}s)")

    # 3. Find ELF binaries and scan them
    console.print(f"    [3/3] Scanning for ELF binaries (max {max_elfs})...")
    elf_count = 0
    elf_with_components = 0
    offset = 0
    start_time = time.time()
    analyzer = SmartSectionAnalyzer()
    consecutive_empty = 0

    while offset < len(data) - 16 and elf_count < max_elfs:
        pos = data.find(b'\x7fELF', offset)
        if pos == -1:
            break

        if elf_count > 0 and elf_count % 50 == 0:
            pct = pos / len(data) * 100
            elapsed = time.time() - start_time
            console.print(
                f"          ... {elf_count} ELFs scanned, {elf_with_components} with components ({pct:.0f}%, {elapsed:.1f}s)"
            )
            # Early exit if scanning is fruitless (100+ consecutive ELFs with no components)
            if consecutive_empty >= 100 and elf_with_components == 0:
                console.print("          Stopping ELF scan (no components found in 100+ binaries)")
                break

        elf_size = _get_elf_size(data, pos)
        if elf_size and 256 < elf_size < 50 * 1024 * 1024:
            elf_data = data[pos:pos + elf_size]
            try:
                elf_comps = analyzer.analyze_section(f"elf_{pos:#x}.so", elf_data)
                if elf_comps:
                    components.extend(elf_comps)
                    elf_with_components += 1
                    consecutive_empty = 0
                else:
                    consecutive_empty += 1
            except Exception:
                consecutive_empty += 1
            elf_count += 1
            offset = pos + elf_size
        else:
            offset = pos + 4

    elapsed = time.time() - start_time
    if elf_count > 0:
        console.print(f"          Scanned {elf_count} ELF binaries, {elf_with_components} yielded components ({elapsed:.1f}s)")

    return components


def _get_elf_size(data: bytes, pos: int) -> int | None:
    """Calculate ELF file size from its header. Returns None if invalid."""
    import struct

    if pos + 64 > len(data):
        return None

    ei_class = data[pos + 4]  # 1=32bit, 2=64bit

    try:
        if ei_class == 2:  # 64-bit
            e_shoff = struct.unpack_from('<Q', data, pos + 40)[0]
            e_shnum = struct.unpack_from('<H', data, pos + 60)[0]
            e_shentsize = struct.unpack_from('<H', data, pos + 58)[0]
        elif ei_class == 1:  # 32-bit
            if pos + 52 > len(data):
                return None
            e_shoff = struct.unpack_from('<I', data, pos + 32)[0]
            e_shnum = struct.unpack_from('<H', data, pos + 48)[0]
            e_shentsize = struct.unpack_from('<H', data, pos + 46)[0]
        else:
            return None

        elf_size = e_shoff + e_shnum * e_shentsize
        if elf_size < 64 or elf_size > 50 * 1024 * 1024:
            return None
        if pos + elf_size > len(data):
            return None
        return elf_size
    except Exception:
        return None


def _find_build_prop_in_raw(data: bytes) -> list:
    """Search raw image data for build.prop content patterns."""
    from ..android.build_prop import BuildPropParser
    from ..extraction.models import Component

    components: list = []

    # Search for the distinctive ro.build.fingerprint pattern
    markers = [
        b'ro.build.version.release=',
        b'ro.build.fingerprint=',
        b'ro.build.version.security_patch=',
    ]

    for marker in markers:
        pos = data.find(marker)
        if pos == -1:
            continue

        # Found a build.prop-like region. Extract surrounding text block.
        # Go back to find the start (look for non-text or null)
        start = max(0, pos - 4096)
        # Find actual start of properties block
        for i in range(pos, start, -1):
            if data[i:i+1] == b'\x00' or data[i:i+1] == b'\xff':
                start = i + 1
                break

        # Find end of properties block
        end = min(len(data), pos + 8192)
        for i in range(pos + len(marker), end):
            # Properties end when we hit a run of null bytes
            if data[i:i+4] == b'\x00\x00\x00\x00':
                end = i
                break

        prop_data = data[start:end]

        # Parse it
        parser = BuildPropParser()
        info = parser.parse(prop_data)
        if info.android_version:
            components.extend(parser.to_components(info))
            break  # Only need one build.prop

    return components


def _new_android_scanner(
    reader,
    config: AnalysisConfig,
    source_manifest: dict | None,
    image_sha256: str,
):
    from ..android.system_scanner import AndroidSystemScanner

    return AndroidSystemScanner(
        reader,
        max_apks=config.android_max_apks,
        max_libs=config.android_max_libs,
        max_kernel_modules=config.android_max_kernel_modules,
        max_frameworks=config.android_max_frameworks,
        max_total_files=config.android_max_total_files,
        max_walk_depth=config.android_max_walk_depth,
        source_manifest=source_manifest,
        image_sha256=image_sha256,
        database_paths={
            "blintdb": config.blintdb_path,
            "nsrl": config.nsrl_db_path,
        },
        verify_database_integrity=config.verify_database_integrity,
    )


def _print_android_coverage(result) -> None:
    coverage = getattr(result, "coverage", None) or {}
    if not coverage:
        return
    line = (
        f"    Coverage: {coverage.get('files_seen', 0)} files, "
        f"{coverage.get('files_indexed', 0)} indexed, "
        f"{coverage.get('apk_files_scanned', 0)} APKs, "
        f"{coverage.get('lib_files_scanned', 0)} libs, "
        f"{coverage.get('bin_files_scanned', 0)} executables, "
        f"{coverage.get('ko_files_scanned', 0)} kernel modules"
    )
    if coverage.get("limit_reached"):
        line += f" [limits reached: {', '.join(coverage.get('limits_reached', []))}]"
    console.print(line)


def _scan_embedded_ext4(
    embedded_data: bytes,
    label: str,
    config: AnalysisConfig,
    source_manifest: dict | None,
    image_sha256: str,
    context: AnalysisContext,
) -> list:
    from ..android.ext4_reader import Ext4Reader

    reader = Ext4Reader(embedded_data)
    if not reader.is_valid():
        return []
    try:
        scanner = _new_android_scanner(
            reader, config, source_manifest, image_sha256
        )
        result = scanner.scan()
        _store_android_build_info(context, result)
        _print_android_coverage(result)
        if result.components:
            console.print(
                f"    Found {len(result.components)} components in {label}"
            )
        return result.components
    except Exception:  # noqa: BLE001 - continue with legacy section fallback
        return []


def _run_android_system_scan(data: bytes, unpack_result, config: AnalysisConfig, context: AnalysisContext) -> list:
    """Run Android-specific filesystem scanning when an Android system image is detected."""
    import hashlib
    import struct
    from ..android.sparse import SparseImageParser
    from ..android.ext4_reader import Ext4Reader
    from ..android.erofs_reader import ErofsReader
    from ..android.yaffs2_reader import is_yaffs2_image, Yaffs2Reader
    _validate_external_databases(config)
    source_manifest = None
    if config.android_source_manifest:
        import json
        source_manifest = json.loads(Path(config.android_source_manifest).read_text())
    image_sha256 = hashlib.sha256(data).hexdigest()

    raw_data = data

    # Convert sparse to raw if needed
    if len(data) >= 4 and struct.unpack_from('<I', data, 0)[0] == 0xED26FF3A:
        console.print("    Converting sparse image to raw...")
        sparse_parser = SparseImageParser()
        raw_size = sparse_parser.get_raw_size(data)
        if 0 < raw_size < 2 * 1024 * 1024 * 1024:
            converted = sparse_parser.to_raw(data)
            if converted:
                raw_data = converted
                console.print(f"    Sparse -> raw: {len(raw_data):,} bytes")

    # Try ext4 filesystem scan at offset 0
    if len(raw_data) > 0x43A and raw_data[0x438:0x43A] == b'\x53\xEF':
        console.print("    Attempting ext4 filesystem scan...")
        reader = Ext4Reader(raw_data)
        if reader.is_valid():
            try:
                scanner = _new_android_scanner(reader, config, source_manifest, image_sha256)
                result = scanner.scan()
                _store_android_build_info(context, result)
                _print_android_coverage(result)
                if result.components:
                    console.print(f"    ext4 scan: {result.apk_count} APKs, {result.lib_count} libs, {result.apex_count} APEX modules")
                    return result.components
                else:
                    console.print("    ext4 reader valid but no files found")
            except Exception as e:
                console.print(f"    ext4 scan failed: {e}")

    # Try EROFS filesystem scan at offset 0
    if len(raw_data) > 0x404 and struct.unpack_from('<I', raw_data, 0x400)[0] == 0xE0F5E1E2:
        console.print("    Attempting EROFS filesystem scan...")
        reader = ErofsReader(raw_data)
        if reader.is_valid():
            try:
                scanner = _new_android_scanner(reader, config, source_manifest, image_sha256)
                result = scanner.scan()
                _store_android_build_info(context, result)
                _print_android_coverage(result)
                if result.components:
                    console.print(f"    EROFS scan: {result.apk_count} APKs, {result.lib_count} libs")
                    return result.components
                else:
                    console.print("    EROFS reader valid but no files found")
            except Exception as e:
                console.print(f"    EROFS scan failed: {e}")

    # Try YAFFS2 raw dump
    if is_yaffs2_image(raw_data):
        console.print("    Attempting YAFFS2 filesystem scan...")
        reader = Yaffs2Reader(raw_data)
        if reader.is_valid():
            try:
                scanner = _new_android_scanner(reader, config, source_manifest, image_sha256)
                result = scanner.scan()
                _store_android_build_info(context, result)
                _print_android_coverage(result)
                if result.components:
                    console.print(f"    YAFFS2 scan: {result.apk_count} APKs, {result.lib_count} libs")
                    return result.components
                else:
                    console.print("    YAFFS2 reader valid but no files found")
            except Exception as e:
                console.print(f"    YAFFS2 scan failed: {e}")

    # Try embedded ext4 ranges recorded by the unpacker. Slice only one
    # candidate at a time so raw images are never duplicated in full.
    components = []
    for index, embedded in enumerate(
        unpack_result.metadata.get("embedded_filesystems", [])
    ):
        if not isinstance(embedded, dict) or embedded.get("type") != "ext4":
            continue
        offset = int(embedded.get("offset", 0))
        size = int(embedded.get("size", 0))
        if offset < 0 or size <= 0 or offset + size > len(raw_data):
            continue
        embedded_name = f"embedded_ext4_{index}_{offset:#x}"
        console.print(f"    Trying embedded ext4: {embedded_name}...")
        embedded_data = raw_data[offset : offset + size]
        components.extend(
            _scan_embedded_ext4(
                embedded_data,
                embedded_name,
                config,
                source_manifest,
                image_sha256,
                context,
            )
        )
        del embedded_data

    # Legacy unpacker sections remain supported for super-image partitions.
    for section in unpack_result.sections:
        if section.section_type == "filesystem" and len(section.data) > 0x43A:
            if section.data[0x438:0x43A] == b'\x53\xEF':
                console.print(f"    Trying embedded ext4: {section.name}...")
                reader = Ext4Reader(section.data)
                if reader.is_valid():
                    try:
                        scanner = _new_android_scanner(
                            reader, config, source_manifest, image_sha256
                        )
                        result = scanner.scan()
                        _store_android_build_info(context, result)
                        _print_android_coverage(result)
                        if result.components:
                            console.print(f"    Found {len(result.components)} components in {section.name}")
                            components.extend(result.components)
                    except Exception:
                        pass

    if components:
        return components

    if not context.metadata.get("coverage"):
        context.metadata["coverage"] = {
            "files_seen": 0,
            "files_indexed": 0,
            "apk_files_scanned": 0,
            "lib_files_scanned": 0,
            "bin_files_scanned": 0,
            "ko_files_scanned": 0,
            "limit_reached": False,
            "limits_reached": [],
            "skipped_counts": {"filesystem_reader_unavailable": 1},
            "unsupported_filesystem": [
                {
                    "path": str(context.firmware_path),
                    "format": context.metadata.get("format", ""),
                    "supported": False,
                    "reason": "No supported Android filesystem reader matched this image",
                }
            ],
            "fallback_reason": "raw_binary_scan",
        }
    console.print("    Filesystem-level scan unavailable; raw binary scan will identify components")
    return []


def _create_external_database_enricher(config: AnalysisConfig):
    """Load and validate optional databases for a generic firmware scan."""
    if not config.blintdb_path and not config.nsrl_db_path:
        return None
    from ..databases import DatabaseEnricher

    try:
        return DatabaseEnricher.from_paths(
            blint_path=config.blintdb_path or None,
            nsrl_path=config.nsrl_db_path or None,
            verify_hash=config.verify_database_integrity,
        )
    except Exception as exc:  # noqa: BLE001 - convert file-specific failure to CLI error
        raise RuntimeError(
            "External database validation failed: "
            f"{type(exc).__name__}: {exc}"
        ) from exc


@contextmanager
def _external_database_enricher(config: AnalysisConfig):
    enricher = _create_external_database_enricher(config)
    try:
        yield enricher
    finally:
        if enricher is not None:
            enricher.close()


def _validate_external_databases(config: AnalysisConfig) -> None:
    """Fail closed before a long Android scan when an optional database is invalid."""
    enricher = _create_external_database_enricher(config)
    if enricher is not None:
        enricher.close()


def _store_android_build_info(context: AnalysisContext, result) -> None:
    """Store Android build info in context metadata."""
    context.warnings.extend(w for w in result.warnings if w not in context.warnings)
    coverage = getattr(result, "coverage", None) or {}
    if coverage:
        context.metadata["coverage"] = dict(coverage)
        unsupported = coverage.get("unsupported_filesystem")
        if unsupported:
            context.metadata["unsupported_filesystem"] = unsupported
    binfo = result.build_info
    all_props = binfo.all_properties or {}

    chip_model = ""
    if context.firmware_path and "sun8iw6p1" in context.firmware_path.name.lower():
        chip_model = "sun8iw6p1"
    elif context.metadata.get("machine"):
        chip_model = str(context.metadata.get("machine"))

    if not chip_model:
        chip_model = (
            all_props.get("ro.board.platform")
            or all_props.get("ro.hardware")
            or all_props.get("ro.product.cpu.abi")
            or all_props.get("ro.product.board")
            or binfo.platform
            or binfo.hardware
            or binfo.board
            or binfo.abi
            or "x86_64"
        )
    build_date = (
        all_props.get("ro.build.date")
        or all_props.get("ro.system.build.date")
        or all_props.get("ro.build.date.utc")
        or ""
    )
    build_id = (
        binfo.build_id
        or all_props.get("ro.build.id")
        or all_props.get("ro.system.build.id")
        or all_props.get("ro.build.display.id")
        or ""
    )
    target_product = (
        all_props.get("ro.build.product")
        or all_props.get("ro.product.device")
        or all_props.get("ro.product.system.device")
        or all_props.get("ro.product.system.name")
        or binfo.device
        or binfo.model
        or ""
    )

    context.metadata["android_build_info"] = {
        "version": binfo.android_version,
        "security_patch": binfo.security_patch,
        "manufacturer": binfo.manufacturer,
        "model": binfo.model,
        "build_fingerprint": binfo.build_fingerprint,
        "build_id": build_id,
        "build_date": build_date,
        "chip_model": chip_model,
        "target_product": target_product,
        "all_properties": all_props,
        "database_stats": result.database_stats,
        "analysis_stats": result.analysis_stats,
        "coverage": coverage,
        "rules": context.metadata.get("rules", {}),
    }
    if result.database_stats:
        context.metadata["database_stats"] = result.database_stats
        context.metadata["database_provenance"] = result.database_stats.get(
            "database_provenance", {}
        )
    if result.analysis_stats:
        context.metadata["analysis_stats"] = result.analysis_stats
    if result.provenance_stats:
        context.metadata["provenance_stats"] = result.provenance_stats

    if context.arch_info is None:
        from ..arch.models import ArchInfo, CPUFamily, Endianness, FileType
        abi = (all_props.get("ro.product.cpu.abi") or binfo.abi or "").lower()
        if "arm64" in abi or "aarch64" in abi:
            context.arch_info = ArchInfo(
                cpu_family=CPUFamily.ARM,
                endianness=Endianness.LITTLE,
                file_type=FileType.ELF,
                word_size=64,
                specific_model="aarch64",
                confidence=0.95,
            )
        elif "arm" in abi:
            context.arch_info = ArchInfo(
                cpu_family=CPUFamily.ARM_CORTEX_A,
                endianness=Endianness.LITTLE,
                file_type=FileType.ELF,
                word_size=32,
                specific_model=abi,
                confidence=0.95,
            )
        elif "x86_64" in abi:
            context.arch_info = ArchInfo(
                cpu_family=CPUFamily.UNKNOWN,
                endianness=Endianness.LITTLE,
                file_type=FileType.ELF,
                word_size=64,
                specific_model="x86_64",
                confidence=0.95,
            )
        elif "x86" in abi:
            context.arch_info = ArchInfo(
                cpu_family=CPUFamily.UNKNOWN,
                endianness=Endianness.LITTLE,
                file_type=FileType.ELF,
                word_size=32,
                specific_model="x86",
                confidence=0.95,
            )


def _deduplicate_components(components: list) -> list:
    """Final deduplication and filtering pass."""
    def merge_evidence(existing, incoming):
        existing.versions.extend(v for v in incoming.versions if v not in existing.versions)
        existing.properties.extend(p for p in incoming.properties if p not in existing.properties)
        existing.licenses = sorted(set(existing.licenses) | set(incoming.licenses))
        if incoming.resolved_version and (
            not existing.resolved_version
            or "unknown" in existing.resolved_version
            or existing.resolved_version.startswith("detected")
        ):
            existing.resolved_version = incoming.resolved_version
        if incoming.purl and not existing.purl:
            existing.purl = incoming.purl
        if incoming.cpe and not existing.cpe:
            existing.cpe = incoming.cpe
        if incoming.vendor and not existing.vendor:
            existing.vendor = incoming.vendor

    def has_resolved_version(component) -> bool:
        version = component.resolved_version.lower()
        return bool(version and not version.startswith("detected") and "unknown" not in version)

    seen: dict[tuple, any] = {}
    for comp in components:
        key = (_component_dedup_key(comp.name), comp.resolved_version,
               comp.component_type, comp.vendor.lower())
        if key not in seen:
            seen[key] = comp
        else:
            merge_evidence(seen[key], comp)

    # Merge unresolved identity claims into a single resolved build/package claim.
    # Keep separate rows when multiple concrete versions are genuinely present.
    identity_rows: dict[tuple, list[tuple[tuple, any]]] = {}
    for key, comp in seen.items():
        identity = (key[0], key[2], key[3])
        identity_rows.setdefault(identity, []).append((key, comp))

    reduced = {}
    for rows in identity_rows.values():
        concrete = [(key, comp) for key, comp in rows if has_resolved_version(comp)]
        unresolved = [(key, comp) for key, comp in rows if not has_resolved_version(comp)]

        targets = {}
        for key, comp in concrete:
            targets[key] = comp

        if not targets:
            key, comp = rows[0]
            targets[key] = comp
            for _, incoming in rows[1:]:
                merge_evidence(comp, incoming)
            unresolved = []
        elif len(targets) == 1:
            target = next(iter(targets.values()))
            for _, comp in unresolved:
                merge_evidence(target, comp)
            unresolved = []
        else:
            target = max(
                targets.values(),
                key=lambda comp: max((v.confidence for v in comp.versions), default=0),
            )
            for _, comp in unresolved:
                merge_evidence(target, comp)
            unresolved = []

        reduced.update(targets)

    from ..sbom.version_semantics import normalize_component_resolution_state

    for comp in reduced.values():
        normalize_component_resolution_state(comp)

    # Filter out low-confidence components with no vendor and short names (likely false positives)
    filtered = {}
    for key, comp in reduced.items():
        max_conf = max((v.confidence for v in comp.versions), default=0)
        methods = {v.method.value for v in comp.versions}
        # Keep if: has vendor, or high confidence, or detected by multiple methods
        if comp.vendor or max_conf >= 0.4 or len(methods) >= 2:
            filtered[key] = comp

    return list(filtered.values())


# Map library variants to canonical component names
_COMPONENT_ALIASES = {
    "libcurl": "curl",
    "libssl": "openssl",
    "libcrypto": "openssl",
    "libuClibc": "uclibc",
    "uclibc": "uclibc",
    "udhcp": "busybox",
    "udhcpc": "busybox",
    "udhcpd": "busybox",
    "libz": "zlib",
    "libpng12": "libpng",
    "libpng16": "libpng",
}


def _component_dedup_key(name: str) -> str:
    """Normalize component name for deduplication."""
    key = name.lower().replace(" ", "").replace("-", "").replace("/", "")
    # Strip lib prefix for matching (but check aliases first)
    if key in _COMPONENT_ALIASES:
        return _COMPONENT_ALIASES[key]
    # Strip version suffix from .so names (e.g., "libuClibc-0.9.33.2" → "uclibc")
    if key.startswith("lib") and any(c.isdigit() for c in key):
        base = key.split(".")[0].split("0")[0].rstrip("-")
        if base in _COMPONENT_ALIASES:
            return _COMPONENT_ALIASES[base]
    return key


def _output_json_report(context: AnalysisContext, output: Optional[Path]):
    """Output full analysis as JSON (not SBOM format)."""
    import json

    database_stats = context.metadata.get("database_stats", {})
    report = {
        "firmware": {
            "path": str(context.firmware_path),
            "sha256": context.file_hash_sha256,
            "md5": context.file_hash_md5,
            "size": len(context.raw_data),
            "format": context.metadata.get("format", "unknown"),
        },
        "architecture": context.arch_info.model_dump() if context.arch_info else None,
        "rtos": {
            "name": context.detected_rtos,
            "confidence": context.rtos_confidence,
        },
        "database_stats": database_stats,
        "database_provenance": context.metadata.get("database_provenance")
        or database_stats.get("database_provenance", {}),
        "coverage": context.metadata.get("coverage", {}),
        "unsupported_filesystem": context.metadata.get("unsupported_filesystem", []),
        "analysis_stats": context.metadata.get("analysis_stats", {}),
        "family_provenance_stats": context.metadata.get("family_provenance_stats", {}),
        "provenance_stats": context.metadata.get("provenance_stats", {}),
        "license_stats": context.metadata.get("license_stats", {}),
        "rules": context.metadata.get("rules", {}),
        "components": [c.model_dump() for c in context.components],
        "warnings": context.warnings,
        "errors": [e.model_dump() for e in context.errors],
    }

    json_str = json.dumps(report, indent=2, default=str)
    if output:
        output.write_text(json_str)
        console.print(f"[green]Report written to {output}[/green]")
    else:
        console.print(json_str)


def _print_summary(context: AnalysisContext):
    """Print analysis summary table."""
    console.print()

    coverage = context.metadata.get("coverage") or {}
    if coverage:
        summary = (
            f"Coverage: {coverage.get('files_seen', 0)} files seen, "
            f"{coverage.get('files_indexed', 0)} indexed, "
            f"{coverage.get('apk_files_scanned', 0)} APKs, "
            f"{coverage.get('lib_files_scanned', 0)} libs, "
            f"{coverage.get('bin_files_scanned', 0)} executables, "
            f"{coverage.get('ko_files_scanned', 0)} kernel modules"
        )
        if coverage.get("limit_reached"):
            summary += f"; limits reached: {', '.join(coverage.get('limits_reached', []))}"
        console.print(Panel(summary, title="Coverage", style="cyan"))

    if context.components:
        table = Table(title="Detected Components")
        table.add_column("Component", style="cyan")
        table.add_column("Version", style="green")
        table.add_column("Type", style="blue")
        table.add_column("Vendor", style="magenta")
        table.add_column("Methods", style="yellow")

        for comp in context.components:
            methods = ", ".join(sorted(set(v.method.value for v in comp.versions)))
            table.add_row(
                comp.name,
                comp.resolved_version,
                comp.component_type,
                comp.vendor,
                methods,
            )

        console.print(table)

    if context.warnings:
        console.print(Panel("\n".join(context.warnings[:5]), title="Warnings", style="yellow"))

    if context.errors:
        for err in context.errors:
            console.print(f"[red]Error in {err.stage}: {err.message}[/red]")


def main():
    app()
