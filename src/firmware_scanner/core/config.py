"""Configuration management."""

from pathlib import Path

from pydantic import BaseModel


class AnalysisConfig(BaseModel):
    radare2_path: str = "r2"
    ghidra_path: str = ""
    timeout: int = 300
    max_file_size: int = 512 * 1024 * 1024  # 512MB (CLI default can override)
    extractors: list[str] = []
    skip_extractors: list[str] = []
    rtos_hint: str = ""
    arch_hint: str = ""
    verbose: bool = False
    output_format: str = "cyclonedx"
    output_path: Path | None = None

    # Android system image settings
    android_max_apks: int = 200
    android_max_libs: int = 300
    android_max_total_files: int = 2000
    android_max_kernel_modules: int = 1000
    android_max_frameworks: int = 1000
    android_max_walk_depth: int = 64
    android_max_single_file: int = 64 * 1024 * 1024  # 64MB for large APKs
    android_external_tools_dir: str = ""
    android_source_manifest: str = ""
    blintdb_path: str = ""
    nsrl_db_path: str = ""
    verify_database_integrity: bool = True
