"""
NEMESIS-CLI Module Catalog
============================
Registers the existing `modules/*.py` entrypoints with `core.plugins`.

This is kept as a separate, single import site (rather than scattering
`@register_module` decorators across every module file) so registration
can't accidentally run as a side effect of importing a module for an
unrelated reason, and so the full list of "what NEMESIS-CLI can do" is
readable in one place. Call `ensure_registered()` once at startup
(nemesis.py and gui/server.py both do this) before reading `core.plugins.registry`.
"""

from __future__ import annotations

from typing import Any

from core.plugins import PluginCategory, PluginSpec, registry

_REGISTERED = False


def ensure_registered() -> None:
    """Idempotently register all built-in modules. Safe to call repeatedly."""
    global _REGISTERED
    if _REGISTERED:
        return

    from core.scanner import ReconEngine
    from modules.dirbrute import run_dirbrute
    from modules.netmap import run_discovery
    from modules.nuclei import full_vuln_scan
    from modules.spider import run_spider
    from modules.techdetect import detect_technologies
    from modules.vuln_scan import scan_web_vulnerabilities
    from utils.config import load_config

    async def _run_scout(target: str, **kwargs: Any) -> dict[str, Any]:
        """Registry entrypoint for `scout`.

        Previously this was wired to `detect_technologies` as a "closest
        1:1" stand-in (see git history / IMPROVEMENTS.md), which is a
        tech-fingerprinting call, not the port-scanning/recon engine the
        `scout` command and README both describe. Build a real
        `ReconEngine` against the loaded config so the registry entry
        actually matches what `nemesis.py scout` does.
        """
        config = kwargs.pop("config", None) or load_config()
        engine = ReconEngine(config)
        result = await engine.run_recon(target, **kwargs)
        return result.model_dump()

    specs = [
        PluginSpec(
            name="scout",
            category=PluginCategory.RECON,
            description="High-speed async reconnaissance & port scanning",
            entrypoint=_run_scout,
        ),
        PluginSpec(
            name="spider",
            category=PluginCategory.ENUMERATION,
            description="Web crawler with JS parsing",
            entrypoint=run_spider,
        ),
        PluginSpec(
            name="dirbrute",
            category=PluginCategory.ENUMERATION,
            description="Directory/file brute-forcing via ffuf/gobuster",
            entrypoint=run_dirbrute,
            requires_tools=("ffuf", "gobuster"),
        ),
        PluginSpec(
            name="vuln",
            category=PluginCategory.VULN_SCAN,
            description="Passive web vulnerability checks (headers, common misconfig)",
            entrypoint=scan_web_vulnerabilities,
        ),
        PluginSpec(
            name="nuclei",
            category=PluginCategory.VULN_SCAN,
            description="CVE/template scanning via Nuclei",
            entrypoint=full_vuln_scan,
            requires_tools=("nuclei",),
        ),
        PluginSpec(
            name="tech",
            category=PluginCategory.RECON,
            description="Technology stack detection/fingerprinting",
            entrypoint=detect_technologies,
        ),
        PluginSpec(
            name="netmap",
            category=PluginCategory.RECON,
            description="Local network discovery & mapping",
            entrypoint=run_discovery,
        ),
    ]

    for spec in specs:
        if spec.name not in registry:
            registry.register(spec)

    _REGISTERED = True


def reset_for_tests() -> None:
    """Test-only helper: clear registration state so tests can re-register cleanly."""
    global _REGISTERED
    registry.clear()
    _REGISTERED = False
