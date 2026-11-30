"""Tests for core.plugins and core.module_catalog."""

import pytest

from core.exceptions import PluginError
from core.plugins import PluginCategory, PluginRegistry, register_module


async def _dummy_entrypoint(**kwargs):
    return {"ok": True}


def test_register_and_get():
    reg = PluginRegistry()
    reg.register(
        __import__("core.plugins", fromlist=["PluginSpec"]).PluginSpec(
            name="demo",
            category=PluginCategory.UTILITY,
            description="demo module",
            entrypoint=_dummy_entrypoint,
        )
    )
    spec = reg.get("demo")
    assert spec.name == "demo"
    assert spec.category == PluginCategory.UTILITY


def test_duplicate_registration_raises():
    reg = PluginRegistry()
    from core.plugins import PluginSpec

    spec = PluginSpec(name="demo", category=PluginCategory.UTILITY, description="d", entrypoint=_dummy_entrypoint)
    reg.register(spec)
    with pytest.raises(PluginError):
        reg.register(spec)

    reg.register(spec, overwrite=True)  # should not raise


def test_get_missing_raises_plugin_error():
    reg = PluginRegistry()
    with pytest.raises(PluginError):
        reg.get("nonexistent")


def test_list_filters_by_category():
    reg = PluginRegistry()
    from core.plugins import PluginSpec

    reg.register(PluginSpec(name="a", category=PluginCategory.RECON, description="", entrypoint=_dummy_entrypoint))
    reg.register(PluginSpec(name="b", category=PluginCategory.VULN_SCAN, description="", entrypoint=_dummy_entrypoint))

    recon_only = reg.list(PluginCategory.RECON)
    assert [s.name for s in recon_only] == ["a"]
    assert len(reg.list()) == 2


def test_register_module_decorator_adds_to_global_registry():
    from core.plugins import registry as global_registry

    before = len(global_registry)

    @register_module(name="__test_decorator_module__", category=PluginCategory.UTILITY, description="temp")
    async def temp_module(**kwargs):
        return None

    assert len(global_registry) == before + 1
    assert "__test_decorator_module__" in global_registry
    global_registry.unregister("__test_decorator_module__")


def test_module_catalog_registers_builtin_modules():
    from core.module_catalog import ensure_registered, reset_for_tests
    from core.plugins import registry as global_registry

    reset_for_tests()
    ensure_registered()
    names = global_registry.names()
    for expected in ("scout", "dirbrute", "vuln", "nuclei", "tech", "netmap", "spider"):
        assert expected in names

    # Idempotent: calling twice shouldn't raise PluginError for duplicates.
    ensure_registered()


def test_scout_entrypoint_is_not_detect_technologies():
    """Regression test: `scout` used to be registered with
    `modules.techdetect.detect_technologies` as a "closest 1:1" stand-in,
    which is a tech-fingerprinting call, not the recon/port-scan engine
    the `scout` CLI command actually runs. It must now be its own
    dedicated wrapper around `core.scanner.ReconEngine`.
    """
    from core.module_catalog import ensure_registered, reset_for_tests
    from core.plugins import registry as global_registry
    from modules.techdetect import detect_technologies

    reset_for_tests()
    ensure_registered()

    scout_spec = global_registry.get("scout")
    tech_spec = global_registry.get("tech")

    assert scout_spec.entrypoint is not detect_technologies
    assert scout_spec.entrypoint.__name__ == "_run_scout"
    # `tech` legitimately still uses detect_technologies - only scout's
    # mis-wiring was the bug.
    assert tech_spec.entrypoint is detect_technologies
