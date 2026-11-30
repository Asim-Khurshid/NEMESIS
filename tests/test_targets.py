"""Tests for bulk target parsing — CIDR/range expansion, type detection,
file loading, and parse_targets dedup logic."""

import pytest

from modules.targets import (
    TargetEntry,
    detect_target_type,
    load_targets_from_file,
    parse_cidr,
    parse_range,
    parse_targets,
)


def test_large_cidr_is_capped_at_65536_hosts():
    hosts = parse_cidr("10.0.0.0/8")

    assert len(hosts) == 65536
    assert hosts[0] == "10.0.0.1"
    assert hosts[-1] == "10.1.0.0"


class TestParseCidr:
    def test_small_cidr_expands_to_hosts(self):
        assert parse_cidr("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]

    def test_invalid_cidr_returns_empty_list(self):
        assert parse_cidr("not-a-cidr") == []


class TestParseRange:
    def test_last_octet_range(self):
        assert parse_range("192.168.1.1-3") == [
            "192.168.1.1",
            "192.168.1.2",
            "192.168.1.3",
        ]

    def test_full_ip_range(self):
        assert parse_range("192.168.1.1-192.168.1.3") == [
            "192.168.1.1",
            "192.168.1.2",
            "192.168.1.3",
        ]

    def test_reversed_range_returns_empty(self):
        assert parse_range("192.168.1.50-1") == []

    def test_octet_out_of_bounds_returns_empty(self):
        assert parse_range("192.168.1.1-300") == []

    def test_malformed_range_returns_empty(self):
        assert parse_range("not-a-range-at-all-really") == []

    def test_no_dash_returns_empty(self):
        assert parse_range("192.168.1.1") == []


class TestDetectTargetType:
    @pytest.mark.parametrize(
        "value,expected",
        [
            ("https://example.com", "url"),
            ("http://example.com", "url"),
            ("192.168.1.0/24", "cidr"),
            ("192.168.1.1-50", "range"),
            ("192.168.1.1", "ip"),
            ("::1", "ip"),
            ("example.com", "domain"),
            ("sub.example.co.uk", "domain"),
            ("!!!not valid!!!", "unknown"),
        ],
    )
    def test_detect(self, value, expected):
        assert detect_target_type(value) == expected

    def test_strips_whitespace(self):
        assert detect_target_type("  example.com  ") == "domain"


class TestLoadTargetsFromFile:
    def test_missing_file_returns_empty_list(self):
        assert load_targets_from_file("/nonexistent/path/targets.txt") == []

    def test_loads_mixed_targets(self, tmp_path):
        f = tmp_path / "targets.txt"
        f.write_text(
            "# comment line\n"
            "\n"
            "example.com\n"
            "192.168.1.1\n"
            "192.168.1.0/30\n"
            "10.0.0.1  # inline comment\n"
        )
        targets = load_targets_from_file(str(f))
        values = [t.value for t in targets]
        assert "example.com" in values
        assert "192.168.1.1" in values
        assert "10.0.0.1" in values

    def test_skips_unknown_lines(self, tmp_path):
        f = tmp_path / "targets.txt"
        f.write_text("!!!garbage!!!\nexample.com\n")
        targets = load_targets_from_file(str(f))
        assert len(targets) == 1
        assert targets[0].value == "example.com"

    def test_all_entries_are_target_entry(self, tmp_path):
        f = tmp_path / "targets.txt"
        f.write_text("example.com\n")
        targets = load_targets_from_file(str(f))
        assert all(isinstance(t, TargetEntry) for t in targets)


class TestParseTargets:
    def test_parses_cli_targets(self):
        result = parse_targets(targets=["example.com", "192.168.1.1"])
        values = {t.value for t in result}
        assert values == {"example.com", "192.168.1.1"}

    def test_expands_cidr_from_cli(self):
        result = parse_targets(targets=["192.168.1.0/30"])
        values = {t.value for t in result}
        assert values == {"192.168.1.1", "192.168.1.2"}
        assert all(t.target_type == "ip" for t in result)

    def test_deduplicates_across_sources(self, tmp_path):
        f = tmp_path / "targets.txt"
        f.write_text("example.com\n")
        result = parse_targets(targets=["example.com"], target_file=str(f))
        values = [t.value for t in result]
        assert values.count("example.com") == 1

    def test_no_sources_returns_empty_list(self):
        assert parse_targets() == []

    def test_unknown_cli_target_is_skipped(self):
        result = parse_targets(targets=["!!!not valid!!!", "example.com"])
        values = {t.value for t in result}
        assert values == {"example.com"}
