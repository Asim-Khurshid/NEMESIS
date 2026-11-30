"""Tests for utils/wordlists.py (wordlist discovery and lookup)."""

from pathlib import Path

import pytest

from utils.wordlists import (
    check_wordlist_exists,
    find_seclists_path,
    get_file_size_human,
    get_wordlist_path,
    get_wordlist_size,
    search_wordlists,
)


def test_check_wordlist_exists_true_for_real_file(tmp_path):
    f = tmp_path / "list.txt"
    f.write_text("a\nb\nc\n")
    assert check_wordlist_exists(str(f)) is True


def test_check_wordlist_exists_false_for_missing_file():
    assert check_wordlist_exists("/definitely/not/a/real/path.txt") is False


def test_get_wordlist_size_counts_lines(tmp_path):
    f = tmp_path / "list.txt"
    f.write_text("a\nb\nc\n")
    assert get_wordlist_size(str(f)) == 3


def test_get_wordlist_size_returns_none_for_missing_file():
    assert get_wordlist_size("/definitely/not/a/real/path.txt") is None


def test_find_seclists_path_returns_none_when_no_known_location_exists(monkeypatch):
    monkeypatch.setattr(Path, "exists", lambda self: False)
    assert find_seclists_path() is None


def test_find_seclists_path_returns_first_existing_location(monkeypatch):
    monkeypatch.setattr(Path, "exists", lambda self: self.as_posix() == "/usr/share/seclists")
    assert find_seclists_path() == "/usr/share/seclists"


@pytest.mark.parametrize(
    "size,expected_prefix",
    [(500, "500.0B"), (2048, "2.0KB"), (5 * 1024 * 1024, "5.0MB")],
)
def test_get_file_size_human_formats_units(size, expected_prefix):
    assert get_file_size_human(size) == expected_prefix


def test_get_wordlist_path_resolves_direct_path(tmp_path):
    f = tmp_path / "custom.txt"
    f.write_text("word\n")
    assert get_wordlist_path(str(f)) == str(f)


def test_get_wordlist_path_returns_none_when_nothing_matches():
    assert get_wordlist_path("totally-made-up-wordlist-name-xyz") is None


def test_search_wordlists_only_returns_existing_files():
    # None of the catalog's default (system) paths exist in this sandbox,
    # so a broad query should come back empty rather than listing missing
    # files as if they were usable.
    results = search_wordlists("xss")
    assert all(check_wordlist_exists(wl.path) for wl in results)
