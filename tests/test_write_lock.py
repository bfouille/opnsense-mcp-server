"""Tests for the time-limited write unlock (write_lock.py) and its use by the API guard."""

from __future__ import annotations

import dataclasses
import os
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest

from opnsense_mcp import write_lock
from opnsense_mcp.api_client import OPNsenseAPI, WriteDisabledError
from opnsense_mcp.config import load_config
from opnsense_mcp.server import main
from opnsense_mcp.tools.system import opn_mcp_info

NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def unlock_file(tmp_path, monkeypatch):
    path = tmp_path / "sub" / "write-unlock"
    monkeypatch.setenv("OPNSENSE_WRITE_UNLOCK_FILE", str(path))
    return path


class TestParseDuration:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("30m", timedelta(minutes=30)),
            ("2h", timedelta(hours=2)),
            ("90s", timedelta(seconds=90)),
            ("45", timedelta(minutes=45)),
            (" 10M ", timedelta(minutes=10)),
            ("8h", timedelta(hours=8)),
        ],
    )
    def test_valid(self, text, expected):
        assert write_lock.parse_duration(text) == expected

    @pytest.mark.parametrize("text", ["", "abc", "10d", "-5m", "1.5h", "5 m 3", "30m; rm -rf /"])
    def test_invalid_format(self, text):
        with pytest.raises(ValueError, match="Invalid duration"):
            write_lock.parse_duration(text)

    def test_zero_rejected(self):
        with pytest.raises(ValueError, match="greater than zero"):
            write_lock.parse_duration("0m")

    def test_over_max_rejected(self):
        with pytest.raises(ValueError, match="maximum"):
            write_lock.parse_duration("481m")


class TestUnlockFile:
    def test_default_path(self, monkeypatch):
        monkeypatch.delenv("OPNSENSE_WRITE_UNLOCK_FILE", raising=False)
        assert write_lock.unlock_file_path().parts[-3:] == (".config", "opnsense-mcp", "write-unlock")

    def test_env_override(self, unlock_file):
        assert write_lock.unlock_file_path() == unlock_file

    def test_missing_file_is_locked(self, unlock_file):
        assert write_lock.unlocked_until(unlock_file, NOW) is None

    def test_unlock_then_read(self, unlock_file):
        expiry = write_lock.write_unlock(unlock_file, timedelta(minutes=30), NOW)
        assert expiry == NOW + timedelta(minutes=30)
        assert write_lock.unlocked_until(unlock_file, NOW) == expiry
        assert not unlock_file.with_name("write-unlock.tmp").exists()

    def test_expired_is_locked(self, unlock_file):
        write_lock.write_unlock(unlock_file, timedelta(minutes=5), NOW)
        assert write_lock.unlocked_until(unlock_file, NOW + timedelta(minutes=5)) is None
        assert write_lock.unlocked_until(unlock_file, NOW + timedelta(minutes=4, seconds=59)) is not None

    @pytest.mark.parametrize("content", ["", "garbage", "2026-12-08T13:00:00", "true"])
    def test_malformed_or_naive_is_locked(self, unlock_file, content):
        unlock_file.parent.mkdir(parents=True)
        unlock_file.write_text(content, encoding="utf-8")
        assert write_lock.unlocked_until(unlock_file, NOW) is None

    @pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
    def test_owner_only_permissions(self, unlock_file):
        write_lock.write_unlock(unlock_file, timedelta(minutes=1), NOW)
        assert unlock_file.stat().st_mode & 0o777 == 0o600

    def test_clear(self, unlock_file):
        assert write_lock.clear_unlock(unlock_file) is False
        write_lock.write_unlock(unlock_file, timedelta(minutes=1), NOW)
        assert write_lock.clear_unlock(unlock_file) is True
        assert write_lock.unlocked_until(unlock_file, NOW) is None


class TestCli:
    def test_unlock_default_duration(self, unlock_file, capsys):
        assert write_lock.cli(["unlock"]) == 0
        expiry = write_lock.read_unlock_expiry(unlock_file)
        assert expiry is not None
        left = expiry - datetime.now(UTC)
        assert timedelta(minutes=29) < left <= timedelta(minutes=30)
        assert "UNLOCKED for 30m" in capsys.readouterr().out

    def test_unlock_blank_argument_uses_default(self, unlock_file):
        # `/opnsense:unlock` with no argument passes an empty $ARGUMENTS.
        assert write_lock.cli(["unlock", ""]) == 0
        assert write_lock.read_unlock_expiry(unlock_file) is not None

    def test_unlock_with_duration(self, unlock_file, capsys):
        assert write_lock.cli(["unlock", "2h"]) == 0
        assert "UNLOCKED for 2h" in capsys.readouterr().out

    def test_unlock_invalid_leaves_locked(self, unlock_file, capsys):
        assert write_lock.cli(["unlock", "9h"]) == 2
        assert not unlock_file.exists()
        assert "Not unlocked" in capsys.readouterr().err

    def test_lock(self, unlock_file, capsys):
        write_lock.cli(["unlock", "5m"])
        assert write_lock.cli(["lock"]) == 0
        assert not unlock_file.exists()
        assert "LOCKED" in capsys.readouterr().out
        assert write_lock.cli(["lock"]) == 0
        assert "already locked" in capsys.readouterr().out

    def test_status(self, unlock_file, capsys):
        write_lock.cli(["write-status"])
        assert "LOCKED" in capsys.readouterr().out
        write_lock.cli(["unlock", "5m"])
        capsys.readouterr()
        write_lock.cli(["write-status"])
        assert "UNLOCKED until" in capsys.readouterr().out

    def test_unknown_command(self, unlock_file, capsys):
        assert write_lock.cli(["open-sesame"]) == 2
        assert "usage" in capsys.readouterr().err

    def test_entry_point_dispatches_to_cli(self, unlock_file):
        with patch("sys.argv", ["opnsense-mcp", "unlock", "1m"]), pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 0
        assert unlock_file.exists()


class TestConfig:
    def _load(self, **extra):
        env = {
            "OPNSENSE_URL": "https://10.0.0.1/api",
            "OPNSENSE_API_KEY": "k",
            "OPNSENSE_API_SECRET": "s",
            **extra,
        }
        with patch.dict("os.environ", env, clear=True):
            return load_config()

    def test_require_unlock_defaults_false(self):
        assert self._load().require_unlock is False

    def test_require_unlock_true(self, tmp_path):
        config = self._load(OPNSENSE_REQUIRE_UNLOCK="true", OPNSENSE_WRITE_UNLOCK_FILE=str(tmp_path / "x"))
        assert config.require_unlock is True

    def test_require_unlock_without_home_is_config_error(self):
        from opnsense_mcp.config import ConfigError

        with (
            patch("opnsense_mcp.config.unlock_file_path", side_effect=RuntimeError("no home")),
            pytest.raises(ConfigError, match="OPNSENSE_WRITE_UNLOCK_FILE"),
        ):
            self._load(OPNSENSE_REQUIRE_UNLOCK="true")

    def test_require_unlock_invalid(self):
        from opnsense_mcp.config import ConfigError

        with pytest.raises(ConfigError, match="OPNSENSE_REQUIRE_UNLOCK"):
            self._load(OPNSENSE_REQUIRE_UNLOCK="maybe")

    def test_unlock_file_from_env(self, tmp_path):
        target = tmp_path / "x"
        config = self._load(OPNSENSE_REQUIRE_UNLOCK="true", OPNSENSE_WRITE_UNLOCK_FILE=str(target))
        assert config.unlock_file == target

    def test_unlock_file_unresolved_when_not_required(self, tmp_path):
        # No home directory lookup when the feature is off (upstream behaviour, minimal envs).
        assert self._load(OPNSENSE_WRITE_UNLOCK_FILE=str(tmp_path / "x")).unlock_file is None

    def test_required_without_file_is_locked(self, mock_config):
        config = dataclasses.replace(mock_config, allow_writes=True, require_unlock=True, unlock_file=None)
        with pytest.raises(WriteDisabledError):
            OPNsenseAPI(config).require_writes()


def _api(mock_config, unlock_file, *, allow_writes, require_unlock):
    config = dataclasses.replace(
        mock_config, allow_writes=allow_writes, require_unlock=require_unlock, unlock_file=unlock_file
    )
    return OPNsenseAPI(config)


class TestRequireWrites:
    def test_unlock_not_required_keeps_upstream_behaviour(self, mock_config, unlock_file):
        _api(mock_config, unlock_file, allow_writes=True, require_unlock=False).require_writes()

    def test_master_switch_off_wins_over_unlock(self, mock_config, unlock_file):
        write_lock.write_unlock(unlock_file, timedelta(minutes=5))
        api = _api(mock_config, unlock_file, allow_writes=False, require_unlock=True)
        with pytest.raises(WriteDisabledError, match="OPNSENSE_ALLOW_WRITES"):
            api.require_writes()
        assert api.writes_enabled() is False

    def test_locked_refuses_and_says_user_only(self, mock_config, unlock_file):
        api = _api(mock_config, unlock_file, allow_writes=True, require_unlock=True)
        with pytest.raises(WriteDisabledError, match="Only the user can unlock") as exc:
            api.require_writes()
        assert "do not try to unlock" in str(exc.value)
        assert api.writes_enabled() is False

    def test_unlocked_allows(self, mock_config, unlock_file):
        write_lock.write_unlock(unlock_file, timedelta(minutes=5))
        api = _api(mock_config, unlock_file, allow_writes=True, require_unlock=True)
        api.require_writes()
        assert api.writes_enabled() is True

    def test_lock_takes_effect_without_restart(self, mock_config, unlock_file):
        api = _api(mock_config, unlock_file, allow_writes=True, require_unlock=True)
        write_lock.write_unlock(unlock_file, timedelta(minutes=5))
        api.require_writes()
        write_lock.clear_unlock(unlock_file)
        with pytest.raises(WriteDisabledError):
            api.require_writes()

    def test_expired_unlock_refuses(self, mock_config, unlock_file):
        write_lock.write_unlock(unlock_file, timedelta(minutes=5), datetime.now(UTC) - timedelta(hours=1))
        api = _api(mock_config, unlock_file, allow_writes=True, require_unlock=True)
        with pytest.raises(WriteDisabledError, match="locked"):
            api.require_writes()


class TestMcpInfo:
    def _set(self, mock_api, unlock_file, *, allow_writes, require_unlock):
        mock_api._config = dataclasses.replace(
            mock_api._config, allow_writes=allow_writes, require_unlock=require_unlock, unlock_file=unlock_file
        )

    async def test_no_unlock_keys_without_require_unlock(self, mock_api, mock_ctx, unlock_file):
        self._set(mock_api, unlock_file, allow_writes=True, require_unlock=False)
        result = await opn_mcp_info(mock_ctx)
        assert result["write_mode"] is True
        assert "write_unlock_required" not in result

    async def test_locked(self, mock_api, mock_ctx, unlock_file):
        self._set(mock_api, unlock_file, allow_writes=True, require_unlock=True)
        result = await opn_mcp_info(mock_ctx)
        assert result["write_mode"] is False
        assert result["write_unlock_required"] is True
        assert result["write_unlocked_until"] is None

    async def test_unlocked(self, mock_api, mock_ctx, unlock_file):
        expiry = write_lock.write_unlock(unlock_file, timedelta(minutes=5))
        self._set(mock_api, unlock_file, allow_writes=True, require_unlock=True)
        result = await opn_mcp_info(mock_ctx)
        assert result["write_mode"] is True
        assert result["write_unlocked_until"] == expiry.isoformat(timespec="seconds")

    async def test_master_off_reports_locked_even_if_file_present(self, mock_api, mock_ctx, unlock_file):
        write_lock.write_unlock(unlock_file, timedelta(minutes=5))
        self._set(mock_api, unlock_file, allow_writes=False, require_unlock=True)
        result = await opn_mcp_info(mock_ctx)
        assert result["write_mode"] is False
        assert result["write_unlocked_until"] is None
