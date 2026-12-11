"""Проверки создания хранилища и работы с записями."""

import tempfile
from pathlib import Path

import pytest

from storage import Vault


def test_create_and_open():
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "vault.json"
        vault = Vault()
        vault.create_vault(path, "master password")
        vault.add_record("example.org", "alice", "secret")

        assert b"secret" not in path.read_bytes()
        vault.close_vault()
        vault.open_vault(path, "master password")
        assert vault.get_all_records()[0]["password"] == "secret"

        with pytest.raises(ValueError):
            Vault().open_vault(path, "wrong password")
        with pytest.raises(FileExistsError):
            Vault().create_vault(path, "another password")


def test_records():
    with tempfile.TemporaryDirectory() as folder:
        vault = Vault()
        vault.create_vault(Path(folder) / "vault.json", "master password")

        vault.add_record("Example.org", "alice", "old")
        with pytest.raises(ValueError):
            vault.add_record("", "alice", "old")
        assert vault.find_record("example.ORG")[0]["login"] == "alice"
        assert vault.find_record("missing") == []

        assert vault.update_record(0, password="new")["password"] == "new"
        with pytest.raises(ValueError):
            vault.update_record(0, site="")
        assert vault.delete_record(0)["login"] == "alice"
        assert vault.get_all_records() == []
        with pytest.raises(IndexError):
            vault.delete_record(0)
