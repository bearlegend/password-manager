from pathlib import Path

import pytest

import main
import storage


@pytest.fixture
def cli_vault(tmp_path):
    storage.lock_vault()
    vault_path = tmp_path / "cli_vault.json"
    storage.set_vault_path(vault_path)
    storage.initialize_vault("cli_master_pass_1")
    yield vault_path
    storage.lock_vault()
    storage.set_vault_path("vault.json")


def test_parse_arguments():
    args = main.parse_arguments(["--vault", "data/custom.json"])
    assert args.vault == "data/custom.json"
    assert main.parse_arguments([]).vault is None
    with pytest.raises(SystemExit):
        main.parse_arguments(["--unknown-flag"])


def test_choose_vault_path(monkeypatch):
    assert main.choose_vault_path("data/custom.json") == "data/custom.json"
    assert main.choose_vault_path("") == ""
    monkeypatch.setattr("builtins.input", lambda _: "custom/vault.json")
    assert main.choose_vault_path() == "custom/vault.json"
    monkeypatch.setattr("builtins.input", lambda _: "  ")
    assert main.choose_vault_path() == "vault.json"


def test_show_menu(capsys):
    main.show_menu()
    output = capsys.readouterr().out
    assert "Менеджер паролей" in output
    assert "0. Заблокировать и выйти" in output


def test_ask_number(monkeypatch, capsys):
    answers = iter(("abc", "0", "11", "7"))
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert main.ask_number("число: ", minimum=1, maximum=10) == 7
    output = capsys.readouterr().out
    assert "целое число" in output
    assert "не меньше 1" in output
    assert "не больше 10" in output


def test_ask_yes_no(monkeypatch, capsys):
    answers = iter(("возможно", "да", "нет"))
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert main.ask_yes_no("продолжить?") is True
    assert main.ask_yes_no("продолжить?") is False
    assert "Ответь" in capsys.readouterr().out


def test_create_vault_flow(tmp_path, monkeypatch, capsys):
    storage.lock_vault()
    vault_path = tmp_path / "nested" / "new_vault.json"
    storage.set_vault_path(vault_path)

    monkeypatch.setattr("builtins.input", lambda _: "н")
    assert main.open_or_create_vault(vault_path) is False
    assert not vault_path.parent.exists()

    monkeypatch.setattr("builtins.input", lambda _: "д")
    secrets_seq = iter(
        (
            "short",
            "new_master_key_42",
            "different_key_999",
            "new_master_key_42",
            "new_master_key_42",
        )
    )
    monkeypatch.setattr(main, "getpass", lambda _: next(secrets_seq))
    assert main.open_or_create_vault(vault_path) is True
    out = capsys.readouterr().out
    assert "не меньше 12" in out
    assert "не совпадают" in out
    assert "Хранилище создано" in out
    storage.lock_vault()
    storage.set_vault_path("vault.json")


def test_unlock_and_corrupt_vault(cli_vault, monkeypatch, capsys):
    storage.lock_vault()
    secrets_seq = iter(("wrong_master_key_0", "cli_master_pass_1"))
    monkeypatch.setattr(main, "getpass", lambda _: next(secrets_seq))
    assert main.open_or_create_vault(cli_vault) is True
    assert "Неверный пароль или файл изменён" in capsys.readouterr().out

    storage.lock_vault()
    cli_vault.write_text("{bad json", encoding="utf-8")
    monkeypatch.setattr(main, "getpass", lambda _: "cli_master_pass_1")
    assert main.open_or_create_vault(cli_vault) is False
    assert "Не удалось открыть" in capsys.readouterr().out


def test_menu_check(monkeypatch, capsys):
    monkeypatch.setattr(main, "getpass", lambda _: "qwerty")
    main.menu_check()
    weak_out = capsys.readouterr().out
    assert "слабый" in weak_out
    assert "-" in weak_out

    monkeypatch.setattr(main, "getpass", lambda _: "Misha_94!Pass")
    main.menu_check()
    strong_out = capsys.readouterr().out
    assert "сильный" in strong_out
    assert "Подсказок нет" in strong_out


def test_menu_generate(monkeypatch, capsys):
    answers = iter(("3", "1", "2", "16", "д", "д"))
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    main.menu_generate()
    out = capsys.readouterr().out
    assert "не больше 2" in out
    assert "не меньше 4" in out
    generated = out.strip().splitlines()[-1]
    assert len(generated) == 16

    answers = iter(("2", "3", "6", "", "д", "д"))
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    main.menu_generate()
    out = capsys.readouterr().out
    assert "не меньше 6" in out
    phrase = out.strip().splitlines()[-1]
    assert len(phrase.split("-")) == 7
