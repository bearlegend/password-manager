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


def test_validate_vault_path(tmp_path):
    custom = tmp_path / "sub" / "custom.json"
    assert main.validate_vault_path(custom) == custom
    assert main.validate_vault_path("data/vault.json") == Path("data/vault.json")
    with pytest.raises(ValueError):
        main.validate_vault_path("")
    with pytest.raises(ValueError):
        main.validate_vault_path("   ")
    with pytest.raises(ValueError):
        main.validate_vault_path("bad\0path.json")
    with pytest.raises(ValueError):
        main.validate_vault_path(123)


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


def test_menu_add(cli_vault, monkeypatch, capsys):
    inputs = iter(("github", "misha", "Учёба", "https://github.com", "лабы"))
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))
    monkeypatch.setattr(main, "getpass", lambda _: "qwerty")
    main.menu_add()
    out = capsys.readouterr().out
    assert "Запись сохранена" in out
    assert "не соответствует" in out

    empty_inputs = iter(("", "misha", "", "", ""))
    monkeypatch.setattr("builtins.input", lambda _: next(empty_inputs))
    monkeypatch.setattr(main, "getpass", lambda _: "G1tHub#83kLm")
    with pytest.raises(ValueError):
        main.menu_add()


def test_show_record(capsys):
    record = {
        "id": "1",
        "site": "vk",
        "login": "misha",
        "password": "VkPass!72qWe",
        "category": "Соцсети",
        "url": "https://vk.com",
        "notes": "основной",
    }
    main.show_record(record, number=1, reveal_password=False)
    hidden = capsys.readouterr().out
    assert "VkPass!72qWe" not in hidden
    assert "1. vk - misha" in hidden

    main.show_record(record, number=None, reveal_password=True)
    revealed = capsys.readouterr().out
    assert revealed.startswith("vk - misha")
    assert "VkPass!72qWe" in revealed

    with pytest.raises(KeyError):
        main.show_record({"site": "vk"})


def test_menu_find_and_show_all(cli_vault, monkeypatch, capsys):
    main.menu_show_all()
    assert "Записей пока нет" in capsys.readouterr().out

    monkeypatch.setattr("builtins.input", lambda _: "ozon")
    main.menu_find()
    assert "Не найдено" in capsys.readouterr().out

    storage.add_record("VK", "misha", "VkPass!72qWe")
    inputs = iter(("vk", "д"))
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))
    main.menu_find()
    assert "VkPass!72qWe" in capsys.readouterr().out

    monkeypatch.setattr("builtins.input", lambda _: "н")
    main.menu_show_all()
    out = capsys.readouterr().out
    assert "VK - misha" in out
    assert "VkPass!72qWe" not in out


def test_menu_update(cli_vault, monkeypatch, capsys):
    main.menu_update()
    assert "Записей пока нет" in capsys.readouterr().out

    storage.add_record("mail.ru", "ivan", "MailRu%81zXc")
    no_changes = iter(("1", "", "", "", "", ""))
    monkeypatch.setattr("builtins.input", lambda _: next(no_changes))
    monkeypatch.setattr(main, "getpass", lambda _: "")
    main.menu_update()
    assert "Изменений нет" in capsys.readouterr().out

    updates = iter(("1", "", "", "Почта", "", "обновлено"))
    monkeypatch.setattr("builtins.input", lambda _: next(updates))
    monkeypatch.setattr(main, "getpass", lambda _: "Ozon$45qWert")
    main.menu_update()
    assert "Запись обновлена" in capsys.readouterr().out
    assert storage.find_record("mail.ru")["notes"] == "обновлено"


def test_menu_delete_one(cli_vault, monkeypatch, capsys):
    main.menu_delete_one()
    assert "Записей пока нет" in capsys.readouterr().out

    storage.add_record("mail.ru", "ivan", "MailRu%81zXc")
    cancel_inputs = iter(("1", "н"))
    monkeypatch.setattr("builtins.input", lambda _: next(cancel_inputs))
    main.menu_delete_one()
    assert "Удаление отменено" in capsys.readouterr().out

    confirm_inputs = iter(("1", "д"))
    monkeypatch.setattr("builtins.input", lambda _: next(confirm_inputs))
    main.menu_delete_one()
    assert "Удалено" in capsys.readouterr().out
    assert storage.get_all_records() == []


def test_menu_search_and_audit(cli_vault, monkeypatch, capsys):
    storage.add_record("vk", "misha", "qwerty", notes="учёба")
    storage.add_record("mail.ru", "dima", "qwerty", notes="почта")

    monkeypatch.setattr("builtins.input", lambda _: "учёба")
    main.menu_search()
    assert "vk - misha" in capsys.readouterr().out

    monkeypatch.setattr("builtins.input", lambda _: "несуществующий")
    main.menu_search()
    assert "Совпадений нет" in capsys.readouterr().out

    main.menu_audit()
    audit_out = capsys.readouterr().out
    assert "Записей с проблемами: 2" in audit_out
    assert "qwerty" not in audit_out

    storage.delete_record("vk")
    storage.delete_record("mail.ru")
    main.menu_audit()
    assert "Проблем не найдено" in capsys.readouterr().out


def test_menu_delete_site(cli_vault, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _: "")
    main.menu_delete_site()
    assert "не может быть пустым" in capsys.readouterr().out

    monkeypatch.setattr("builtins.input", lambda _: "ozon")
    main.menu_delete_site()
    assert "Не найдено" in capsys.readouterr().out

    storage.add_record("GitHub", "misha", "G1tHub#83kLm")
    cancel_inputs = iter(("github", "н"))
    monkeypatch.setattr("builtins.input", lambda _: next(cancel_inputs))
    main.menu_delete_site()
    assert "Удаление отменено" in capsys.readouterr().out

    confirm_inputs = iter(("github", "д"))
    monkeypatch.setattr("builtins.input", lambda _: next(confirm_inputs))
    main.menu_delete_site()
    assert "Удалено" in capsys.readouterr().out


def test_main_session(tmp_path, monkeypatch, capsys):
    vault_path = tmp_path / "session" / "vault.json"
    inputs = iter(("д", "5", "0"))
    secrets_seq = iter(("session_vault_key1", "session_vault_key1"))
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))
    monkeypatch.setattr(main, "getpass", lambda _: next(secrets_seq))

    main.main(["--vault", str(vault_path)])
    out = capsys.readouterr().out
    assert "Хранилище создано и открыто." in out
    assert "Записей пока нет" in out
    assert "Хранилище заблокировано" in out
    assert not storage.is_unlocked()

    main.main(["--vault", ""])
    assert "Не удалось запустить программу" in capsys.readouterr().out
    main.main(["--vault", "bad\0path"])
    assert "Не удалось запустить программу" in capsys.readouterr().out
    storage.set_vault_path("vault.json")
