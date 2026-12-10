import pytest

from checker import (
    AMBIGUOUS_CHARS,
    audit_records,
    check_policy,
    check_strength,
    estimate_entropy_bits,
    find_reused_passwords,
    generate_passphrase,
    generate_password,
    get_advice,
    get_character_groups,
    is_common,
    password_profile,
)


def test_is_common():
    assert is_common("QWERTY")
    assert not is_common("kofe-zima-okno-42")
    with pytest.raises(TypeError):
        is_common(123456)


def test_character_groups():
    assert get_character_groups("Aa1!") == {
        "lower": True,
        "upper": True,
        "digits": True,
        "symbols": True,
    }
    assert get_character_groups("") == {
        "lower": False,
        "upper": False,
        "digits": False,
        "symbols": False,
    }
    with pytest.raises(TypeError):
        get_character_groups(None)


def test_check_strength():
    assert check_strength("qwerty") == "слабый"
    assert check_strength("Winter25") == "средний"
    assert check_strength("Misha_94!Pass") == "сильный"
    with pytest.raises(TypeError):
        check_strength(None)


def test_entropy_bits():
    assert estimate_entropy_bits("Aa1!") > 0
    assert estimate_entropy_bits("") == 0.0
    assert estimate_entropy_bits("    ") == 0.0
    with pytest.raises(TypeError):
        estimate_entropy_bits(42)


def test_get_advice():
    tips = get_advice("qwerty")
    assert tips
    assert any("популярный" in tip for tip in tips)
    assert get_advice("Winter!92kLm") == []
    with pytest.raises(TypeError):
        get_advice(123)


def test_generate_password():
    password = generate_password(18, exclude_ambiguous=True)
    assert len(password) == 18
    assert any(char.islower() for char in password)
    assert any(char.isupper() for char in password)
    assert any(char.isdigit() for char in password)
    assert any(not char.isalnum() for char in password)
    assert not any(char in AMBIGUOUS_CHARS for char in password)

    short_plain = generate_password(2, include_symbols=False)
    assert len(short_plain) == 4
    assert short_plain.isalnum()

    with pytest.raises(TypeError):
        generate_password("18")
    with pytest.raises(TypeError):
        generate_password(True)
    with pytest.raises(TypeError):
        generate_password(12, include_symbols="yes")
    with pytest.raises(TypeError):
        generate_password(12, exclude_ambiguous="no")


def test_generate_passphrase():
    phrase = generate_passphrase(6, capitalize_words=True, include_number=True)
    words = phrase.split("-")
    assert len(words) == 7
    assert words[-1].isdigit()
    assert all(word[0].isupper() for word in words[:-1])

    with pytest.raises(ValueError):
        generate_passphrase(5)
    with pytest.raises(ValueError):
        generate_passphrase(13)
    with pytest.raises(ValueError):
        generate_passphrase(6, separator="")
    with pytest.raises(TypeError):
        generate_passphrase("6")
    with pytest.raises(TypeError):
        generate_passphrase(6, separator=None)
    with pytest.raises(TypeError):
        generate_passphrase(6, capitalize_words="yes")


def test_check_policy():
    result = check_policy("Stepik#54mNb", min_length=12)
    assert result["valid"]
    assert result["issues"] == []

    weak = check_policy("qwerty")
    assert not weak["valid"]
    assert weak["issues"]

    with pytest.raises(TypeError):
        check_policy(123)
    with pytest.raises(TypeError):
        check_policy("Stepik#54mNb", min_length="12")
    with pytest.raises(TypeError):
        check_policy("Stepik#54mNb", require_symbols="yes")


def test_find_reused_passwords():
    records = [
        {"id": "1", "site": "vk", "login": "ivan", "password": "qwerty"},
        {"id": "2", "site": "mail.ru", "login": "dima", "password": "qwerty"},
        {
            "id": "3",
            "site": "github",
            "login": "olga",
            "password": "G1tHub#83kLm",
        },
    ]
    reused = find_reused_passwords(records)
    assert len(reused) == 1
    assert len(reused[0]) == 2
    assert find_reused_passwords([records[2]]) == []

    with pytest.raises(TypeError):
        find_reused_passwords("bad_input")
    with pytest.raises(TypeError):
        find_reused_passwords(["bad"])
    with pytest.raises(ValueError):
        find_reused_passwords([{"site": "vk"}])
    with pytest.raises(TypeError):
        find_reused_passwords([{"password": 123}])


def test_audit_records():
    records = [
        {"id": "1", "site": "vk", "login": "ivan", "password": "qwerty"},
        {"id": "2", "site": "mail.ru", "login": "dima", "password": "qwerty"},
        {
            "id": "3",
            "site": "ozon",
            "login": "olga",
            "password": "Ozon$45qWert",
        },
    ]
    findings = audit_records(records)
    assert len(findings) == 2
    assert all("слабый пароль" in item["issues"] for item in findings)
    assert all("qwerty" not in str(item) for item in findings)
    assert audit_records([records[2]]) == []

    with pytest.raises(TypeError):
        audit_records(None)
    with pytest.raises(ValueError):
        audit_records([{"site": "vk"}])


def test_password_profile():
    weak_profile = password_profile("abc")
    assert weak_profile["length"] == 3
    assert weak_profile["strength"] == "слабый"
    assert weak_profile["estimated_entropy_bits"] > 0
    assert weak_profile["advice"]

    strong_profile = password_profile("Misha_94!Pass")
    assert strong_profile["strength"] == "сильный"
    assert strong_profile["advice"] == []

    with pytest.raises(TypeError):
        password_profile(123)
