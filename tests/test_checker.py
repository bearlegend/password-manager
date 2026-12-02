import pytest

from checker import (
    AMBIGUOUS_CHARS,
    check_strength,
    generate_password,
    get_advice,
    get_character_groups,
    is_common,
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
