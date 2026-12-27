"""Spanish DNI and NIE detection, validated by the official mod 23 check letter."""

from pii_redactor import redact, restore


def test_dni_and_nie_are_redacted_and_restored() -> None:
    text = "DNI 12345678Z, DNI 12345678-Z, NIE X1234567L."
    result = redact(text)
    assert result.text == "DNI <ES_ID_1>, DNI <ES_ID_2>, NIE <ES_ID_3>."
    assert dict(result.counts) == {"ES_ID": 3}
    assert restore(result.text, result.vault) == text


def test_wrong_check_letter_or_embedded_value_is_left_alone() -> None:
    text = "12345678A X1234567A A12345678Z 123456789Z 12345678Zx"
    assert redact(text).text == text


def test_lowercase_values_are_redacted() -> None:
    assert redact("dni 12345678z nie x1234567l").text == "dni <ES_ID_1> nie <ES_ID_2>"
