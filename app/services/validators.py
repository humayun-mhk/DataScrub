import re
import unicodedata


def compact_alnum(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", value).upper()


def digits_only(value: str) -> str:
    return re.sub(r"\D", "", value)


def is_luhn_valid(value: str) -> bool:
    digits = digits_only(value)
    if not 9 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    parity = len(digits) % 2
    for index, character in enumerate(digits):
        digit = int(character)
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def is_iban_valid(value: str) -> bool:
    compact = compact_alnum(value)
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(ord(char) - 55) if char.isalpha() else char for char in rearranged)
    remainder = 0
    for character in numeric:
        remainder = (remainder * 10 + int(character)) % 97
    return remainder == 1


def is_aba_routing_valid(value: str) -> bool:
    digits = digits_only(value)
    if len(digits) != 9 or len(set(digits)) == 1:
        return False
    checksum = (
        3 * (int(digits[0]) + int(digits[3]) + int(digits[6]))
        + 7 * (int(digits[1]) + int(digits[4]) + int(digits[7]))
        + int(digits[2])
        + int(digits[5])
        + int(digits[8])
    )
    return checksum % 10 == 0


def is_canadian_sin_valid(value: str) -> bool:
    digits = digits_only(value)
    return len(digits) == 9 and is_luhn_valid(digits)


def is_nino_valid(value: str) -> bool:
    compact = compact_alnum(value)
    if not re.fullmatch(r"[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]?", compact):
        return False
    return compact[:2] not in {"BG", "GB", "KN", "NK", "NT", "TN", "ZZ"}


_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def is_aadhaar_valid(value: str) -> bool:
    digits = digits_only(value)
    if len(digits) != 12 or digits[0] in "01":
        return False
    checksum = 0
    for index, character in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[index % 8][int(character)]]
    return checksum == 0


def normalize_text(value: str) -> str:
    value = unicodedata.normalize("NFKC", value)
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    value = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]", "", value)
    value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
    return "\n".join(line.rstrip() for line in value.split("\n")).strip()
