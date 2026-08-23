from __future__ import annotations

import random
import string

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from app.services.scrubbing import PIIScrubber
from app.services.validators import is_aadhaar_valid


@pytest.fixture
def scrubber() -> PIIScrubber:
    return PIIScrubber(default_phone_region="US")


@pytest.mark.parametrize(
    ("raw", "placeholder"),
    [
        ("IBAN: GB82 WEST 1234 5698 7654 32", "[REDACTED_IBAN]"),
        ("Account number: 123456789012", "[REDACTED_ACCOUNT]"),
        ("Card: 4111 1111 1111 1111", "[REDACTED_CARD]"),
        ("Card: 411111******1111", "[REDACTED_CARD]"),
        ("CNIC: 35202-1234567-1", "[REDACTED_CNIC]"),
        ("SSN: 123-45-6789", "[REDACTED_SSN]"),
        ("SIN: 046 454 286", "[REDACTED_SIN]"),
        ("NINO: AB 12 34 56 C", "[REDACTED_NINO]"),
        ("PAN: ABCDE1234F", "[REDACTED_NATIONAL_ID]"),
        ("Passport no: P12345678", "[REDACTED_NATIONAL_ID]"),
        ("Email: budget.user@example.test", "[REDACTED_EMAIL]"),
        ("Phone: +1 202-555-0104", "[REDACTED_PHONE]"),
        ("UPI ID: synthetic.user@okhdfcbank", "[REDACTED_PAYMENT_HANDLE]"),
        ("Wallet ID: EW-123456789ABC", "[REDACTED_WALLET_ID]"),
        ("Routing number: 021000021", "[REDACTED_ROUTING]"),
        ("Sort code: 12-34-56", "[REDACTED_SORT_CODE]"),
        ("SWIFT: DEUTDEFF500", "[REDACTED_SWIFT]"),
        ("IFSC: HDFC0001234", "[REDACTED_IFSC]"),
        ("Transit number: 12345", "[REDACTED_TRANSIT]"),
        ("Transaction ID: TXN-1234567890ABC", "[REDACTED_TRANSACTION_ID]"),
        ("Home address: 123 Example Street, Springfield, IL 62704", "[REDACTED_ADDRESS]"),
        ("123 Example Street, Springfield, IL 62704", "[REDACTED_ADDRESS]"),
    ],
)
def test_typed_redaction_rules(scrubber: PIIScrubber, raw: str, placeholder: str) -> None:
    result = scrubber.scrub(raw)
    assert placeholder in result.text
    assert result.redaction_count >= 1


def _valid_aadhaar() -> str:
    prefix = "23456789012"
    return next(prefix + digit for digit in string.digits if is_aadhaar_valid(prefix + digit))


def test_aadhaar_uses_local_checksum(scrubber: PIIScrubber) -> None:
    value = _valid_aadhaar()
    formatted = f"{value[:4]} {value[4:8]} {value[8:]}"
    assert "[REDACTED_NATIONAL_ID]" in scrubber.scrub(f"Aadhaar: {formatted}").text
    invalid = value[:-1] + str((int(value[-1]) + 1) % 10)
    assert invalid in scrubber.scrub(invalid).text


def test_masked_last_four_is_allowed(scrubber: PIIScrubber) -> None:
    result = scrubber.scrub("Card xxxx1234\nCard **** 9876\nCard ••••4321")
    assert "xxxx1234" in result.text
    assert "**** 9876" in result.text
    assert "••••4321" in result.text
    assert "[REDACTED_CARD]" not in result.text


def test_preserves_budgeting_semantics(scrubber: PIIScrubber) -> None:
    raw = (
        "Customer: Jordan Example\n"
        "Counterparty: Taylor Sample\n"
        "2026-07-15 21:04 Card purchase Netflix.com USD 15.99\n"
        "2026-07-16 09:30 Salary credit PKR 250,000.00\n"
        "Closing balance: EUR 1,234.56"
    )
    result = scrubber.scrub(raw).text
    for preserved in (
        "Jordan Example",
        "Taylor Sample",
        "Netflix.com",
        "2026-07-15",
        "21:04",
        "USD 15.99",
        "Salary credit",
        "PKR 250,000.00",
        "Closing balance",
        "EUR 1,234.56",
    ):
        assert preserved in result


@pytest.mark.parametrize(
    "safe_value",
    [
        "Invoice 123456",
        "Date 2026-08-05",
        "Time 12:34:56",
        "Amount USD 4111.11",
        "Balance 123456789.01",
        "Order 1234-567",
        "Invalid card 4111 1111 1111 1112",
        "Merchant Netflix.com",
        "Account type: Checking",
        "Reference: short7",
    ],
)
def test_false_positives_are_preserved(scrubber: PIIScrubber, safe_value: str) -> None:
    assert scrubber.scrub(safe_value).text == safe_value


def test_overlap_email_upi_card_and_phone(scrubber: PIIScrubber) -> None:
    raw = (
        "Email: synthetic@example.test\n"
        "UPI ID: synthetic@okaxis\n"
        "Card: 4111111111111111\n"
        "Phone: +1 202-555-0104"
    )
    result = scrubber.scrub(raw)
    assert result.categories == {"card": 1, "email": 1, "payment_handle": 1, "phone": 1}


@pytest.mark.parametrize("separator", ["\t", " = ", " | ", "  "])
def test_field_context_handles_extracted_table_layouts(
    scrubber: PIIScrubber, separator: str
) -> None:
    raw = f"Account number{separator}123456789012\nAddress{separator}123 Example Street"
    result = scrubber.scrub(raw).text
    assert "[REDACTED_ACCOUNT]" in result
    assert "[REDACTED_ADDRESS]" in result
    assert "123456789012" not in result
    assert "123 Example Street" not in result


@given(
    merchant=st.text(
        alphabet=st.characters(
            whitelist_categories=("Lu", "Ll"), min_codepoint=65, max_codepoint=122
        ),
        min_size=2,
        max_size=30,
    ).filter(lambda value: "REDACTED" not in value.upper()),
    amount=st.integers(min_value=0, max_value=999_999),
)
@settings(max_examples=75, deadline=None)
def test_property_preserves_unseen_transaction_layouts(merchant: str, amount: int) -> None:
    raw = f"2026/08/05 | {merchant} | debit | USD {amount}.25"
    result = PIIScrubber(default_phone_region="US").scrub(raw).text
    assert merchant in result
    assert f"USD {amount}.25" in result
    assert "debit" in result


def test_deterministic_fuzz_does_not_redact_amounts_as_identifiers(scrubber: PIIScrubber) -> None:
    randomizer = random.Random(20260805)
    for _ in range(250):
        whole = randomizer.randint(0, 99_999_999)
        cents = randomizer.randint(0, 99)
        raw = f"POS purchase Merchant-{randomizer.randint(1, 999)} PKR {whole:,}.{cents:02d}"
        assert scrubber.scrub(raw).text == raw
