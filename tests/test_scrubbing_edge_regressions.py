from __future__ import annotations

import pytest

from app.services.leak_detection import ResidualPIIScanner
from app.services.scrubbing import PIIScrubber


@pytest.fixture
def scrubber() -> PIIScrubber:
    return PIIScrubber(default_phone_region="US")


@pytest.fixture
def scanner() -> ResidualPIIScanner:
    return ResidualPIIScanner(default_phone_region="US")


@pytest.mark.parametrize(
    ("raw", "placeholder", "category"),
    [
        (
            "Transaction ID: 4111111111111111",
            "[REDACTED_TRANSACTION_ID]",
            "transaction_id",
        ),
        ("ACH trace: 4012888888881881", "[REDACTED_TRACE_ID]", "trace_id"),
    ],
)
def test_luhn_valid_numeric_ids_are_not_misclassified_as_cards(
    scrubber: PIIScrubber,
    scanner: ResidualPIIScanner,
    raw: str,
    placeholder: str,
    category: str,
) -> None:
    result = scrubber.scrub(raw)
    assert placeholder in result.text
    assert "[REDACTED_CARD]" not in result.text

    finding_categories = {finding.category for finding in scanner.scan(raw)}
    assert category in finding_categories
    assert "card" not in finding_categories
    scanner.assert_safe(result.text)


def test_adjacent_iban_and_bic_fields_are_both_scrubbed(
    scrubber: PIIScrubber, scanner: ResidualPIIScanner
) -> None:
    raw = "Currency=GBP | IBAN=GB82 WEST 1234 5698 7654 32 | BIC=DEUTDEFF500 | Amount=GBP 10.00"
    safe = scrubber.scrub(raw).text

    assert "[REDACTED_IBAN]" in safe
    assert "[REDACTED_SWIFT]" in safe
    assert "Currency=GBP" in safe
    assert "Amount=GBP 10.00" in safe
    scanner.assert_safe(safe)


@pytest.mark.parametrize(
    ("raw", "placeholder", "category"),
    [
        ("CNIC:3520212345671", "[REDACTED_CNIC]", "cnic"),
        ("SSN:123456789", "[REDACTED_SSN]", "ssn"),
        ("SIN:046454286", "[REDACTED_SIN]", "sin"),
        ("NINO:AB123456C", "[REDACTED_NINO]", "nino"),
    ],
)
def test_compact_labelled_national_ids_keep_specific_types(
    scrubber: PIIScrubber,
    scanner: ResidualPIIScanner,
    raw: str,
    placeholder: str,
    category: str,
) -> None:
    result = scrubber.scrub(raw)
    assert result.text == f"{raw.split(':', maxsplit=1)[0]}:{placeholder}"
    assert result.categories == {category: 1}
    scanner.assert_safe(result.text)


def test_grouped_mask_is_allowed_only_for_an_explicit_card(
    scrubber: PIIScrubber, scanner: ResidualPIIScanner
) -> None:
    grouped_account = "Bank account: **** **** **** 6677"
    grouped_card = "Visa card: xxxx xxxx xxxx 8821"

    safe = scrubber.scrub(f"{grouped_account}\n{grouped_card}").text
    assert "**** **** **** 6677" not in safe
    assert "[REDACTED_ACCOUNT_ID]" in safe
    assert grouped_card in safe
    assert "[REDACTED_CARD]" not in safe
    scanner.assert_safe(safe)

    account_findings = {finding.category for finding in scanner.scan(grouped_account)}
    assert "account_id" in account_findings or "account" in account_findings
    assert scanner.scan(grouped_card) == []


@pytest.mark.parametrize(
    ("raw", "placeholder"),
    [
        (
            "Date=2026-08-05|Merchant=Netflix.com|Transaction ID=4111111111111111|"
            "Amount=USD 15.99|Status=posted",
            "[REDACTED_TRANSACTION_ID]",
        ),
        (
            "posted,Foodpanda,ACH trace,4012888888881881,PKR 1,250.00,cleared",
            "[REDACTED_TRACE_ID]",
        ),
    ],
)
def test_inline_columns_preserve_prefix_and_suffix(
    scrubber: PIIScrubber,
    scanner: ResidualPIIScanner,
    raw: str,
    placeholder: str,
) -> None:
    safe = scrubber.scrub(raw).text
    assert safe.startswith(raw.split(",", maxsplit=1)[0].split("|", maxsplit=1)[0])
    assert placeholder in safe
    assert safe.endswith(raw.rsplit(",", maxsplit=1)[-1].rsplit("|", maxsplit=1)[-1])
    assert "[REDACTED_CARD]" not in safe
    scanner.assert_safe(safe)


def test_scanner_preserves_safe_merchants_store_ids_domains_and_budget_values(
    scrubber: PIIScrubber, scanner: ResidualPIIScanner
) -> None:
    safe_text = (
        "2026-08-05 12:34:56 Tesco store 3421 GBP 18.40\n"
        "2026-08-06 09:15 Starbucks store #08841 USD 7.25\n"
        "2026-08-07 10:16 Tim Hortons #4471 CAD 9.10\n"
        "2026-08-08 11:17 Netflix.com USD 15.99\n"
        "2026-08-09 12:18 Daraz.pk PKR 3,500.00\n"
        "Closing balance: EUR 123,456.78"
    )

    assert scrubber.scrub(safe_text).text == safe_text
    assert scanner.scan(safe_text) == []
