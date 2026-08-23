from __future__ import annotations

import pytest

from app.services.leak_detection import ResidualPIIError, ResidualPIIScanner
from app.services.scrubbing import PIIScrubber


@pytest.fixture
def scanner() -> ResidualPIIScanner:
    return ResidualPIIScanner(default_phone_region="US")


@pytest.mark.parametrize(
    ("raw", "category"),
    [
        ("GB82 WEST 1234 5698 7654 32", "iban"),
        ("Account number: 123456789012", "account"),
        ("4111111111111111", "card"),
        ("411111******1111", "card"),
        ("35202-1234567-1", "cnic"),
        ("123-45-6789", "ssn"),
        ("046 454 286", "sin"),
        ("AB123456C", "nino"),
        ("ABCDE1234F", "national_id"),
        ("synthetic@example.test", "email"),
        ("+1 202-555-0104", "phone"),
        ("synthetic@okaxis", "payment_handle"),
        ("Wallet ID: WALLET-123456789", "wallet_id"),
        ("Routing: 021000021", "routing"),
        ("Sort code: 12-34-56", "sort_code"),
        ("SWIFT: DEUTDEFF", "swift"),
        ("IFSC: HDFC0001234", "ifsc"),
        ("Transit: 12345", "transit"),
        ("Trace: ABC123456789", "trace_id"),
        ("Address: 123 Example Street", "address"),
    ],
)
def test_fail_closed_scanner_detects_residuals(
    scanner: ResidualPIIScanner, raw: str, category: str
) -> None:
    findings = scanner.scan(raw)
    assert category in {finding.category for finding in findings}
    with pytest.raises(ResidualPIIError) as captured:
        scanner.assert_safe(raw)
    assert raw not in str(captured.value)


def test_scrubbed_text_passes_independent_scanner(scanner: ResidualPIIScanner) -> None:
    raw = (
        "Email: synthetic@example.test\n"
        "IBAN: GB82 WEST 1234 5698 7654 32\n"
        "Address: 123 Example Street"
    )
    safe = PIIScrubber(default_phone_region="US").scrub(raw).text
    assert scanner.scan(safe) == []


def test_masked_last_four_and_budget_values_pass(scanner: ResidualPIIScanner) -> None:
    scanner.assert_safe(
        "Card xxxx1234\nNetflix.com 2026-08-05 12:30 USD 15.99\nBalance PKR 123,456.78"
    )
