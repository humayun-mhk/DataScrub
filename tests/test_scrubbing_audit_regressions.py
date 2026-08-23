from __future__ import annotations

import string
from collections.abc import Collection

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from app.services.leak_detection import ResidualPIIError, ResidualPIIScanner
from app.services.scrubbing import PIIScrubber
from app.services.validators import is_aadhaar_valid


@pytest.fixture
def scrubber() -> PIIScrubber:
    return PIIScrubber(default_phone_region="US")


@pytest.fixture
def scanner() -> ResidualPIIScanner:
    return ResidualPIIScanner(default_phone_region="US")


def _valid_synthetic_aadhaar() -> str:
    prefix = "23456789012"
    return next(prefix + digit for digit in string.digits if is_aadhaar_valid(prefix + digit))


def _assert_redacted_with_type(
    scrubber: PIIScrubber,
    raw: str,
    exposed_value: str,
    allowed_placeholders: Collection[str],
) -> None:
    result = scrubber.scrub(raw)
    assert exposed_value not in result.text
    assert any(placeholder in result.text for placeholder in allowed_placeholders)
    assert "[REDACTED_CARD]" not in result.text


REGIONAL_BANKING_CASES = [
    (
        "Branch code: BR-204-991",
        "BR-204-991",
        {"[REDACTED_BRANCH_CODE]", "[REDACTED_ROUTING]"},
    ),
    (
        "Beneficiary account number: 990012345678",
        "990012345678",
        {"[REDACTED_ACCOUNT]", "[REDACTED_ACCOUNT_ID]"},
    ),
    ("IBAN: GB82 WEST 1234 5698 7654 32", "GB82 WEST 1234 5698 7654 32", {"[REDACTED_IBAN]"}),
    ("BIC: DEUTDEFF500", "DEUTDEFF500", {"[REDACTED_SWIFT]"}),
    ("SWIFT code: BOFAUS3N", "BOFAUS3N", {"[REDACTED_SWIFT]"}),
    ("Routing number: 123456780", "123456780", {"[REDACTED_ROUTING]"}),
    ("Beneficiary sort code: 12-34-56", "12-34-56", {"[REDACTED_SORT_CODE]"}),
    ("Transit number: 12345", "12345", {"[REDACTED_TRANSIT]"}),
    (
        "Institution number: 321",
        "321",
        {"[REDACTED_INSTITUTION]", "[REDACTED_ROUTING]", "[REDACTED_TRANSIT]"},
    ),
    ("BLZ: 50010517", "50010517", {"[REDACTED_BRANCH_CODE]", "[REDACTED_ROUTING]"}),
    ("Tax ID: 12 345 678 901", "12 345 678 901", {"[REDACTED_NATIONAL_ID]"}),
    (
        "SEPA creditor identifier: DE98ZZZ09999999999",
        "DE98ZZZ09999999999",
        {"[REDACTED_CREDITOR_ID]", "[REDACTED_ACCOUNT_ID]", "[REDACTED_REFERENCE]"},
    ),
    ("IFSC: HDFC0001234", "HDFC0001234", {"[REDACTED_IFSC]"}),
    ("MICR code: 110002345", "110002345", {"[REDACTED_MICR]", "[REDACTED_ROUTING]"}),
]


@pytest.mark.parametrize(("raw", "exposed_value", "allowed_placeholders"), REGIONAL_BANKING_CASES)
def test_regional_banking_identifiers_are_typed_and_never_cards(
    scrubber: PIIScrubber,
    raw: str,
    exposed_value: str,
    allowed_placeholders: set[str],
) -> None:
    _assert_redacted_with_type(scrubber, raw, exposed_value, allowed_placeholders)


REFERENCE_CASES = [
    ("Statement request reference: SRQ-2026-000091", "[REDACTED_REFERENCE]"),
    ("Transfer reference: XFER-8K2M9Q7P4", "[REDACTED_REFERENCE]"),
    ("Warrant reference: WAR-2026-991144", "[REDACTED_REFERENCE]"),
    ("Payment reference: PAYREF-4M8Q2J7K", "[REDACTED_REFERENCE]"),
    ("Withdrawal reference: WD-74K92M11", "[REDACTED_REFERENCE]"),
    ("Mandate reference: MND-2026-774411", "[REDACTED_REFERENCE]"),
    ("Customer support reference: CASE-99881122", "[REDACTED_REFERENCE]"),
    ("Service-fee reference: FEE-2026-883311", "[REDACTED_REFERENCE]"),
    ("Zelle reference: ZEL-4488992211", "[REDACTED_REFERENCE]"),
    ("Interac reference: INT-9922774411", "[REDACTED_REFERENCE]"),
    ("Image reference: IMG-7744119922", "[REDACTED_REFERENCE]"),
    ("Cheque number: 008811", "[REDACTED_REFERENCE]"),
    ("Check number: 009922", "[REDACTED_REFERENCE]"),
    ("Utility consumer number: 440099221177", "[REDACTED_REFERENCE]"),
    ("Order ID: ORD-8Q2M7K4P9", "[REDACTED_REFERENCE]"),
    ("Invoice ID: INV-2026-448811", "[REDACTED_REFERENCE]"),
]


@pytest.mark.parametrize(("raw", "fallback_placeholder"), REFERENCE_CASES)
def test_reference_families_are_removed_with_non_card_types(
    scrubber: PIIScrubber, raw: str, fallback_placeholder: str
) -> None:
    label, exposed_value = raw.split(": ", maxsplit=1)
    result = scrubber.scrub(raw)
    assert exposed_value not in result.text, label
    assert "[REDACTED_CARD]" not in result.text
    assert fallback_placeholder in result.text or "[REDACTED_" in result.text


@pytest.mark.parametrize(
    ("raw", "exposed_value", "placeholder"),
    [
        ("Transaction ID: TXN-1234567890ABC", "TXN-1234567890ABC", "[REDACTED_TRANSACTION_ID]"),
        (
            "UPI transaction number: UPI-774411992200",
            "UPI-774411992200",
            "[REDACTED_TRANSACTION_ID]",
        ),
        ("UTR: UTR20260805001122", "UTR20260805001122", "[REDACTED_TRANSACTION_ID]"),
        ("ATM trace: ATM-889922114477", "ATM-889922114477", "[REDACTED_TRACE_ID]"),
        ("ACH trace: ACH-110022993344", "ACH-110022993344", "[REDACTED_TRACE_ID]"),
        ("Transaction trace: TRACE-4Q8M2K7P9", "TRACE-4Q8M2K7P9", "[REDACTED_TRACE_ID]"),
    ],
)
def test_transaction_and_trace_values_use_exact_typed_placeholders(
    scrubber: PIIScrubber, raw: str, exposed_value: str, placeholder: str
) -> None:
    _assert_redacted_with_type(scrubber, raw, exposed_value, {placeholder})


@pytest.mark.parametrize(
    ("raw", "exposed_value", "placeholder"),
    [
        ("Wallet ID: WALLET-8Q2M7K4P9", "WALLET-8Q2M7K4P9", "[REDACTED_WALLET_ID]"),
        (
            "Wallet account number: 880077441122",
            "880077441122",
            {"[REDACTED_ACCOUNT_ID]"},
        ),
        ("Bank ID: ****4512", "****4512", {"[REDACTED_ACCOUNT_ID]"}),
        ("Partial wallet ID: ***NW8811", "***NW8811", {"[REDACTED_WALLET_ID]"}),
        (
            "UPI ID: synthetic.person@okaxis",
            "synthetic.person@okaxis",
            {"[REDACTED_PAYMENT_HANDLE]"},
        ),
        (
            "Venmo handle: @synthetic-person",
            "@synthetic-person",
            {"[REDACTED_PAYMENT_HANDLE]"},
        ),
        (
            "NayaPay handle: synthetic.person@nayapay",
            "synthetic.person@nayapay",
            {"[REDACTED_PAYMENT_HANDLE]"},
        ),
    ],
)
def test_wallet_account_and_payment_handles_are_typed(
    scrubber: PIIScrubber,
    raw: str,
    exposed_value: str,
    placeholder: str | set[str],
) -> None:
    placeholders = {placeholder} if isinstance(placeholder, str) else placeholder
    _assert_redacted_with_type(scrubber, raw, exposed_value, placeholders)


def test_masked_last_four_exception_is_card_only(scrubber: PIIScrubber) -> None:
    raw = "Card xxxx8821\nVisa xxxx2070\nCrescent Bank ****6677\nBank account ending xxxx1555"
    result = scrubber.scrub(raw).text
    assert "Card xxxx8821" in result
    assert "Visa xxxx2070" in result
    assert "****6677" not in result
    assert "xxxx1555" not in result
    assert result.count("[REDACTED_ACCOUNT_ID]") == 2
    assert "[REDACTED_CARD]" not in result


@pytest.mark.parametrize(
    ("raw", "exposed_value", "placeholder"),
    [
        ("Login IP: 198.51.100.42", "198.51.100.42", "[REDACTED_IP]"),
        ("Card expiry: 09/29", "09/29", "[REDACTED_CARD_EXPIRY]"),
        (
            "Customer domain: private-customer.example",
            "private-customer.example",
            {"[REDACTED_CUSTOMER_DOMAIN]", "[REDACTED_DOMAIN]"},
        ),
        (
            "Home address: 42 Fictional Strasse, 10115 Berlin",
            "42 Fictional Strasse, 10115 Berlin",
            "[REDACTED_ADDRESS]",
        ),
        ("Phone: +44 7700 900123", "+44 7700 900123", "[REDACTED_PHONE]"),
    ],
)
def test_additional_privacy_fields_are_redacted(
    scrubber: PIIScrubber,
    raw: str,
    exposed_value: str,
    placeholder: str | set[str],
) -> None:
    placeholders = {placeholder} if isinstance(placeholder, str) else placeholder
    _assert_redacted_with_type(scrubber, raw, exposed_value, placeholders)


def test_multiple_transaction_ids_on_one_line_are_all_removed(scrubber: PIIScrubber) -> None:
    identifiers = [
        "TXN-8K2M9Q7P4A",
        "TXN-6J3N8R5T2B",
        "TXN-1V7C4X9Z6D",
        "TXN-5L2H8S3W7E",
    ]
    raw = "Transaction IDs: " + ", ".join(identifiers)
    result = scrubber.scrub(raw).text
    assert all(identifier not in result for identifier in identifiers)
    assert "[REDACTED_TRANSACTION_ID]" in result
    assert "[REDACTED_CARD]" not in result


@pytest.mark.parametrize(
    "raw",
    [
        "2026-08-05,Foodpanda,Transaction ID: TXN-8K2M9Q7P4A,PKR 1,250.00",
        "| Beneficiary account number | 990012345678 | Transfer | USD 25.00 |",
        "Date=2026-08-05; Merchant=Careem; ATM trace=ATM-889922114477; Amount=PKR 900.00",
        "Netflix.com\tUPI transaction number\tUPI-774411992200\tINR 499.00",
        "Sort code,12-34-56,Account number,990012345678",
    ],
)
def test_csv_table_and_inline_layouts_scrub_then_pass_scanner(
    scrubber: PIIScrubber, scanner: ResidualPIIScanner, raw: str
) -> None:
    safe = scrubber.scrub(raw).text
    assert scanner.scan(safe) == []
    assert "[REDACTED_" in safe


def test_budgeting_and_merchant_store_details_are_preserved(scrubber: PIIScrubber) -> None:
    raw = (
        "Customer: Jordan Example\n"
        "Counterparty: Taylor Sample\n"
        "2026-08-01 09:14 Card purchase Tesco store 3421 GBP 18.40\n"
        "2026-08-02 10:15 Card purchase Starbucks store #08841 USD 7.25\n"
        "2026-08-03 11:16 Card purchase Tim Hortons #4471 CAD 9.10\n"
        "2026-08-04 12:17 Food delivery Foodpanda PKR 1,250.00\n"
        "2026-08-05 13:18 Ride Careem PKR 845.00\n"
        "2026-08-06 14:19 Marketplace Daraz.pk PKR 3,500.00\n"
        "2026-08-07 15:20 Subscription Netflix.com USD 15.99\n"
        "Closing balance: EUR 1,234.56"
    )
    result = scrubber.scrub(raw).text
    for preserved in (
        "Jordan Example",
        "Taylor Sample",
        "Tesco store 3421",
        "Starbucks store #08841",
        "Tim Hortons #4471",
        "Foodpanda",
        "Careem",
        "Daraz.pk",
        "Netflix.com",
        "2026-08-07",
        "15:20",
        "USD 15.99",
        "Closing balance",
        "EUR 1,234.56",
    ):
        assert preserved in result
    assert "[REDACTED_" not in result


DIRECT_SCANNER_LEAKS = [
    *[(raw, value) for raw, value, _ in REGIONAL_BANKING_CASES],
    *[(raw, raw.split(": ", maxsplit=1)[1]) for raw, _ in REFERENCE_CASES],
    ("Transaction ID: TXN-1234567890ABC", "TXN-1234567890ABC"),
    ("ATM trace: ATM-889922114477", "ATM-889922114477"),
    ("ACH trace: ACH-110022993344", "ACH-110022993344"),
    ("Crescent Bank ****6677", "****6677"),
    ("Login IP: 198.51.100.42", "198.51.100.42"),
    ("Card expiry: 09/29", "09/29"),
    ("Customer domain: private-customer.example", "private-customer.example"),
    ("NayaPay handle: synthetic.person@nayapay", "synthetic.person@nayapay"),
]


@pytest.mark.parametrize(("raw", "exposed_value"), DIRECT_SCANNER_LEAKS)
def test_fail_closed_scanner_blocks_each_audit_leak_without_echoing_values(
    scanner: ResidualPIIScanner, raw: str, exposed_value: str
) -> None:
    assert scanner.scan(raw)
    with pytest.raises(ResidualPIIError) as captured:
        scanner.assert_safe(raw)
    assert exposed_value not in str(captured.value)


def test_composite_audit_fixture_scrubs_to_scanner_safe_text(
    scrubber: PIIScrubber, scanner: ResidualPIIScanner
) -> None:
    aadhaar = _valid_synthetic_aadhaar()
    raw = "\n".join(
        [
            "Card xxxx8821",
            "Crescent Bank ****6677",
            "IBAN: GB82 WEST 1234 5698 7654 32",
            "Routing number: 123456780",
            "Sort code: 12-34-56",
            "SWIFT: DEUTDEFF500",
            "Transit number: 12345",
            "Institution number: 321",
            "BLZ: 50010517",
            "IFSC: HDFC0001234",
            "MICR code: 110002345",
            f"Aadhaar: {aadhaar[:4]} {aadhaar[4:8]} {aadhaar[8:]}",
            "Tax ID: 12 345 678 901",
            "Statement request reference: SRQ-2026-000091",
            "UTR: UTR20260805001122",
            "Transaction IDs: TXN-8K2M9Q7P4A, TXN-6J3N8R5T2B",
            "ATM trace: ATM-889922114477",
            "Cheque number: 008811",
            "Utility consumer number: 440099221177",
            "NayaPay handle: synthetic.person@nayapay",
            "Wallet ID: WALLET-8Q2M7K4P9",
            "Login IP: 198.51.100.42",
            "Card expiry: 09/29",
            "Customer domain: private-customer.example",
            "Home address: 42 Fictional Strasse, 10115 Berlin",
            "Phone: +44 7700 900123",
            "2026-08-07 Subscription Netflix.com USD 15.99",
        ]
    )
    safe = scrubber.scrub(raw).text
    scanner.assert_safe(safe)
    assert "Card xxxx8821" in safe
    assert "Netflix.com" in safe
    assert "USD 15.99" in safe
    assert "[REDACTED_CARD]" not in safe


@given(
    separator=st.sampled_from([": ", " = ", "\t", " | ", ","]),
    suffix=st.text(
        alphabet=string.ascii_uppercase + string.digits, min_size=10, max_size=20
    ).filter(lambda value: any(character.isdigit() for character in value)),
)
@settings(max_examples=60, deadline=None)
def test_unseen_transaction_id_layouts_are_scrubbed_and_scan_safe(
    separator: str, suffix: str
) -> None:
    raw = f"Transaction ID{separator}TXN-{suffix}"
    scrubber = PIIScrubber(default_phone_region="US")
    scanner = ResidualPIIScanner(default_phone_region="US")
    safe = scrubber.scrub(raw).text
    assert f"TXN-{suffix}" not in safe
    assert "[REDACTED_TRANSACTION_ID]" in safe
    scanner.assert_safe(safe)
