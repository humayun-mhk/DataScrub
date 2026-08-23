from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass

import phonenumbers

from app.services.validators import (
    digits_only,
    is_aadhaar_valid,
    is_canadian_sin_valid,
    is_luhn_valid,
    is_nino_valid,
    normalize_text,
)


@dataclass(frozen=True, slots=True)
class LeakFinding:
    category: str
    count: int


class ResidualPIIError(ValueError):
    def __init__(self, findings: list[LeakFinding]) -> None:
        self.findings = findings
        categories = ", ".join(finding.category for finding in findings)
        super().__init__(f"Residual sensitive data detected; blocked categories: {categories}")


class ResidualPIIScanner:
    """Independent, fail-closed scanner for storage and network boundaries.

    The scanner deliberately duplicates the scrubber's coverage instead of trusting
    scrubber output. Findings contain category counts only, never matching values.
    """

    _email = re.compile(r"(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}(?![\w.-])", re.I)
    _iban = re.compile(
        r"(?<![A-Z0-9])([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}"
        r"(?:[ -]?[A-Z0-9]{1,4})?)(?![A-Z0-9])",
        re.I,
    )
    _cnic = re.compile(r"(?<!\d)\d{5}[- ]\d{7}[- ]\d(?!\d)")
    _ssn = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}(?!\d)")
    _sin = re.compile(r"(?<!\d)\d{3}[- ]\d{3}[- ]\d{3}(?!\d)")
    _nino = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]?(?![A-Z0-9])", re.I)
    _aadhaar = re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)")
    _pan = re.compile(r"(?<![A-Z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Z0-9])", re.I)
    _payment_handle = re.compile(
        r"(?<![\w@])[A-Z0-9._-]{2,128}@[A-Z0-9][A-Z0-9_-]{1,63}(?![\w.])",
        re.I,
    )
    _labelled_at_handle = re.compile(
        r"\b(?:venmo|cash\s*app|paypal|zelle|nayapay|sadapay|wallet)\b"
        r"(?:\s+(?:payment|transfer|handle|id))?(?:\s+to)?\s*[:#=|,-]?\s*"
        r"@[A-Z0-9][A-Z0-9._-]{1,127}",
        re.I,
    )
    _card = re.compile(
        r"(?<![A-Z0-9])(?:\d[\d Xx*\u2022-]{7,25}\d|[Xx*\u2022]{2,}[ -]?\d{4})"
        r"(?![A-Z0-9])"
    )
    _ipv4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
    _ipv6_candidate = re.compile(
        r"(?<![A-F0-9:])(?:[A-F0-9]{0,4}:){2,7}[A-F0-9]{0,4}(?![A-F0-9:])",
        re.I,
    )
    _ifsc = re.compile(r"(?<![A-Z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Z0-9])", re.I)
    _pk_phone = re.compile(r"(?<!\d)(?:\+?92[ -]?)?(?:\(?0?3\d{2}\)?)[ -]?\d{7}(?!\d)")
    _postal_address = re.compile(
        r"(?im)^\s*\d{1,6}\s+[A-Z0-9.' -]{2,80}\s+"
        r"(?:street|st\.?|road|rd\.?|avenue|ave\.?|boulevard|blvd\.?|lane|ln\.?|"
        r"drive|dr\.?|court|ct\.?|way|close|crescent|highway|hwy\.?)"
        r"(?:\s*,\s*[A-Z .'-]{2,50}){1,2}\s*,?\s*"
        r"(?:[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}|\d{5}(?:-\d{4})?|"
        r"[A-Z]\d[A-Z]\s*\d[A-Z]\d)\s*$",
        re.I,
    )

    _sep = r"(?:[ \t]*(?:[:#=|,])[ \t]*|[ \t]+[-\u2013][ \t]+|[ \t]+)"
    _identifier = r"(?=[A-Z0-9-]{6,64}\b)(?=[A-Z0-9-]*\d)[A-Z0-9]+(?:-[A-Z0-9]+)*"
    _context_rules: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "account_id",
            re.compile(
                r"\b(?:bank\s+(?:account\s+ending(?:\s+in)?|id|identifier)|"
                r"[A-Z][A-Z .&'-]{1,50}\s+Bank)\s*[:#=|,-]?\s*"
                r"(?!\[REDACTED_)[Xx*\u2022]{2,}(?:[ -][Xx*\u2022]{2,})*[ -]?\d{4}",
                re.I,
            ),
        ),
        (
            "account",
            re.compile(
                r"\b(?:beneficiary\s+|bank\s+|customer\s+)?(?:account(?:\s+(?:number|"
                r"no\.?|id|identifier|ending(?:\s+in)?))?|acct\.?(?:\s+(?:number|no\.?))?|"
                r"a/c(?:\s+no\.?)?|kontonummer|kontonr\.?)"
                + _sep
                + r"(?!\[REDACTED_)(?:[Xx*\u2022]{2,}(?:[ -][Xx*\u2022]{2,})*[ -]?\d{4}|"
                r"\d[\d .*/-]{4,38}\d)",
                re.I,
            ),
        ),
        (
            "wallet_id",
            re.compile(
                r"\b(?:easywallet|easypaisa|jazzcash|nayapay|sadapay|wallet|"
                r"partial\s+wallet)(?:\s+(?:account|number|no\.?|id|identifier|handle))?"
                + _sep
                + r"(?!\[REDACTED_)(?=[@Xx*\u2022A-Z0-9._/+-]{4,80}\b)"
                r"(?=[@Xx*\u2022A-Z0-9._/+-]*\d)"
                r"[@Xx*\u2022A-Z0-9][@Xx*\u2022A-Z0-9._/+-]{3,79}",
                re.I,
            ),
        ),
        (
            "routing",
            re.compile(
                r"\b(?:routing|aba)(?:\s+(?:number|no\.?|code))?"
                + _sep
                + r"(?!\[REDACTED_)\d{9}(?!\d)",
                re.I,
            ),
        ),
        (
            "branch_code",
            re.compile(
                r"\bbranch(?:\s+(?:number|no\.?|code|id))?"
                + _sep
                + r"(?!\[REDACTED_)(?=[A-Z0-9-]{3,20}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]+",
                re.I,
            ),
        ),
        (
            "sort_code",
            re.compile(
                r"\b(?:(?:beneficiary|bank)\s+)?sort(?:\s+code)?"
                + _sep
                + r"(?!\[REDACT_)(?:\d{2}[- ]\d{2}[- ]\d{2}|\d{6})(?!\d)",
                re.I,
            ),
        ),
        (
            "swift",
            re.compile(
                r"\b(?:swift|bic)(?:\s+code)?"
                + _sep
                + r"(?!\[REDACTED_)[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?",
                re.I,
            ),
        ),
        (
            "transit",
            re.compile(
                r"\btransit(?:\s+(?:number|no\.?|code))?" + _sep + r"(?!\[REDACTED_)\d{5}(?!\d)",
                re.I,
            ),
        ),
        (
            "institution",
            re.compile(
                r"\binstitution(?:\s+(?:number|no\.?|code))?"
                + _sep
                + r"(?!\[REDACTED_)\d{3,5}(?!\d)",
                re.I,
            ),
        ),
        (
            "micr",
            re.compile(
                r"\bMICR(?:\s+(?:number|no\.?|code))?" + _sep + r"(?!\[REDACTED_)\d{9}(?!\d)",
                re.I,
            ),
        ),
        (
            "branch_code",
            re.compile(
                r"\bBLZ(?:\s+(?:number|no\.?|code))?" + _sep + r"(?!\[REDACTED_)\d{8}(?!\d)",
                re.I,
            ),
        ),
        (
            "transaction_id",
            re.compile(
                r"(?:\b(?:(?:UPI|Zelle|Interac)\s+)?(?:transaction|txn|trx)\s*"
                r"(?:ids?|numbers?|no\.?|reference)|\bUTR(?:\s+(?:id|number|no\.?))?)"
                + _sep
                + r"(?!\[REDACTED_)"
                + _identifier,
                re.I,
            ),
        ),
        (
            "trace_id",
            re.compile(
                r"(?:\b(?:(?:ATM|ACH|bank|payment|transaction)\s+)?trace"
                r"(?:\s+(?:id|number|no\.?))?|\bRRN(?:\s+(?:id|number|no\.))?)"
                + _sep
                + r"(?!\[REDACTED_)"
                + _identifier,
                re.I,
            ),
        ),
        (
            "reference",
            re.compile(
                r"\b(?:(?:statement\s+request|customer\s+support|support|service[- ]fee|"
                r"transfer|payment|withdrawal|warrant|mandate|zelle|interac|image)\s+)?"
                r"(?:reference|ref\.?)(?:\s+(?:id|number|no\.?))?"
                + _sep
                + r"(?!\[REDACTED_)"
                + _identifier,
                re.I,
            ),
        ),
        (
            "cheque_number",
            re.compile(
                r"\b(?:cheque|check)(?:\s+image)?\s*(?:number|no\.?|id|#)"
                + _sep
                + r"(?!\[REDACTED_)(?=[A-Z0-9-]{5,40}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]+",
                re.I,
            ),
        ),
        (
            "consumer_number",
            re.compile(
                r"\b(?:consumer(?:\s+(?:number|no\.?|id))?|utility\s+(?:consumer|customer|"
                r"account|acct)(?:\s+(?:number|no\.?|id))?)"
                + _sep
                + r"(?!\[REDACTED_)\d[\d -]{5,30}\d",
                re.I,
            ),
        ),
        (
            "order_id",
            re.compile(
                r"\border\s+(?:id|number|no\.?)" + _sep + r"(?!\[REDACTED_)" + _identifier,
                re.I,
            ),
        ),
        (
            "invoice_id",
            re.compile(
                r"\binvoice\s+(?:id|number|no\.?)" + _sep + r"(?!\[REDACTED_)" + _identifier,
                re.I,
            ),
        ),
        (
            "creditor_id",
            re.compile(
                r"\b(?:SEPA\s+)?creditor(?:\s+(?:identifier|id))?"
                + _sep
                + r"(?!\[REDACTED_)[A-Z]{2}\d{2}[A-Z0-9]{3,31}",
                re.I,
            ),
        ),
        (
            "cnic",
            re.compile(
                r"\bCNIC" + _sep + r"(?!\[REDACTED_)\d{5}(?:[- ]?\d{7}[- ]?\d)",
                re.I,
            ),
        ),
        (
            "ssn",
            re.compile(
                r"\bSSN(?:\s+on\s+file)?" + _sep + r"(?!\[REDACTED_)\d{3}(?:[- ]?\d{2}[- ]?\d{4})",
                re.I,
            ),
        ),
        (
            "sin",
            re.compile(
                r"\bSIN" + _sep + r"(?!\[REDACTED_)\d{3}(?:[- ]?\d{3}[- ]?\d{3})",
                re.I,
            ),
        ),
        (
            "nino",
            re.compile(
                r"\b(?:NINO|NI\s+number|national\s+insurance\s+number)"
                + _sep
                + r"(?!\[REDACTED_)[A-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]?",
                re.I,
            ),
        ),
        (
            "national_id",
            re.compile(
                r"\b(?:CNIC|SSN(?:\s+on\s+file)?|SIN|NINO|NI\s+number|national\s+insurance"
                r"\s+number|PAN|Aadhaar|Steuer-ID|national\s+id|government\s+id|passport"
                r"(?:\s+no\.?)?|tax\s+id)"
                + _sep
                + r"(?!\[REDACTED_)(?=[A-Z0-9 -]{5,40}(?:\b|$))(?=[A-Z0-9 -]*\d)"
                r"[A-Z0-9][A-Z0-9 -]{4,39}",
                re.I,
            ),
        ),
        (
            "card_expiry",
            re.compile(
                r"\b(?:card\s+)?(?:expires?|expiry|expiration|exp\.?|valid\s+(?:thru|through))"
                + _sep
                + r"(?!\[REDACTED_)(?:0[1-9]|1[0-2])[/.-](?:\d{2}|20\d{2})",
                re.I,
            ),
        ),
        (
            "customer_domain",
            re.compile(
                r"\b(?:(?:customer|client|personal|account)\s+)?domain"
                + _sep
                + r"(?!\[REDACTED_)(?:[A-Z0-9-]+\.)+[A-Z]{2,63}",
                re.I,
            ),
        ),
        (
            "address",
            re.compile(
                r"(?im)^\s*(?:(?:home|customer|residential|mailing|billing)\s+address|"
                r"address|anschrift|adresse|direcci\u00f3n|direccion)"
                r"(?:\s*[:#=|-]\s*|\t+|\s{2,})(?!\[REDACTED_)\S.{2,200}$"
            ),
        ),
    )
    _phone_field = re.compile(
        r"\b(?:phone|cell|mobile|telephone|tel|contact|handynummer|registered\s+phone)"
        r"(?:\s*(?:number|no\.))?" + _sep + r"(?P<value>(?!\[REDACTED_)\+?\d[\d ().-]{5,25}\d)",
        re.I,
    )

    def __init__(self, default_phone_region: str = "PK") -> None:
        self.default_phone_region = default_phone_region.upper()

    def scan(self, value: str) -> list[LeakFinding]:
        text = normalize_text(value)
        counts: Counter[str] = Counter()

        counts["email"] += len(self._email.findall(text))
        counts["iban"] += len(self._iban.findall(text))
        counts["cnic"] += len(self._cnic.findall(text))
        counts["ssn"] += len(self._ssn.findall(text))
        counts["national_id"] += len(self._pan.findall(text))
        counts["payment_handle"] += len(self._payment_handle.findall(text))
        counts["payment_handle"] += len(self._labelled_at_handle.findall(text))
        counts["ifsc"] += len(self._ifsc.findall(text))

        for candidate in self._sin.findall(text):
            if is_canadian_sin_valid(candidate):
                counts["sin"] += 1
        for candidate in self._nino.findall(text):
            if is_nino_valid(candidate):
                counts["nino"] += 1
        for candidate in self._aadhaar.findall(text):
            if is_aadhaar_valid(candidate):
                counts["national_id"] += 1

        protected_categories = {
            "account",
            "account_id",
            "cheque_number",
            "consumer_number",
            "invoice_id",
            "order_id",
            "reference",
            "trace_id",
            "transaction_id",
            "wallet_id",
        }
        protected_spans: list[tuple[int, int]] = []
        for category, pattern in self._context_rules:
            matches = list(pattern.finditer(text))
            counts[category] += len(matches)
            if category in protected_categories:
                protected_spans.extend(match.span() for match in matches)

        for match in self._card.finditer(text):
            if any(start <= match.start() and match.end() <= end for start, end in protected_spans):
                continue
            compact = re.sub(r"[\s-]", "", match.group(0))
            if re.fullmatch(r"[Xx*\u2022]{2,}\d{4}", compact):
                prefix = text[max(0, match.start() - 64) : match.start()]
                if re.search(
                    r"(?:\bcard|\bvisa|\bmastercard|\bamex|\bcredit[ -]?card|"
                    r"\bdebit[ -]?card)\b[^\n]{0,48}$",
                    prefix,
                    re.I,
                ):
                    continue
                counts["account_id"] += 1
                continue
            digit_count = len(digits_only(compact))
            has_mask = bool(re.search(r"[Xx*\u2022]", compact))
            if (has_mask and digit_count > 4) or (
                not has_mask and 13 <= digit_count <= 19 and is_luhn_valid(compact)
            ):
                counts["card"] += 1

        for candidate in self._ipv4.findall(text):
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            counts["ip"] += 1
        for candidate in self._ipv6_candidate.findall(text):
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            counts["ip"] += 1

        contextual_phone_spans: set[tuple[int, int]] = set()
        for match in self._phone_field.finditer(text):
            if 7 <= len(digits_only(match.group("value"))) <= 15:
                counts["phone"] += 1
                contextual_phone_spans.add(match.span("value"))
        counts["phone"] += len(self._pk_phone.findall(text))

        for phone_match in phonenumbers.PhoneNumberMatcher(text, self.default_phone_region):
            span = (phone_match.start, phone_match.end)
            if any(start <= span[0] and span[1] <= end for start, end in contextual_phone_spans):
                continue
            prefix = text[max(0, phone_match.start - 24) : phone_match.start]
            has_phone_context = bool(
                re.search(r"(?:phone|mobile|telephone|tel|contact)\s*[:#=-]?\s*$", prefix, re.I)
            )
            if (
                phonenumbers.is_valid_number(phone_match.number)
                and len(digits_only(phone_match.raw_string)) >= 7
                and (phone_match.raw_string.lstrip().startswith("+") or has_phone_context)
            ):
                counts["phone"] += 1

        counts["address"] += len(self._postal_address.findall(text))
        return [LeakFinding(category, count) for category, count in sorted(counts.items()) if count]

    def assert_safe(self, value: str) -> None:
        findings = self.scan(value)
        if findings:
            raise ResidualPIIError(findings)
