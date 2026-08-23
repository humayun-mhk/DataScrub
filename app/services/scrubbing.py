from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

import phonenumbers

from app.services.validators import (
    compact_alnum,
    digits_only,
    is_aadhaar_valid,
    is_canadian_sin_valid,
    is_luhn_valid,
    is_nino_valid,
    normalize_text,
)

PLACEHOLDERS = {
    "account": "[REDACTED_ACCOUNT]",
    "account_id": "[REDACTED_ACCOUNT_ID]",
    "address": "[REDACTED_ADDRESS]",
    "branch_code": "[REDACTED_BRANCH_CODE]",
    "card": "[REDACTED_CARD]",
    "card_expiry": "[REDACTED_CARD_EXPIRY]",
    "cheque_number": "[REDACTED_CHEQUE_NUMBER]",
    "cnic": "[REDACTED_CNIC]",
    "consumer_id": "[REDACTED_CONSUMER_ID]",
    "consumer_number": "[REDACTED_CONSUMER_NUMBER]",
    "creditor_id": "[REDACTED_CREDITOR_ID]",
    "customer_domain": "[REDACTED_CUSTOMER_DOMAIN]",
    "domain": "[REDACTED_DOMAIN]",
    "email": "[REDACTED_EMAIL]",
    "iban": "[REDACTED_IBAN]",
    "ifsc": "[REDACTED_IFSC]",
    "institution": "[REDACTED_INSTITUTION]",
    "invoice_id": "[REDACTED_INVOICE_ID]",
    "ip": "[REDACTED_IP]",
    "micr": "[REDACTED_MICR]",
    "national_id": "[REDACTED_NATIONAL_ID]",
    "nino": "[REDACTED_NINO]",
    "order_id": "[REDACTED_ORDER_ID]",
    "payment_handle": "[REDACTED_PAYMENT_HANDLE]",
    "phone": "[REDACTED_PHONE]",
    "reference": "[REDACTED_REFERENCE]",
    "routing": "[REDACTED_ROUTING]",
    "sin": "[REDACTED_SIN]",
    "sort_code": "[REDACTED_SORT_CODE]",
    "ssn": "[REDACTED_SSN]",
    "swift": "[REDACTED_SWIFT]",
    "trace_id": "[REDACTED_TRACE_ID]",
    "transaction_id": "[REDACTED_TRANSACTION_ID]",
    "transit": "[REDACTED_TRANSIT]",
    "wallet_id": "[REDACTED_WALLET_ID]",
}


@dataclass(frozen=True, slots=True)
class ScrubResult:
    text: str
    redaction_count: int
    categories: dict[str, int]


class PIIScrubber:
    """Deterministic, local-only statement scrubber.

    Names and transaction semantics are intentionally not treated as PII here. Rules
    favor explicit field context, while a final conservative pass catches long
    payment identifiers that would otherwise escape because of OCR damage or an
    invalid checksum.
    """

    _email = re.compile(r"(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}(?![\w.-])", re.I)
    _iban = re.compile(
        r"(?<![A-Z0-9])([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}"
        r"(?:[ -]?[A-Z0-9]{1,4})?)(?![A-Z0-9])",
        re.I,
    )
    # Unlabelled CNICs require their standard separators. A contiguous 13-digit
    # value is too ambiguous and is handled by the labelled/final identifier rules.
    _cnic = re.compile(r"(?<!\d)(?:\d{5}[- ]\d{7}[- ]\d)(?!\d)")
    _ssn = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}(?!\d)")
    _sin = re.compile(r"(?<!\d)\d{3}[- ]\d{3}[- ]\d{3}(?!\d)")
    _nino = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]?(?![A-Z0-9])", re.I)
    _pan = re.compile(r"(?<![A-Z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Z0-9])", re.I)
    _aadhaar = re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)")
    _card_candidate = re.compile(
        r"(?<![A-Z0-9])(?:\d[\d Xx*\u2022-]{7,25}\d|[Xx*\u2022]{2,}[ -]?\d{4})(?![A-Z0-9])"
    )
    _payment_handle = re.compile(
        # A dotted domain is handled as email. A non-dotted suffix in statement
        # text is treated as a wallet/UPI provider so new providers fail closed.
        r"(?<![\w@])(?:[A-Z0-9._-]{2,128})@[A-Z0-9][A-Z0-9_-]{1,63}(?![\w.])",
        re.I,
    )
    _at_payment_handle = re.compile(
        r"(?P<label>\b(?:venmo|cash\s*app|paypal|zelle|nayapay|sadapay|wallet)\b"
        r"(?:\s+(?:payment|transfer|handle|id))?(?:\s+to)?\s*[:#=|,-]?\s*)"
        r"(?P<value>@[A-Z0-9][A-Z0-9._-]{1,127})",
        re.I,
    )
    _ipv4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
    _pk_phone = re.compile(r"(?<!\d)(?:\+?92[ -]?)?(?:\(?0?3\d{2}\)?)[ -]?\d{7}(?!\d)")
    _phone_field = re.compile(
        r"(?im)^(?P<label>\s*(?:phone|cell|mobile|telephone|tel(?:ephone)?|"
        r"handynummer|registered\s+phone)(?:\s*(?:number|no\.))?"
        r"\s*[:#=|-]\s*)(?P<value>[^\n]+)$"
    )
    _card_expiry = re.compile(
        r"(?P<label>\b(?:expires?|expiry|exp\.?)(?:\s+date)?\s*[:#=-]?\s*)"
        r"(?P<value>(?:0[1-9]|1[0-2])[/.-](?:\d{2}|\d{4}))",
        re.I,
    )
    _card_field = re.compile(
        r"(?P<label>\b(?:linked\s+card|card(?:\s+(?:number|no\.?))?)"
        r"\s*[:#=|-]?\s*(?:(?:visa|mastercard|master\s+card|amex|"
        r"american\s+express)\s+)?)"
        r"(?P<value>\d[\d -]{6,24}\d|[Xx*\u2022][Xx*\u2022 -]{0,20}\d{4})",
        re.I,
    )
    _label_value = re.compile(
        r"(?im)^(?P<label>\s*(?:account(?:\s+(?:number|no\.?|id))?|acct\.?\s*(?:no\.?)?|a/c)"
        r"(?:\s*[:#=|-]\s*|\t+|\s{2,}))"
        r"(?P<value>(?!type\b)[A-Z0-9][A-Z0-9 .*/-]{4,40})$"
    )
    _account_inline = re.compile(
        r"(?P<label>\b(?:beneficiary\s+|bank\s+|customer\s+)?"
        r"(?:account(?:\s+(?:number|no\.?|id|identifier|ending(?:\s+in)?))?|"
        r"acct\.?(?:\s+(?:number|no\.?))?|a/c(?:\s+no\.?)?|acc|"
        r"kontonummer|kontonr\.?)"
        r"\s*[:#=|,-]?\s*)"
        r"(?P<value>\[REDACTED_[A-Z_]+\]|[X*\u2022]{2,}\d{3,4}|"
        r"\d[\d .*/-]{4,38}\d)",
        re.I,
    )
    _linked_bank_mask = re.compile(
        r"(?P<label>\blinked\s+bank\s*:\s*[A-Z][A-Z .&'-]{1,50}\s+)"
        r"(?P<value>[X*\u2022]{2,}\d{3,4})",
        re.I,
    )
    _masked_bank_account = re.compile(
        r"(?P<label>\b(?:bank\s+(?:account(?:\s+ending(?:\s+in)?)?|id|identifier)|"
        r"[A-Z][A-Z .&'-]{1,50}\s+Bank)\s*[:#=|,-]?\s*)"
        r"(?P<value>[Xx*\u2022]{2,}(?:[ -][Xx*\u2022]{2,})*[ -]?\d{4})",
        re.I,
    )
    _bank_identifier = re.compile(
        r"(?P<label>\b(?:bank|beneficiary)\s+(?:id|identifier)\s*[:#=|,-]?\s*)"
        r"(?P<value>(?=[A-Z0-9*\u2022-]{4,40}\b)(?=[A-Z0-9*\u2022-]*\d)"
        r"[A-Z0-9*\u2022-]+)",
        re.I,
    )
    _wallet_field = re.compile(
        r"(?im)^(?P<label>\s*(?:easywallet|easypaisa|jazzcash|"
        r"wallet(?:\s+(?:id|account(?:\s+(?:number|no\.?))?))?|"
        r"payment\s+handle|upi(?:\s+id)?)"
        r"(?:\s*[:#=|-]\s*|\t+|\s{2,}))"
        r"(?P<value>\S(?:.{0,100}\S)?)$"
    )
    _wallet_account_inline = re.compile(
        r"(?P<label>\bwallet\s+account(?:\s+(?:number|no\.?|id|identifier))?"
        r"\s*[:#=|,-]?\s*)"
        r"(?P<value>\d[\d .*/-]{4,38}\d)",
        re.I,
    )
    _wallet_mask = re.compile(
        r"(?P<label>\b(?:NayaPay|SadaPay|easypaisa|JazzCash|EasyWallet|"
        r"partial\s+wallet\s+id)(?:\s+(?:wallet|account|id|identifier))?\s*[:#=|,-]?\s*)"
        r"(?P<value>[X*\u2022]{2,}[A-Z]{0,4}\d{3,4})",
        re.I,
    )
    _institution_token = re.compile(
        r"(?P<label>\b(?:CRES|NAYA|SADA|Crescent|Meezan|MCB|NayaPay|SadaPay|"
        r"easypaisa(?:\s+Bank)?|JazzCash)\s*-\s*)"
        r"(?P<value>[A-Z0-9]{4})\b",
        re.I,
    )
    _routing_field = re.compile(
        r"(?P<label>\b(?:routing|aba)(?:\s+(?:number|no\.?|code))?\s*[:#=|,-]?\s*)"
        r"(?P<value>\d{9})",
        re.I,
    )
    _sort_field = re.compile(
        r"(?P<label>\b(?:(?:beneficiary|bank)\s+)?sort(?:\s+code)?\s*[:#=|,-]?\s*)"
        r"(?P<value>(?:\d{2}[- ]\d{2}[- ]\d{2}|\d{6})(?:\s*\(\d{6}\))?)",
        re.I,
    )
    _swift_field = re.compile(
        r"(?P<label>\b(?:swift|bic)(?:\s+code)?\s*[:#=|,-]?\s*)"
        r"(?P<value>[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)",
        re.I,
    )
    _swift_delimited = re.compile(
        r"(?P<label>,\s*)(?P<value>[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)"
        r"(?=,|\n|$)",
        re.I,
    )
    _ifsc = re.compile(r"(?<![A-Z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Z0-9])", re.I)
    _transit_field = re.compile(
        r"(?P<label>\btransit(?:\s+(?:number|no\.?|code))?\s*[:#=|,-]?\s*)"
        r"(?P<value>\d{5})",
        re.I,
    )
    _institution_field = re.compile(
        r"(?P<label>\binstitution(?:\s+(?:number|no\.?|code))?\s*[:#=|,-]?\s*)"
        r"(?P<value>\d{3,5})",
        re.I,
    )
    _micr_field = re.compile(
        r"(?P<label>\bMICR(?:\s+(?:number|no\.?|code))?\s*[:#=|,-]?\s*)"
        r"(?P<value>\d{9})",
        re.I,
    )
    _blz_field = re.compile(
        r"(?P<label>\bBLZ(?:\s+(?:number|no\.?|code))?\s*[:#=|,-]?\s*)"
        r"(?P<value>\d{8})",
        re.I,
    )
    _branch_code = re.compile(
        r"(?P<label>\bbranch(?:\s+(?:number|no\.?|code|id))?\s*[:#=|,-]?\s*)"
        r"(?P<value>(?=[A-Z0-9-]{3,20}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]+)",
        re.I,
    )
    _branch_code_parenthesized = re.compile(
        r"(?P<label>\bbranch\s*:[^()\n]{1,100}\()"
        r"(?P<value>\d{3,8})(?P<suffix>\))",
        re.I,
    )
    _transaction_id_list = re.compile(
        r"(?im)^(?P<label>\s*(?:transaction|txn|trx)\s+ids?\s*[:=|,-]\s*)"
        r"(?P<value>[^\n]+)$"
    )
    _transaction_id_inline = re.compile(
        r"(?P<label>(?:\b(?:(?:UPI|Zelle|Interac)\s+)?(?:transaction|txn|trx)\s*"
        r"(?:id|number|no\.?|reference)|\bUTR(?:\s+(?:id|number|no\.?))?)"
        r"\s*[:#=|,-]?\s*)"
        r"(?P<value>\[REDACTED_[A-Z_]+\]|[A-Z0-9][A-Z0-9-]{5,63})",
        re.I,
    )
    _trace_inline = re.compile(
        r"(?P<label>(?:\b(?:(?:ATM|ACH|bank|payment|transaction)\s+)?trace"
        r"(?:\s+(?:id|number|no\.?))?|\bRRN(?:\s+(?:id|number|no\.))?)"
        r"\s*[:#=|,-]?\s*)"
        r"(?P<value>\[REDACTED_[A-Z_]+\]|[A-Z0-9][A-Z0-9-]{5,63})",
        re.I,
    )
    _ft_identifier = re.compile(
        r"(?P<label>\bFT\s+)(?P<value>\[REDACTED_CARD\])",
        re.I,
    )
    _reference_inline = re.compile(
        r"(?P<label>\b(?:(?:statement\s+request|customer\s+support|support|service[- ]fee|"
        r"transfer|payment|withdrawal|warrant|mandate|zelle|interac|image)\s+)?"
        r"(?:reference|ref\.?)(?:\s+(?:id|number|no\.?))?\s*[:#=|,-]?\s*)"
        r"(?P<value>\[REDACTED_[A-Z_]+\]|"
        r"(?=[A-Z0-9-]{8,64}\b)(?=[A-Z0-9-]*\d)[A-Z0-9]+(?:-[A-Z0-9]+)*)",
        re.I,
    )
    _order_inline = re.compile(
        r"(?P<label>\border(?:\s+(?:id|number|no\.?))?\s*[:#=|,-]?\s*)"
        r"(?P<value>(?=[A-Z0-9-]{8,64}\b)(?=[A-Z0-9-]*\d)[A-Z0-9]+(?:-[A-Z0-9]+)*)",
        re.I,
    )
    _invoice_inline = re.compile(
        r"(?P<label>\binvoice(?:\s+(?:id|number|no\.?))?\s*[:#=|,-]?\s*)"
        r"(?P<value>(?=[A-Z0-9-]{8,64}\b)(?=[A-Z0-9-]*\d)[A-Z0-9]+(?:-[A-Z0-9]+)*)",
        re.I,
    )
    _consumer_inline = re.compile(
        r"(?P<label>\b(?:consumer(?:\s+(?:number|no\.?|id))?|utility\s+"
        r"(?:consumer|customer|account|acct)(?:\s+(?:number|no\.?|id))?)"
        r"\s*[:#=|,-]?\s*)"
        r"(?P<value>\d[\d -]{5,30}\d)",
        re.I,
    )
    _instrument_inline = re.compile(
        r"(?P<label>\b(?:cheque|check)(?:\s+image)?\s*(?:number|no\.?|id|#)"
        r"\s*[:#=|,-]?\s*)"
        r"(?P<value>(?=[A-Z0-9-]{4,40}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]+)",
        re.I,
    )
    _warrant_inline = re.compile(
        r"(?P<label>\b(?:dividend\s+)?warrant(?:\s+(?:id|number|no\.?))?"
        r"\s*[:#=|,-]?\s*)"
        r"(?P<value>(?=[A-Z0-9-]{4,40}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]+)",
        re.I,
    )
    _mandate_inline = re.compile(
        r"(?P<label>\b(?:mandatsref|mandate\s+(?:reference|ref\.?|id)|creditor-id|"
        r"glaeubiger-id|gläubiger-id)\s*[:#=|,-]?\s*)"
        r"(?P<value>[A-Z0-9][A-Z0-9-]{5,63})",
        re.I,
    )
    _creditor_inline = re.compile(
        r"(?P<label>\b(?:(?:SEPA\s+)?creditor(?:\s+(?:identifier|id))?|"
        r"glaeubiger-id|gläubiger-id)\s*[:#=|,-]?\s*)"
        r"(?P<value>[A-Z]{2}\d{2}[A-Z0-9]{3,31})",
        re.I,
    )
    _payment_path_id = re.compile(
        r"(?P<label>\b(?:UPI/(?:P2M|P2P)|IMPS/P2A)/)(?P<value>\d{10,24})(?=/)",
        re.I,
    )
    _ibft_code = re.compile(
        r"(?P<label>\bIBFT\s+CR\s+)(?P<value>[A-Z0-9-]{6,20})",
        re.I,
    )
    _masked_account_after_ifsc = re.compile(
        r"(?P<label>/[A-Z]{4}0[A-Z0-9]{6}/)(?P<value>[X*\u2022]{2,}\d{4})",
        re.I,
    )
    _customer_domain = re.compile(
        r"(?P<label>\b(?:(?:customer|client|personal|account)\s+)?domain\s*"
        r"[:#=|,-]?\s*)(?P<value>(?:[A-Z0-9-]+\.)+[A-Z]{2,63})",
        re.I,
    )
    _long_numeric_id = re.compile(r"(?<![\d.,])\d{10,24}(?![\d.,])")
    _long_alnum_id = re.compile(
        r"(?<![A-Z0-9-])(?=[A-Z0-9-]{12,40}(?![A-Z0-9-]))"
        r"(?=[A-Z0-9-]*[A-Z])(?=(?:[A-Z0-9-]*\d){6})[A-Z0-9-]+",
        re.I,
    )
    _reference_field = re.compile(
        r"(?im)^(?P<label>\s*(?:reference|ref\.?|trace|transaction\s+id|txn\s+id|confirmation)"
        r"(?:\s+(?:number|no\.?|id))?(?:\s*[:#=|-]\s*|\t+|\s{2,}))"
        r"(?P<value>(?=[A-Z0-9-]{8,64}\s*$)(?=.*\d)[A-Z0-9-]+)\s*$"
    )
    _cnic_field = re.compile(
        r"(?P<label>\bCNIC\s*[:#=|,-]?\s*)"
        r"(?P<value>\d{5}(?:[- ]?\d{7}[- ]?\d))",
        re.I,
    )
    _ssn_field = re.compile(
        r"(?P<label>\bSSN(?:\s+on\s+file)?\s*[:#=|,-]?\s*)"
        r"(?P<value>\d{3}(?:[- ]?\d{2}[- ]?\d{4}))",
        re.I,
    )
    _sin_field = re.compile(
        r"(?P<label>\bSIN\s*[:#=|,-]?\s*)"
        r"(?P<value>\d{3}(?:[- ]?\d{3}[- ]?\d{3}))",
        re.I,
    )
    _nino_field = re.compile(
        r"(?P<label>\b(?:NINO|NI\s+number|national\s+insurance\s+number)"
        r"\s*[:#=|,-]?\s*)"
        r"(?P<value>[A-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]?)",
        re.I,
    )
    _national_id_field = re.compile(
        r"(?im)^(?P<label>\s*(?:CNIC|SSN(?:\s+on\s+file)?|SIN|NINO|NI\s+number|"
        r"national\s+insurance\s+number|PAN|Aadhaar|Steuer-ID|national\s+id|"
        r"government\s+id|passport(?:\s+no\.?)?|tax\s+id)"
        r"(?:\s*[:#=|-]\s*|\t+|\s{2,}))"
        r"(?P<value>\[REDACTED_[A-Z_]+\]|[A-Z0-9][A-Z0-9 -]{4,39})\s*$"
    )
    _address_field = re.compile(
        r"(?im)^(?P<label>\s*(?:(?:home|customer|residential|mailing|billing)\s+address|"
        r"address|anschrift|adresse|dirección|direccion)"
        r"(?:\s*[:#=|-]\s*|\t+|\s{2,}))"
        r"(?P<value>\S(?:.{2,200}\S)?)$"
    )
    _postal_address = re.compile(
        r"(?im)^(?P<value>\s*\d{1,6}\s+[A-Z0-9.' -]{2,80}\s+"
        r"(?:street|st\.?|road|rd\.?|avenue|ave\.?|boulevard|blvd\.?|lane|ln\.?|drive|dr\.?|"
        r"court|ct\.?|way|close|crescent|highway|hwy\.?)"
        r"(?:\s*,\s*[A-Z .'-]{2,50}){1,2}\s*,?\s*"
        r"(?:[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}|\d{5}(?:-\d{4})?|"
        r"[A-Z]\d[A-Z]\s*\d[A-Z]\d)\s*)$",
        re.I,
    )

    def __init__(self, default_phone_region: str = "PK") -> None:
        self.default_phone_region = default_phone_region.upper()

    def scrub(self, raw_text: str) -> ScrubResult:
        text = normalize_text(raw_text)
        counts: Counter[str] = Counter()

        def replace(
            pattern: re.Pattern[str], category: str, validator: Callable[[str], bool] | None = None
        ) -> None:
            nonlocal text

            def callback(match: re.Match[str]) -> str:
                value = match.group(1) if match.lastindex else match.group(0)
                if validator is not None and not validator(value):
                    return match.group(0)
                counts[category] += 1
                return PLACEHOLDERS[category]

            text = pattern.sub(callback, text)

        def replace_field(
            pattern: re.Pattern[str],
            category: str,
            validator: Callable[[str], bool] | None = None,
            *,
            normalize_placeholder: bool = False,
        ) -> None:
            nonlocal text

            def callback(match: re.Match[str]) -> str:
                value = match.group("value").strip()
                if value.startswith("[REDACTED_") and (
                    value == PLACEHOLDERS[category]
                    or not normalize_placeholder
                    or value != PLACEHOLDERS["card"]
                ):
                    return match.group(0)
                if validator is not None and not validator(value):
                    return match.group(0)
                counts[category] += 1
                suffix = match.groupdict().get("suffix", "")
                return f"{match.group('label')}{PLACEHOLDERS[category]}{suffix}"

            text = pattern.sub(callback, text)

        replace(self._email, "email")
        replace(self._payment_handle, "payment_handle")
        replace_field(self._at_payment_handle, "payment_handle")
        replace_field(self._creditor_inline, "creditor_id")

        # Strong field context takes precedence over broad identifier shapes. A
        # transaction token can legitimately begin with characters that resemble
        # an IBAN country/check prefix.
        replace_field(
            self._transaction_id_list,
            "transaction_id",
            normalize_placeholder=True,
        )
        replace_field(
            self._transaction_id_inline,
            "transaction_id",
            normalize_placeholder=True,
        )

        # Do not require an IBAN checksum here. Statements and OCR output can contain
        # a single damaged character, but the syntactic identifier is still private.
        replace(self._iban, "iban")
        replace(self._cnic, "cnic")
        replace(self._ssn, "ssn")
        replace(self._sin, "sin", is_canadian_sin_valid)
        replace(self._nino, "nino", is_nino_valid)
        replace(self._aadhaar, "national_id", is_aadhaar_valid)
        replace(self._pan, "national_id")
        replace_field(self._cnic_field, "cnic")
        replace_field(self._ssn_field, "ssn")
        replace_field(self._sin_field, "sin", is_canadian_sin_valid)
        replace_field(self._nino_field, "nino", is_nino_valid)
        replace_field(self._national_id_field, "national_id")

        # Protect complete address lines before looking for unlabelled delimited
        # BICs. A city name can otherwise be syntactically indistinguishable from
        # an 8/11-character BIC (for example, its middle letters may form a valid
        # ISO country code).
        replace_field(self._address_field, "address")
        replace(self._postal_address, "address")

        # Account and wallet context must run before generic phone/card handling.
        # Unlike cards, masked bank and wallet suffixes are not permitted to remain.
        replace_field(
            self._masked_account_after_ifsc,
            "account_id",
            normalize_placeholder=True,
        )
        replace_field(self._linked_bank_mask, "account_id")
        replace_field(self._masked_bank_account, "account_id")
        replace_field(self._bank_identifier, "account_id")
        replace_field(self._wallet_account_inline, "account_id")
        replace_field(self._wallet_field, "wallet_id")
        replace_field(self._wallet_mask, "wallet_id")
        replace_field(self._institution_token, "wallet_id")
        replace_field(self._account_inline, "account", normalize_placeholder=True)
        replace_field(self._label_value, "account", self._is_account_value)

        replace_field(self._routing_field, "routing")
        replace_field(self._sort_field, "sort_code")
        replace_field(self._swift_field, "swift")
        replace_field(self._swift_delimited, "swift", self._is_swift_value)
        replace(self._ifsc, "ifsc")
        replace_field(self._transit_field, "transit")
        replace_field(self._institution_field, "institution")
        replace_field(self._micr_field, "micr")
        replace_field(self._blz_field, "routing")
        replace_field(self._branch_code, "branch_code")
        replace_field(self._branch_code_parenthesized, "branch_code")

        replace_field(self._phone_field, "phone")
        replace(self._pk_phone, "phone")
        replace_field(self._card_expiry, "card_expiry")
        replace(self._ipv4, "ip", self._is_ipv4_valid)

        replace_field(self._consumer_inline, "consumer_number")
        replace_field(self._trace_inline, "trace_id", normalize_placeholder=True)
        replace_field(self._ft_identifier, "transaction_id", normalize_placeholder=True)
        replace_field(self._payment_path_id, "transaction_id")
        replace_field(self._reference_inline, "reference", normalize_placeholder=True)
        replace_field(self._reference_field, "reference", normalize_placeholder=True)
        replace_field(self._order_inline, "order_id", self._is_long_contextual_identifier)
        replace_field(self._invoice_inline, "invoice_id")
        replace_field(self._instrument_inline, "cheque_number")
        replace_field(self._warrant_inline, "reference")
        replace_field(self._mandate_inline, "reference")
        replace_field(self._ibft_code, "reference")
        replace_field(self._customer_domain, "customer_domain")

        replace_field(self._card_field, "card", self._is_exposed_card_value)
        text = self._redact_cards(text, counts)
        text = self._redact_phones(text, counts)

        # Fail closed for long identifiers that lack a reliable label or whose
        # context was damaged by OCR. These patterns require many digits and do
        # not match dates, times, amounts, balances, currencies, or plain words.
        replace(self._long_alnum_id, "reference")
        replace(self._long_numeric_id, "reference", self._is_unlabelled_numeric_identifier)

        return ScrubResult(
            text=normalize_text(text),
            redaction_count=sum(counts.values()),
            categories=dict(sorted(counts.items())),
        )

    @staticmethod
    def _is_account_value(value: str) -> bool:
        compact = compact_alnum(value)
        return 6 <= len(compact) <= 34 and any(character.isdigit() for character in compact)

    @staticmethod
    def _is_ipv4_valid(value: str) -> bool:
        try:
            return all(0 <= int(part) <= 255 for part in value.split("."))
        except ValueError:
            return False

    @staticmethod
    def _is_swift_value(value: str) -> bool:
        """Validate an unlabelled BIC without mistaking words such as TRANSFER.

        Explicit SWIFT/BIC fields are redacted without validation. For delimited
        tokens, the ISO country-code positions must map to a supported region.
        """
        compact = value.strip().upper()
        country_code = compact[4:6]
        return bool(
            re.fullmatch(r"[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?", compact)
            and (country_code in phonenumbers.SUPPORTED_REGIONS or country_code == "XK")
        )

    @staticmethod
    def _is_long_contextual_identifier(value: str) -> bool:
        """Require eight identifier characters, excluding visual separators."""
        return len(compact_alnum(value)) >= 8

    @staticmethod
    def _is_unlabelled_numeric_identifier(value: str) -> bool:
        """Do not override the checksum decision for an unlabelled Aadhaar candidate."""
        digits = digits_only(value)
        return not (len(digits) == 12 and digits[0] in "23456789")

    @staticmethod
    def _is_exposed_card_value(value: str) -> bool:
        digit_count = len(digits_only(value))
        has_mask = bool(re.search(r"[Xx*\u2022]", value))
        return digit_count > 4 if has_mask else 13 <= digit_count <= 19 and is_luhn_valid(value)

    def _redact_cards(self, text: str, counts: Counter[str]) -> str:
        def callback(match: re.Match[str]) -> str:
            candidate = match.group(0).strip()
            compact = re.sub(r"[\s-]", "", candidate)
            if re.fullmatch(r"[Xx*\u2022]{2,}\d{4}", compact):
                prefix = text[max(0, match.start() - 40) : match.start()]
                explicit_card = bool(
                    re.search(
                        r"(?:\bcard|\bvisa|\bmastercard|\bamex|\bcredit[ -]?card|"
                        r"\bdebit[ -]?card)\b[^\n]{0,32}$",
                        prefix,
                        re.I,
                    )
                )
                if explicit_card:
                    return match.group(0)
                counts["account_id"] += 1
                return PLACEHOLDERS["account_id"]
            has_mask = bool(re.search(r"[Xx*\u2022]", compact))
            digit_count = len(digits_only(compact))
            should_redact = (has_mask and digit_count > 4) or (
                not has_mask and 13 <= digit_count <= 19 and is_luhn_valid(compact)
            )
            if not should_redact:
                return match.group(0)
            counts["card"] += 1
            return PLACEHOLDERS["card"]

        return self._card_candidate.sub(callback, text)

    def _redact_phones(self, text: str, counts: Counter[str]) -> str:
        matches = list(phonenumbers.PhoneNumberMatcher(text, self.default_phone_region))
        for match in reversed(matches):
            candidate = match.raw_string
            digits = digits_only(candidate)
            if len(digits) < 7 or re.search(r"[A-Z_]", candidate, re.I):
                continue
            prefix = text[max(0, match.start - 24) : match.start]
            has_phone_context = bool(
                re.search(r"(?:phone|mobile|telephone|tel|contact)\s*[:#-]?\s*$", prefix, re.I)
            )
            if not candidate.lstrip().startswith("+") and not has_phone_context:
                continue
            if not phonenumbers.is_valid_number(match.number):
                continue
            text = text[: match.start] + PLACEHOLDERS["phone"] + text[match.end :]
            counts["phone"] += 1
        return text


def scrub_json_strings(value: object, scrubber: PIIScrubber) -> object:
    if isinstance(value, str):
        return scrubber.scrub(value).text
    if isinstance(value, list):
        return [scrub_json_strings(item, scrubber) for item in value]
    if isinstance(value, dict):
        return {str(key): scrub_json_strings(item, scrubber) for key, item in value.items()}
    return value
