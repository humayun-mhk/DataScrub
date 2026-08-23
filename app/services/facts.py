from __future__ import annotations

import re
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.services.leak_detection import ResidualPIIScanner

CurrencyCode = str
TransactionKind = Literal["income", "spending", "unknown"]

_FILE_HEADER = re.compile(r"^---- File: (?P<file>.+) ----$")
_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b")
_SKIP_AMOUNT_CONTEXT = re.compile(
    r"\b(?:balance|available|opening|closing|total|subtotal|limit|credit\s+limit)\b", re.I
)
_INCOME_CONTEXT = re.compile(r"\b(?:salary|payroll|deposit|credit|income|refund|interest)\b", re.I)
_SPENDING_CONTEXT = re.compile(
    r"\b(?:debit|withdrawal|purchase|payment|fee|charge|subscription|transfer\s+out)\b", re.I
)
_AMOUNT_PATTERNS = (
    re.compile(
        r"(?P<currency>USD|EUR|GBP|PKR|CAD|AUD|INR|AED|\$|€|£|Rs\.?)\s*"
        r"(?P<amount>[-+]?\(?\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?\)?)",
        re.I,
    ),
    re.compile(
        r"(?P<amount>[-+]?\(?\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?\)?)\s*"
        r"(?P<currency>USD|EUR|GBP|PKR|CAD|AUD|INR|AED|\$|€|£|Rs\.?)",
        re.I,
    ),
)
_CURRENCY_NORMALIZATION = {
    "$": "USD",
    "€": "EUR",
    "£": "GBP",
    "RS": "PKR",
    "RS.": "PKR",
}


class EvidenceItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    file: str
    line: int = Field(ge=1)
    text: str
    currency: str
    amount: float
    kind: TransactionKind
    merchant: str


class CurrencyAggregate(BaseModel):
    income_total: float = 0
    spending_total: float = 0
    transaction_count: int = 0
    income_count: int = 0
    spending_count: int = 0


class MerchantSummary(BaseModel):
    merchant: str
    currency: str
    count: int
    total_spending: float = 0
    evidence_ids: list[str]


class StatementFacts(BaseModel):
    evidence: list[EvidenceItem]
    aggregates: dict[str, CurrencyAggregate]
    merchant_summaries: list[MerchantSummary]


def parse_statement_facts(
    combined_safe_text: str, scanner: ResidualPIIScanner, *, max_evidence: int = 250
) -> StatementFacts:
    scanner.assert_safe(combined_safe_text)
    current_file = "unknown"
    evidence: list[EvidenceItem] = []
    for line_number, raw_line in enumerate(combined_safe_text.splitlines(), start=1):
        line = raw_line.strip()
        header = _FILE_HEADER.match(line)
        if header:
            current_file = header.group("file")
            continue
        if not line or _SKIP_AMOUNT_CONTEXT.search(line):
            continue
        parsed = _parse_line(line)
        if parsed is None:
            continue
        currency, amount, kind, merchant = parsed
        evidence_id = f"ev{len(evidence) + 1:04d}"
        evidence.append(
            EvidenceItem(
                id=evidence_id,
                file=current_file,
                line=line_number,
                text=line,
                currency=currency,
                amount=float(amount),
                kind=kind,
                merchant=merchant,
            )
        )
        if len(evidence) >= max_evidence:
            break

    facts = StatementFacts(
        evidence=evidence,
        aggregates=_aggregate_by_currency(evidence),
        merchant_summaries=_merchant_summaries(evidence),
    )
    scanner.assert_safe(facts.model_dump_json())
    return facts


def evidence_id_set(facts: StatementFacts) -> set[str]:
    return {item.id for item in facts.evidence}


def numeric_claim_allowed(
    facts: StatementFacts, *, metric: str, currency: str, amount: float
) -> bool:
    aggregate = facts.aggregates.get(currency.upper())
    if aggregate is None:
        return False
    expected: float | None = None
    if metric == "income_total":
        expected = aggregate.income_total
    elif metric == "spending_total":
        expected = aggregate.spending_total
    elif metric == "transaction_count":
        expected = float(aggregate.transaction_count)
    elif metric == "income_count":
        expected = float(aggregate.income_count)
    elif metric == "spending_count":
        expected = float(aggregate.spending_count)
    if expected is None:
        return False
    return Decimal(str(expected)).quantize(Decimal("0.01")) == Decimal(str(amount)).quantize(
        Decimal("0.01")
    )


def _parse_line(line: str) -> tuple[str, Decimal, TransactionKind, str] | None:
    for pattern in _AMOUNT_PATTERNS:
        match = pattern.search(line)
        if match is None:
            continue
        currency = _normalize_currency(match.group("currency"))
        try:
            amount = _parse_decimal(match.group("amount"))
        except InvalidOperation:
            continue
        kind = _transaction_kind(line, amount)
        merchant = _merchant_from_line(line, match.span())
        return currency, abs(amount), kind, merchant
    return None


def _normalize_currency(value: str) -> str:
    compact = value.strip().upper()
    return _CURRENCY_NORMALIZATION.get(compact, compact)


def _parse_decimal(value: str) -> Decimal:
    negative = value.startswith("-") or (value.startswith("(") and value.endswith(")"))
    cleaned = value.strip("()+").replace(",", "")
    amount = Decimal(cleaned.lstrip("-")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return -amount if negative else amount


def _transaction_kind(line: str, amount: Decimal) -> TransactionKind:
    if amount < 0 or _SPENDING_CONTEXT.search(line):
        return "spending"
    if _INCOME_CONTEXT.search(line):
        return "income"
    return "spending"


def _merchant_from_line(line: str, amount_span: tuple[int, int]) -> str:
    before = line[: amount_span[0]]
    after = line[amount_span[1] :]
    candidate = _DATE.sub("", before or after)
    candidate = re.sub(
        r"\b(?:debit|credit|purchase|payment|deposit|withdrawal)\b",
        "",
        candidate,
        flags=re.I,
    )
    candidate = re.sub(r"[\t|,;]+", " ", candidate)
    candidate = re.sub(r"\s+", " ", candidate).strip(" -:")
    if not candidate:
        return "uncategorized"
    return candidate[:80]


def _aggregate_by_currency(evidence: list[EvidenceItem]) -> dict[CurrencyCode, CurrencyAggregate]:
    aggregates: dict[str, CurrencyAggregate] = {}
    for item in evidence:
        aggregate = aggregates.setdefault(item.currency, CurrencyAggregate())
        aggregate.transaction_count += 1
        if item.kind == "income":
            aggregate.income_total = _rounded(aggregate.income_total + item.amount)
            aggregate.income_count += 1
        elif item.kind == "spending":
            aggregate.spending_total = _rounded(aggregate.spending_total + item.amount)
            aggregate.spending_count += 1
    return dict(sorted(aggregates.items()))


def _merchant_summaries(evidence: list[EvidenceItem]) -> list[MerchantSummary]:
    grouped: dict[tuple[str, str], MerchantSummary] = {}
    for item in evidence:
        key = (item.currency, item.merchant)
        summary = grouped.setdefault(
            key,
            MerchantSummary(
                merchant=item.merchant,
                currency=item.currency,
                count=0,
                total_spending=0,
                evidence_ids=[],
            ),
        )
        summary.count += 1
        summary.evidence_ids.append(item.id)
        if item.kind == "spending":
            summary.total_spending = _rounded(summary.total_spending + item.amount)
    return sorted(
        grouped.values(),
        key=lambda item: (item.currency, -item.total_spending, item.merchant.lower()),
    )


def _rounded(value: float) -> float:
    return float(Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
