from __future__ import annotations

import argparse
from pathlib import Path

from docx import Document


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate synthetic DataScrub demo statements.")
    parser.add_argument(
        "output_dir",
        nargs="?",
        default=".runtime-temp/demo-statements",
        help="Folder to create demo statements in.",
    )
    args = parser.parse_args(argv)
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    write_txt(output_dir / "demo-statement.txt")
    write_csv(output_dir / "demo-transactions.csv")
    write_docx(output_dir / "demo-card.docx")
    write_pdf(output_dir / "demo-wallet.pdf")

    print(f"Created synthetic demo files in {output_dir}")
    return 0


def write_txt(path: Path) -> None:
    path.write_text(
        "\n".join(
            [
                "Synthetic Checking Statement",
                "Email: demo.person@example.test",
                "Account number: 123456789012",
                "2026-08-01 Netflix.com USD 15.99 debit subscription",
                "2026-08-02 Grocery Mart USD 42.10 debit",
                "2026-08-03 Payroll deposit USD 2500.00 credit",
            ]
        ),
        encoding="utf-8",
    )


def write_csv(path: Path) -> None:
    path.write_text(
        "\n".join(
            [
                "Synthetic Demo Transactions,,,,",
                "Date,Description,Amount,Currency,Type",
                "2026-08-04,Coffee House,6.75,USD,debit",
                "2026-08-05,Netflix.com,15.99,USD,debit",
                "2026-08-06,Refund from Merchant,12.00,USD,credit",
            ]
        ),
        encoding="utf-8",
    )


def write_docx(path: Path) -> None:
    document = Document()
    document.add_paragraph("Synthetic Credit Card Statement")
    document.add_paragraph("Card: 4111 1111 1111 1111")
    table = document.add_table(rows=4, cols=4)
    headers = ["Date", "Merchant", "Amount", "Type"]
    rows = [
        ["2026-08-07", "Office Supply", "USD 88.40", "debit"],
        ["2026-08-08", "Book Store", "USD 24.20", "debit"],
        ["2026-08-09", "Travel Refund", "USD 30.00", "credit"],
    ]
    for column, value in enumerate(headers):
        table.cell(0, column).text = value
    for row_index, row in enumerate(rows, start=1):
        for column, value in enumerate(row):
            table.cell(row_index, column).text = value
    document.save(path)


def write_pdf(path: Path) -> None:
    lines = [
        "Synthetic Wallet Statement",
        "UPI ID: demo.person@upi",
        "2026-08-10 Cloud Storage USD 9.99 debit",
        "2026-08-11 Cafe EUR 8.50 debit",
    ]
    path.write_bytes(simple_pdf(lines))


def simple_pdf(lines: list[str]) -> bytes:
    escaped_lines = [escape_pdf_text(line) for line in lines]
    text_commands = ["BT", "/F1 12 Tf", "72 740 Td"]
    for index, line in enumerate(escaped_lines):
        if index:
            text_commands.append("0 -18 Td")
        text_commands.append(f"({line}) Tj")
    text_commands.append("ET")
    stream = "\n".join(text_commands).encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
        ),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        (
            b"<< /Length "
            + str(len(stream)).encode("ascii")
            + b" >>\nstream\n"
            + stream
            + b"\nendstream"
        ),
    ]
    content = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(content))
        content.extend(f"{index} 0 obj\n".encode("ascii"))
        content.extend(obj)
        content.extend(b"\nendobj\n")
    xref = len(content)
    content.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    content.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        content.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    content.extend(
        (f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").encode(
            "ascii"
        )
    )
    return bytes(content)


def escape_pdf_text(value: str) -> str:
    return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


if __name__ == "__main__":
    raise SystemExit(main())
