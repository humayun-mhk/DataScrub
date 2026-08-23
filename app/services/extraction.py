from __future__ import annotations

import csv
import io
import zipfile
from dataclasses import dataclass

from docx import Document
from docx.table import Table
from pypdf import PdfReader

from app.services.validators import normalize_text

SUPPORTED_EXTENSIONS = frozenset({".pdf", ".docx", ".csv", ".txt"})


class ExtractionError(ValueError):
    """Base exception whose message never contains document content."""


class UnsupportedFileError(ExtractionError):
    pass


class EncryptedFileError(ExtractionError):
    pass


class CorruptFileError(ExtractionError):
    pass


class EmptyDocumentError(ExtractionError):
    pass


class DocumentLimitError(ExtractionError):
    pass


class OCRUnavailableError(ExtractionError):
    pass


@dataclass(frozen=True, slots=True)
class ExtractedDocument:
    text: str
    format: str
    used_ocr: bool = False


class DocumentExtractor:
    def __init__(
        self,
        *,
        max_pdf_pages: int = 200,
        max_document_chars: int = 500_000,
        max_docx_uncompressed_bytes: int = 100 * 1024 * 1024,
        ocr_enabled: bool = True,
        ocr_language: str = "eng",
    ) -> None:
        self.max_pdf_pages = max_pdf_pages
        self.max_document_chars = max_document_chars
        self.max_docx_uncompressed_bytes = max_docx_uncompressed_bytes
        self.ocr_enabled = ocr_enabled
        self.ocr_language = ocr_language

    def extract(self, content: bytes, extension: str) -> ExtractedDocument:
        normalized_extension = extension.lower()
        if normalized_extension not in SUPPORTED_EXTENSIONS:
            raise UnsupportedFileError(f"Unsupported extension: {normalized_extension or '[none]'}")
        if not content:
            raise EmptyDocumentError("The input file is empty")

        if normalized_extension == ".pdf":
            text, used_ocr = self._extract_pdf(content)
        elif normalized_extension == ".docx":
            text = self._extract_docx(content)
            used_ocr = False
        elif normalized_extension == ".csv":
            text = self._extract_csv(content)
            used_ocr = False
        else:
            text = self._decode_text(content)
            used_ocr = False

        text = normalize_text(text)
        if not text:
            raise EmptyDocumentError("No readable text was found")
        if len(text) > self.max_document_chars:
            raise DocumentLimitError("Extracted text exceeds MAX_DOCUMENT_CHARS")
        return ExtractedDocument(text=text, format=normalized_extension[1:], used_ocr=used_ocr)

    @staticmethod
    def _decode_text(content: bytes) -> str:
        if b"\x00" in content:
            raise CorruptFileError("Text input appears to be binary")
        for encoding in ("utf-8-sig", "cp1252"):
            try:
                return content.decode(encoding)
            except UnicodeDecodeError:
                continue
        raise CorruptFileError("Text encoding is not supported")

    def _extract_csv(self, content: bytes) -> str:
        decoded = self._decode_text(content)
        try:
            sample = decoded[:8192]
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        try:
            rows = list(csv.reader(io.StringIO(decoded), dialect=dialect, strict=True))
        except (csv.Error, UnicodeError) as exc:
            raise CorruptFileError("CSV structure is invalid") from exc
        if not rows or not any(any(cell.strip() for cell in row) for row in rows):
            raise EmptyDocumentError("CSV contains no values")
        return "\n".join("\t".join(cell.strip() for cell in row) for row in rows)

    def _extract_docx(self, content: bytes) -> str:
        buffer = io.BytesIO(content)
        if not zipfile.is_zipfile(buffer):
            raise CorruptFileError("DOCX package is invalid")
        buffer.seek(0)
        try:
            with zipfile.ZipFile(buffer) as archive:
                entries = archive.infolist()
                if len(entries) > 10_000:
                    raise DocumentLimitError("DOCX package contains too many entries")
                if sum(entry.file_size for entry in entries) > self.max_docx_uncompressed_bytes:
                    raise DocumentLimitError("DOCX uncompressed size exceeds the safety limit")
            buffer.seek(0)
            document = Document(buffer)
        except DocumentLimitError:
            raise
        except (ValueError, KeyError, zipfile.BadZipFile) as exc:
            raise CorruptFileError("DOCX package is corrupt") from exc

        blocks: list[str] = []
        try:
            for item in document.iter_inner_content():
                if isinstance(item, Table):
                    for row in item.rows:
                        blocks.append("\t".join(cell.text.strip() for cell in row.cells))
                else:
                    blocks.append(item.text.rstrip())
        except AttributeError:  # pragma: no cover - compatibility with older python-docx
            blocks.extend(paragraph.text.rstrip() for paragraph in document.paragraphs)
            for table in document.tables:
                for row in table.rows:
                    blocks.append("\t".join(cell.text.strip() for cell in row.cells))
        return "\n".join(blocks)

    def _extract_pdf(self, content: bytes) -> tuple[str, bool]:
        try:
            reader = PdfReader(io.BytesIO(content), strict=True)
            if reader.is_encrypted:
                raise EncryptedFileError("Encrypted PDFs are not supported")
            if not reader.pages:
                raise EmptyDocumentError("PDF has no pages")
            if len(reader.pages) > self.max_pdf_pages:
                raise DocumentLimitError("PDF exceeds MAX_PDF_PAGES")
            page_text: list[str] = []
            blank_pages: list[int] = []
            for index, page in enumerate(reader.pages):
                try:
                    extracted = page.extract_text(extraction_mode="layout") or ""
                except TypeError:  # pragma: no cover - older pypdf compatibility
                    extracted = page.extract_text() or ""
                if extracted.strip():
                    page_text.append(extracted.rstrip())
                else:
                    page_text.append("")
                    blank_pages.append(index)
        except (EncryptedFileError, EmptyDocumentError, DocumentLimitError):
            raise
        except Exception as exc:
            raise CorruptFileError("PDF is corrupt or unreadable") from exc

        used_ocr = False
        if blank_pages:
            if not self.ocr_enabled and len(blank_pages) == len(page_text):
                raise OCRUnavailableError("PDF has no text layer and local OCR is disabled")
            if self.ocr_enabled:
                ocr_text = self._ocr_pdf_pages(content, blank_pages)
                for page_index, text in ocr_text.items():
                    page_text[page_index] = text
                    used_ocr = used_ocr or bool(text.strip())

        rendered = [
            f"[Page {index}]\n{text}"
            for index, text in enumerate(page_text, start=1)
            if text.strip()
        ]
        if not rendered:
            raise EmptyDocumentError("PDF contains no readable text, including after local OCR")
        return "\n\n".join(rendered), used_ocr

    def _ocr_pdf_pages(self, content: bytes, page_indexes: list[int]) -> dict[int, str]:
        try:
            import fitz  # type: ignore[import-untyped]
            import pytesseract  # type: ignore[import-untyped]
            from PIL import Image
        except ImportError as exc:  # pragma: no cover - dependencies are part of production image
            raise OCRUnavailableError("Local OCR dependencies are unavailable") from exc

        results: dict[int, str] = {}
        try:
            with fitz.open(stream=content, filetype="pdf") as document:
                for index in page_indexes:
                    page = document.load_page(index)
                    pixmap = page.get_pixmap(matrix=fitz.Matrix(2, 2), alpha=False)
                    image = Image.frombytes("RGB", (pixmap.width, pixmap.height), pixmap.samples)
                    results[index] = pytesseract.image_to_string(image, lang=self.ocr_language)
        except pytesseract.TesseractNotFoundError as exc:
            raise OCRUnavailableError("Tesseract is not installed or not executable") from exc
        except OCRUnavailableError:
            raise
        except Exception as exc:
            raise CorruptFileError("Local OCR could not process the PDF") from exc
        return results
