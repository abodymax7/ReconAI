"""PDF metadata fingerprint (read-only).

For PDF URLs (or pages: their .pdf links), downloads the PDF (max 5 MB) and reads Producer / Creator / Author /
dates from the info dictionary and XMP. Generator names reveal server-side HTML-to-PDF engines (ABCpdf,
wkhtmltopdf, PhantomJS, headless Chrome/Skia, Prince, DOMPDF, mPDF, iText, Puppeteer, …) — such renderers
are what file-read and SSRF reports target — plus internal usernames and software versions.
"""
import argparse
import re
import ssl
import sys
import time
import urllib.request
from urllib.parse import urljoin, urlsplit

sys.path.append(__file__.rsplit("/", 2)[0])
from helpers.common import CTX, Fetcher, emit, read_inputs  # noqa: E402

FIELDS = ("Producer", "Creator", "Author", "CreationDate", "ModDate", "Title")
RENDERERS = r"abcpdf|wkhtmltopdf|phantomjs|headlesschrome|skia/pdf|chrome|prince|dompdf|mpdf|itext|puppeteer|" \
            r"weasyprint|tcpdf|fpdf|reportlab|aspose|pdfsharp|evo html|selectpdf|ironpdf|gotenberg|qt "


def fetch_bytes(f: Fetcher, url: str) -> bytes:
    wait = f.last + f.delay - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    f.last = time.monotonic()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=f.headers), timeout=20, context=CTX) as r:
            return r.read(5_000_000)
    except Exception:  # noqa: BLE001
        return b""


def pdf_string(raw: bytes) -> str:
    raw = raw.strip()
    if raw.startswith(b"<"):
        try:
            b = bytes.fromhex(raw[1:-1].decode())
            return b.decode("utf-16") if b.startswith(b"\xfe\xff") else b.decode("latin-1")
        except Exception:  # noqa: BLE001
            return ""
    s = raw[1:-1]
    if s.startswith(b"\xfe\xff"):
        try:
            return s.decode("utf-16")
        except Exception:  # noqa: BLE001
            pass
    return s.decode("latin-1").replace("\\(", "(").replace("\\)", ")")


def meta(data: bytes) -> dict:
    out = {}
    for k in FIELDS:
        m = re.search(rb"/" + k.encode() + rb"\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>)", data)
        if m:
            out[k] = pdf_string(m.group(1))[:200]
    for tag in ("pdf:Producer", "xmp:CreatorTool"):
        m = re.search(rb"<" + tag.encode() + rb">([^<]{1,200})</", data)
        if m and tag.split(":")[1] not in out:
            out[tag.split(":")[1]] = m.group(1).decode("latin-1")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-l", required=True)
    ap.add_argument("--rate", type=float, default=5)
    ap.add_argument("--max-pdfs", type=int, default=20)
    ap.add_argument("-H", action="append", default=[])
    a = ap.parse_args()
    f = Fetcher(a.rate, a.H)
    pdfs = []
    for u in read_inputs(a.l):
        if urlsplit(u).path.lower().endswith(".pdf"):
            pdfs.append(u)
        else:
            st, ct, body = f.get(u)
            pdfs += [urljoin(u, h) for h in re.findall(r"""href=["']([^"']+\.pdf(?:\?[^"']*)?)["']""", body or "", re.I)]
    for p in list(dict.fromkeys(pdfs))[: a.max_pdfs]:
        data = fetch_bytes(f, p)
        if not data.startswith(b"%PDF"):
            print(f"[pdf] not a PDF: {p}", file=sys.stderr)
            continue
        m = meta(data)
        gen = " ".join(m.get(k, "") for k in ("Producer", "Creator", "CreatorTool"))
        renderer = re.search(RENDERERS, gen, re.I)
        emit({"url": p, "check": "server-side HTML renderer" if renderer else "pdf metadata",
              "severity": "low" if renderer else "info", "meta": m,
              "evidence": "; ".join(f"{k}: {v}" for k, v in m.items()) or "no metadata"})


if __name__ == "__main__":
    main()
