# The text of a PDF in the layout of its pages (columns stay apart by blanks) on stdout: python3 pdf-text.py <file.pdf>
# Used by type=panw-data for the price list (PanwDataLicences::pdfText). Exit code 3: the module pypdf is not installed
import logging
import sys

try:
    from pypdf import PdfReader
except ImportError:
    print("the Python module 'pypdf' is not installed", file=sys.stderr)
    sys.exit(3)

# notes about details of the file are no errors
logging.getLogger('pypdf').setLevel(logging.CRITICAL)

try:
    for page in PdfReader(sys.argv[1]).pages:
        text = page.extract_text(extraction_mode='layout', layout_mode_space_vertically=False)
        sys.stdout.buffer.write((text + '\f').encode('utf-8', 'replace'))
except Exception as e:
    print(f"{type(e).__name__}: {e}", file=sys.stderr)
    sys.exit(1)
