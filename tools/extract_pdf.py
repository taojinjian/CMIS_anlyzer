"""Extract text from specific pages of a PDF. Usage: python extract_pdf.py <pdf> <start> <end>"""
import sys
from pypdf import PdfReader

def main():
    pdf, start, end = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    reader = PdfReader(pdf)
    for i in range(start - 1, min(end, len(reader.pages))):
        print(f"===== PDF PAGE {i+1} =====")
        print(reader.pages[i].extract_text())

if __name__ == "__main__":
    main()
