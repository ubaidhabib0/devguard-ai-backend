"""A small, text-only PDF layout on pydyf; no image decoder or HTML parser."""
from io import BytesIO
import textwrap

from pydyf import Array, Dictionary, PDF, Stream, String

# PDF Letter units. Courier's fixed width keeps long source paths and findings
# within the printable area; headings use its bold variant.
WIDTH, HEIGHT, MARGIN = 612, 792, 48
BODY_WIDTH = WIDTH - 2 * MARGIN
STYLES = {
    "Heading1": ("F2", 21, 27, (0.114, 0.353, 0.263), 0.6),
    "Heading2": ("F2", 15, 20, (0.114, 0.353, 0.263), 0.6),
    "Heading3": ("F2", 12, 16, (0.12, 0.19, 0.25), 0.6),
    "BodyText": ("F1", 10, 14, (0.12, 0.19, 0.25), 0.6),
}


def safe_text(value):
    # Standard PDF WinAnsi fonts cover Western text. Represent other code
    # points using explicit escapes instead of silently losing source data.
    value = str(value).replace("\r\n", "\n").replace("\r", "\n").expandtabs(4)
    value = "".join(c for c in value if c == "\n" or (ord(c) >= 32 and ord(c) != 127))
    return value.encode("cp1252", errors="backslashreplace").decode("cp1252")


def text_line(stream, text, font, size, color, x, y):
    stream.begin_text()
    stream.set_font_size(font, size)
    stream.set_color_rgb(*color)
    stream.set_text_matrix(1, 0, 0, 1, x, y)
    # Hex encoding keeps literal user data completely separate from PDF
    # operators, including parentheses, backslashes and attempted markup.
    encoded = text.encode("cp1252").hex().encode("ascii")
    stream.show_text(b"<" + encoded + b">")
    stream.end_text()


def render_text_report(story):
    pdf = PDF()
    pdf.info.update({"Title": String("DevGuard AI Assessment"), "Author": String("UBIX DevGuard AI")})
    fonts = Dictionary()
    for name, base in (("F1", "/Courier"), ("F2", "/Courier-Bold")):
        font = Dictionary({"Type": "/Font", "Subtype": "/Type1",
                           "BaseFont": base, "Encoding": "/WinAnsiEncoding"})
        pdf.add_object(font)
        fonts[name] = font.reference
    resources = Dictionary({"Font": fonts})
    stream = None
    y = 0
    page_number = 0

    def finish_page():
        if stream is None:
            return
        stream.set_color_rgb(0.85, 0.89, 0.89)
        stream.rectangle(MARGIN, 46, BODY_WIDTH, 1)
        stream.fill()
        text_line(stream, f"UBIX DevGuard AI  |  Page {page_number}", "F1", 9, (0.28, 0.37, 0.4), MARGIN, 30)
        pdf.add_object(stream)
        page = Dictionary({"Type": "/Page", "Parent": pdf.pages.reference,
                           "MediaBox": Array([0, 0, WIDTH, HEIGHT]),
                           "Resources": resources, "Contents": stream.reference})
        pdf.add_page(page)

    def new_page():
        nonlocal stream, y, page_number
        finish_page()
        page_number += 1
        stream = Stream(compress=True)
        stream.set_color_rgb(0.114, 0.353, 0.263)
        stream.rectangle(0, HEIGHT - 8, WIDTH, 8)
        stream.fill()
        text_line(stream, "UBIX  /  DevGuard AI", "F2", 10, (0.114, 0.353, 0.263), MARGIN, HEIGHT - 32)
        y = HEIGHT - 66

    new_page()
    for value, style in story:
        font, size, leading, color, character_width = STYLES[style]
        columns = max(1, int(BODY_WIDTH / (size * character_width)))
        lines = []
        for paragraph in safe_text(value).split("\n"):
            lines.extend(textwrap.wrap(paragraph, width=columns, break_long_words=True,
                                       break_on_hyphens=False) or [""])
        # Avoid orphaning ordinary headings at the bottom of pages.
        if style != "BodyText" and y - leading * min(len(lines) + 1, 3) < 65:
            new_page()
        for line in lines:
            if y < 65:
                new_page()
            text_line(stream, line, font, size, color, MARGIN, y)
            y -= leading
        y -= 5
    finish_page()
    buffer = BytesIO()
    pdf.write(buffer, version=b"1.4")
    return buffer.getvalue()
