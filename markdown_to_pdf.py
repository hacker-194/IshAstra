#!/usr/bin/env python3
"""
Convert CROSS_QUESTION_REPORT.md to PDF using weasyprint.
"""
import markdown
from weasyprint import HTML, CSS
from weasyprint.text.fonts import FontConfiguration
import os

def main():
    md_file = "CROSS_QUESTION_REPORT.md"
    pdf_file = "CROSS_QUESTION_REPORT.pdf"

    if not os.path.exists(md_file):
        print(f"Error: {md_file} not found")
        return 1

    # Read markdown
    with open(md_file, 'r', encoding='utf-8') as f:
        md_content = f.read()

    # Convert to HTML
    html_content = markdown.markdown(
        md_content,
        extensions=[
            'markdown.extensions.tables',
            'markdown.extensions.fenced_code',
            'markdown.extensions.codehilite',
            'markdown.extensions.toc',
            'markdown.extensions.attr_list',
        ]
    )

    # Add styling
    styled_html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Cross-Question Research Report: IshAstra Authorization-First Security Assessment Platform</title>
    <style>
        @page {{
            size: A4;
            margin: 2.5cm 2cm;
            @top-center {{
                content: "Cross-Question Research Report: IshAstra";
                font-size: 10pt;
                color: #666;
            }}
            @bottom-center {{
                content: "Page " counter(page) " of " counter(pages);
                font-size: 10pt;
                color: #666;
            }}
        }}

        body {{
            font-family: 'DejaVu Sans', 'Liberation Sans', Arial, sans-serif;
            font-size: 11pt;
            line-height: 1.6;
            color: #222;
            max-width: 100%;
        }}

        h1 {{
            font-size: 24pt;
            color: #1a1a2e;
            border-bottom: 3px solid #2563eb;
            padding-bottom: 0.3em;
            margin-top: 2em;
            page-break-after: avoid;
        }}

        h2 {{
            font-size: 18pt;
            color: #1e3a5f;
            border-bottom: 1px solid #cbd5e1;
            padding-bottom: 0.2em;
            margin-top: 1.8em;
            page-break-after: avoid;
        }}

        h3 {{
            font-size: 14pt;
            color: #2d4a6b;
            margin-top: 1.5em;
            page-break-after: avoid;
        }}

        h4 {{
            font-size: 12pt;
            color: #334155;
            margin-top: 1.2em;
            page-break-after: avoid;
        }}

        p {{
            margin: 0.8em 0;
            text-align: justify;
        }}

        table {{
            border-collapse: collapse;
            width: 100%;
            margin: 1em 0;
            font-size: 9pt;
            page-break-inside: avoid;
        }}

        th, td {{
            border: 1px solid #cbd5e1;
            padding: 6px 8px;
            text-align: left;
            vertical-align: top;
        }}

        th {{
            background-color: #f1f5f9;
            font-weight: 600;
            color: #1e3a5f;
        }}

        tr:nth-child(even) td {{
            background-color: #fafafa;
        }}

        code {{
            font-family: 'DejaVu Sans Mono', 'Liberation Mono', 'Courier New', monospace;
            font-size: 9pt;
            background-color: #f1f5f9;
            padding: 2px 4px;
            border-radius: 3px;
        }}

        pre {{
            background-color: #1e1e1e;
            color: #d4d4d4;
            padding: 1em;
            border-radius: 5px;
            overflow-x: auto;
            font-size: 8.5pt;
            line-height: 1.4;
            page-break-inside: avoid;
        }}

        pre code {{
            background: none;
            padding: 0;
            color: inherit;
            font-size: inherit;
        }}

        blockquote {{
            border-left: 4px solid #2563eb;
            padding-left: 1em;
            margin: 1em 0;
            color: #475569;
            font-style: italic;
            page-break-inside: avoid;
        }}

        a {{
            color: #2563eb;
            text-decoration: none;
        }}

        a:hover {{
            text-decoration: underline;
        }}

        ul, ol {{
            margin: 0.8em 0;
            padding-left: 2em;
        }}

        li {{
            margin: 0.4em 0;
        }}

        hr {{
            border: none;
            border-top: 1px solid #cbd5e1;
            margin: 2em 0;
        }}

        strong {{
            color: #1e3a5f;
        }}

        .verdict-box {{
            border: 2px solid #2563eb;
            border-radius: 8px;
            padding: 1.5em;
            margin: 1.5em 0;
            background: #f0f7ff;
            page-break-inside: avoid.
        }}

        .verdict-box h3 {{
            margin-top: 0;
            color: #1e3a5f;
        }}

        .critical-correction {{
            background: #fef3c7;
            border: 1px solid #f59e0b;
            border-radius: 6px;
            padding: 1em;
            margin: 1em 0.
        }}

        .critical-correction strong {{
            color: #92400e;
        }}
    </style>
</head>
<body>
{html_content}
</body>
</html>
"""

    # Write HTML temp file for debugging
    html_temp = "CROSS_QUESTION_REPORT_temp.html"
    with open(html_temp, 'w', encoding='utf-8') as f:
        f.write(styled_html)

    # Generate PDF
    font_config = FontConfiguration()
    html = HTML(string=styled_html)
    html.write_pdf(pdf_file, font_config=font_config)

    # Clean up temp file
    os.remove(html_temp)

    # Get file size
    size = os.path.getsize(pdf_file)
    print(f"PDF generated: {pdf_file} ({size:,} bytes)")

    return 0

if __name__ == "__main__":
    exit(main())