from io import BytesIO
from html import escape

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


def export_report(assessment):
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, title="DevGuard AI Assessment", author="DevGuard AI")
    styles = getSampleStyleSheet()
    styles["Heading1"].textColor = colors.HexColor("#1d5a43")
    result = assessment.results
    story = []

    def add(value, style="BodyText"):
        safe = "".join(char for char in str(value) if ord(char) >= 32 or char in "\n\t")
        story.append(Paragraph(escape(safe), styles[style]))
        story.append(Spacer(1, 5))

    add("DevGuard AI Assessment", "Heading1")
    add(assessment.project_name, "Heading2")
    add(f"{assessment.source_type.upper()} · {assessment.source_reference}")
    add(f"Assessment ID {assessment.id} · Completed {assessment.completed_at.isoformat()}")
    if result.get("verdict"):
        add(result["verdict"], "Heading2")
        add(f"Reputation: {result['reputation']['status'].replace('_', ' ')}")
    if result.get("score") is not None:
        add(f"Assessment score {result['score']}/100", "Heading2")
        add(result["score_method"])
    for key in ("files", "findings_total", "dependency_count", "final_status"):
        if key in result:
            add(f"{key.replace('_', ' ').title()}: {result[key]}")
    for note in result.get("notes", []):
        add(note)
    if result.get("dependency_intelligence"):
        data = result["dependency_intelligence"]
        add(f"OSV advisory coverage: {data['status'].replace('_', ' ')} · {data['checked']} of {data['eligible']} exact versions checked.")
    if result.get("tls"):
        add(f"TLS: {result['tls']['protocol']} · {result['tls']['cipher']} · Expires {result['tls']['expires']}")
    for step in result.get("redirects", []):
        add(f"HTTP {step['status']} · {step['url']}")
    if result.get("headers"):
        add("Security headers", "Heading2")
        for header, present in result["headers"].items():
            add(f"{header}: {'observed' if present else 'review'}")
    if result.get("cookies"):
        add("Cookies", "Heading2")
        for item in result["cookies"]:
            add(f"{item['name']}: {', '.join(item['missing']) or 'All selected attributes observed'}")
    if result.get("functionality"):
        data = result["functionality"]
        add(f"Functional evidence: {data['test_count']} detected test files", "Heading2")
        for item in data["contracts"]:
            add(f"{item['path']} · {item['paths']} operations paths")
        for item in data["coverage"]:
            add(f"{item['path']} · {item['percent']}% reported coverage")
    add("Findings", "Heading2")
    if not result["findings"]:
        add("No findings were recorded in the checks completed.")
    for item in result["findings"]:
        add(f"{item['severity'].upper()} · {item['title']}", "Heading3")
        if item["location"]:
            add(item["location"])
        add(item["evidence"])
        add(item["recommendation"])
    doc.build(story)
    return buffer.getvalue()
