"""COINBREAKER — report generation: JSON, HTML, PDF (ReportLab)."""
import html as html_lib
import io
import json
from datetime import datetime, timezone


def build_report_data(assessment, findings, test_results, audit_rows):
    return {
        "tool": "coinbreaker",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "assessment": {
            "id": assessment.id, "scope_id": assessment.scope_id,
            "target_type": assessment.target_type,
            "target_ref": assessment.target_ref,
            "status": assessment.status, "progress": assessment.progress,
            "summary": json.loads(assessment.summary or "{}"),
        },
        "counts_by_severity": _counts(findings),
        "findings": [{
            "rule_id": f.rule_id, "name": f.name, "severity": f.severity,
            "cvss": f.cvss, "owasp": f.owasp, "file": f.file,
            "location": f.location, "evidence": f.evidence,
            "explanation": f.explanation, "status": f.status,
        } for f in findings],
        "test_results": [{
            "module": t.module, "name": t.name, "status": t.status,
            "reproducible": t.reproducible, "reasoning": t.reasoning,
            "request": json.loads(t.request or "{}"),
            "response": json.loads(t.response or "{}"),
        } for t in test_results],
        "audit": [{"actor": a.actor, "action": a.action, "target": a.target,
                   "detail": a.detail,
                   "at": a.created_at.isoformat() if a.created_at else None}
                  for a in audit_rows],
        "honesty_note": "Findings are Theoretical until a controlled "
                        "proof-of-exploit reproduces them. Test results marked "
                        "Confirmed reproduced at least once with stored "
                        "request/response evidence.",
    }


def _counts(findings):
    c = {}
    for f in findings:
        c[f.severity] = c.get(f.severity, 0) + 1
    return c


def render_html(data: dict) -> str:
    a = data["assessment"]
    rows = "".join(
        f"<tr><td>{html_lib.escape(f['severity'])}</td>"
        f"<td>{html_lib.escape(f['rule_id'])}</td>"
        f"<td>{html_lib.escape(f['name'])}</td>"
        f"<td>{f['cvss']}</td><td>{html_lib.escape(f['owasp'])}</td>"
        f"<td>{html_lib.escape(f['evidence'])}</td>"
        f"<td>{html_lib.escape(f['status'])}</td></tr>"
        for f in data["findings"])
    trows = "".join(
        f"<tr><td>{html_lib.escape(t['module'])}</td>"
        f"<td>{html_lib.escape(t['name'])}</td>"
        f"<td>{html_lib.escape(t['status'])}</td>"
        f"<td>{t['reproducible']}</td>"
        f"<td>{html_lib.escape(t['reasoning'])}</td></tr>"
        for t in data["test_results"])
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>COINBREAKER Report — {html_lib.escape(a['id'])}</title>
<style>body{{font-family:sans-serif;background:#111;color:#eee;margin:2em}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #444;padding:6px;text-align:left}}
h1,h2{{color:#c9a227}}</style></head><body>
<h1>COINBREAKER Penetration Test Report</h1>
<p>Assessment <b>{html_lib.escape(a['id'])}</b> — {html_lib.escape(a['target_type'])}:
{html_lib.escape(a['target_ref'])} — status {html_lib.escape(a['status'])}</p>
<p>Generated {html_lib.escape(data['generated_utc'])}</p>
<h2>Findings ({len(data['findings'])}) — {html_lib.escape(json.dumps(data['counts_by_severity']))}</h2>
<table><tr><th>Severity</th><th>Rule</th><th>Name</th><th>CVSS</th><th>OWASP</th><th>Evidence</th><th>Status</th></tr>{rows}</table>
<h2>Test results ({len(data['test_results'])})</h2>
<table><tr><th>Module</th><th>Test</th><th>Status</th><th>Reproducible</th><th>Reasoning</th></tr>{trows}</table>
<p><i>{html_lib.escape(data['honesty_note'])}</i></p></body></html>"""


def render_pdf(data: dict) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from reportlab.lib import colors

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4)
    styles = getSampleStyleSheet()
    story = [Paragraph("COINBREAKER Penetration Test Report", styles["Title"]),
             Paragraph(f"Assessment {data['assessment']['id']} — "
                       f"{data['assessment']['target_type']}: "
                       f"{data['assessment']['target_ref']} — "
                       f"status {data['assessment']['status']}", styles["Normal"]),
             Paragraph(f"Generated {data['generated_utc']}", styles["Normal"]),
             Spacer(1, 12),
             Paragraph(f"Findings: {len(data['findings'])} — "
                       f"{json.dumps(data['counts_by_severity'])}", styles["Heading2"])]
    if data["findings"]:
        table_data = [["Severity", "Rule", "Name", "CVSS", "Status"]] + [
            [f["severity"], f["rule_id"], f["name"][:60], str(f["cvss"]), f["status"]]
            for f in data["findings"]]
        t = Table(table_data, repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey)]))
        story += [t, Spacer(1, 12)]
    story.append(Paragraph(f"Test results: {len(data['test_results'])}", styles["Heading2"]))
    if data["test_results"]:
        table_data = [["Module", "Test", "Status", "Reproducible"]] + [
            [t["module"], t["name"][:70], t["status"], str(t["reproducible"])]
            for t in data["test_results"]]
        t = Table(table_data, repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey)]))
        story.append(t)
    story.append(Spacer(1, 12))
    story.append(Paragraph(data["honesty_note"], styles["Normal"]))
    doc.build(story)
    return buf.getvalue()
