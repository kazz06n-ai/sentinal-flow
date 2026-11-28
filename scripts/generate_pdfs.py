"""Generate publication-grade PDFs for SentinelFlow:
1. SentinelFlow_Project_Report.pdf
2. SentinelFlow_Code_File.pdf

Uses Markdown + Pygments syntax highlighting + Print CSS -> Headless Edge/Chrome PDF rendering.
"""

import base64
import html
from pathlib import Path
import shutil
import subprocess
import sys

import markdown
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_for_filename, TextLexer
from pypdf import PdfReader

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "data" / "pdf_build"
BUILD_DIR.mkdir(parents=True, exist_ok=True)


def find_browser_exe() -> str:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for path in candidates:
        if Path(path).exists():
            return path
    for name in ("msedge", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    raise RuntimeError("Neither Microsoft Edge nor Google Chrome executable found for PDF printing.")


def img_to_data_uri(path: Path) -> str:
    b64 = base64.b64encode(path.read_bytes()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def md_to_clean_html(md_path: Path) -> str:
    """Read Markdown and normalize inline LaTeX tokens to clean HTML/Unicode before rendering."""
    text = md_path.read_text(encoding="utf-8")
    replacements = [
        ("$$\\text{Macro-F1} = \\frac{1}{K} \\sum_{k=1}^K F1_k$$", "<p><code>Macro-F1 = (1 / K) * &Sigma; F1<sub>k</sub></code></p>"),
        ("$$\\text{Benign FPR} = \\frac{\\text{Benign flows misclassified as Attack}}{\\text{Total Benign flows}}$$", "<p><code>Benign FPR = (Benign misclassified as Attack) / (Total Benign flows)</code></p>"),
        ("$< 100\\text{ ms}$", "&lt; 100 ms"),
        ("$\\mu s$", "&mu;s"),
        ("$\\le 1.0\\%$", "&le; 1.0%"),
        ("$\\ge 0.9623$", "&ge; 0.9623"),
        ("$< 100$", "&lt; 100"),
        ("$\\log(1 + x)$", "<code>log(1 + x)</code>"),
        ("$O(N^2)$", "<code>O(N&sup2;)</code>"),
        ("$[0, 1]$", "<code>[0, 1]</code>"),
        ("\\x96", "–"),
    ]
    for old, new in replacements:
        text = text.replace(old, new)
    return markdown.markdown(text, extensions=["tables", "fenced_code"])


def render_html_to_pdf(html_path: Path, pdf_path: Path, browser_exe: str) -> None:
    file_url = html_path.resolve().as_uri()
    cmd = [
        browser_exe,
        "--headless",
        "--disable-gpu",
        "--no-sandbox",
        "--no-pdf-header-footer",
        "--run-all-compositor-stages-before-draw",
        f"--print-to-pdf={pdf_path.resolve()}",
        file_url,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if res.returncode != 0 or not pdf_path.exists():
        raise RuntimeError(
            f"PDF conversion failed (rc={res.returncode}): {res.stderr}\n{res.stdout}"
        )


def build_project_report_pdf(browser_exe: str) -> Path:
    print("Building SentinelFlow_Project_Report.pdf ...")

    chart_dist = img_to_data_uri(ROOT / "docs/charts/01_class_distribution_log.png")
    chart_corr = img_to_data_uri(ROOT / "docs/charts/02_correlation_heatmap.png")
    chart_cm = img_to_data_uri(ROOT / "docs/charts/03_confusion_matrix.png")
    chart_shap = img_to_data_uri(ROOT / "docs/charts/04_shap_summary.png")

    # Convert detailed markdown docs into styled HTML sections
    threat_html = md_to_clean_html(ROOT / "docs/threat_report.md")
    decisions_html = md_to_clean_html(ROOT / "docs/decisions.md")
    eval_html = md_to_clean_html(ROOT / "docs/eval_protocol.md")
    results_html = md_to_clean_html(ROOT / "docs/results.md")
    zeroday_html = md_to_clean_html(ROOT / "docs/zero_day_report.md")
    analysis_html = md_to_clean_html(ROOT / "docs/analysis_report.md")

    svg_arch = """
    <svg viewBox="0 0 880 310" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:820px;margin:10px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <defs>
        <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
          <path d="M0,0 L8,3 L0,6 Z" fill="#0284c7"/>
        </marker>
      </defs>
      <rect x="10" y="15" width="155" height="72" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
      <text x="87" y="42" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">1. Flow Ingestion</text>
      <text x="87" y="60" text-anchor="middle" font-size="10" fill="#334155">CICIDS2017 CSVs</text>
      <text x="87" y="74" text-anchor="middle" font-size="10" fill="#334155">Clean &amp; Dedupe</text>

      <line x1="165" y1="51" x2="205" y2="51" stroke="#0284c7" stroke-width="1.8" marker-end="url(#arrow)"/>

      <rect x="207" y="15" width="165" height="72" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
      <text x="289" y="42" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">2. Storage &amp; SQL</text>
      <text x="289" y="60" text-anchor="middle" font-size="10" fill="#334155">PostgreSQL / SQLite</text>
      <text x="289" y="74" text-anchor="middle" font-size="10" fill="#334155">8 SOC SQL Queries</text>

      <line x1="372" y1="51" x2="412" y2="51" stroke="#0284c7" stroke-width="1.8" marker-end="url(#arrow)"/>

      <rect x="414" y="15" width="180" height="72" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
      <text x="504" y="42" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">3. Feature Pipeline</text>
      <text x="504" y="60" text-anchor="middle" font-size="10" fill="#334155">Drop 17 Constants</text>
      <text x="504" y="74" text-anchor="middle" font-size="10" fill="#334155">Log1p Heavy Tails (55 feats)</text>

      <line x1="594" y1="51" x2="640" y2="51" stroke="#0284c7" stroke-width="1.8" marker-end="url(#arrow)"/>

      <rect x="642" y="15" width="225" height="72" rx="8" fill="#eef2ff" stroke="#4f46e5" stroke-width="1.8"/>
      <text x="754" y="40" text-anchor="middle" font-size="12" font-weight="700" fill="#1e1b4b">4. Unified Model Bundle</text>
      <text x="754" y="58" text-anchor="middle" font-size="10" fill="#312e81">models/sentinelflow_v1.joblib</text>
      <text x="754" y="73" text-anchor="middle" font-size="10" fill="#312e81">MLflow Tracked (v1.0.0)</text>

      <!-- Lower row -->
      <line x1="504" y1="87" x2="504" y2="128" stroke="#0284c7" stroke-width="1.8" marker-end="url(#arrow)"/>

      <rect x="20" y="130" width="250" height="75" rx="8" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
      <text x="145" y="153" text-anchor="middle" font-size="12" font-weight="700" fill="#7f1d1d">Supervised Classifier</text>
      <text x="145" y="170" text-anchor="middle" font-size="10" fill="#991b1b">Optuna-Tuned LightGBM (8 classes)</text>
      <text x="145" y="186" text-anchor="middle" font-size="10" fill="#991b1b">Macro-F1: 0.9428 | Benign FPR: 0.21%</text>

      <rect x="305" y="130" width="270" height="75" rx="8" fill="#faf5ff" stroke="#9333ea" stroke-width="1.8"/>
      <text x="440" y="153" text-anchor="middle" font-size="12" font-weight="700" fill="#581c87">Unsupervised Anomaly Ensemble</text>
      <text x="440" y="170" text-anchor="middle" font-size="10" fill="#6b21a8">IsoForest + LOF (novelty) + Top-5 Z-Score</text>
      <text x="440" y="186" text-anchor="middle" font-size="10" fill="#6b21a8">Benign-Only Fit | Threshold: 0.9623 (p99)</text>

      <rect x="610" y="130" width="257" height="75" rx="8" fill="#ecfdf5" stroke="#059669" stroke-width="1.8"/>
      <text x="738" y="153" text-anchor="middle" font-size="12" font-weight="700" fill="#064e3b">Explainability Layer</text>
      <text x="738" y="170" text-anchor="middle" font-size="10" fill="#065f46">SHAP TreeExplainer + Z-Deviations</text>
      <text x="738" y="186" text-anchor="middle" font-size="10" fill="#065f46">Plain-Language Alert Reasons</text>

      <line x1="145" y1="205" x2="145" y2="238" stroke="#0284c7" stroke-width="1.6"/>
      <line x1="440" y1="205" x2="440" y2="238" stroke="#0284c7" stroke-width="1.6"/>
      <line x1="738" y1="205" x2="738" y2="238" stroke="#0284c7" stroke-width="1.6"/>
      <line x1="145" y1="238" x2="738" y2="238" stroke="#0284c7" stroke-width="1.6"/>

      <rect x="140" y="246" width="600" height="52" rx="8" fill="#0f172a" stroke="#38bdf8" stroke-width="2"/>
      <text x="440" y="268" text-anchor="middle" font-size="12" font-weight="700" fill="#f8fafc">5. Serving &amp; SOC Operations Layer</text>
      <text x="440" y="286" text-anchor="middle" font-size="10.5" fill="#bae6fd">FastAPI (/health, /score, /alerts) · Streamlit Live SOC Dashboard · Docker Compose</text>
    </svg>
    """

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>SentinelFlow Project Report</title>
<style>
  @page {{
    size: A4;
    margin: 15mm 14mm 15mm 14mm;
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font-size: 9pt;
      color: #64748b;
      font-family: 'Segoe UI', Arial, sans-serif;
    }}
    @bottom-left {{
      content: "SentinelFlow v1.0.0 — Project Report";
      font-size: 9pt;
      color: #64748b;
      font-family: 'Segoe UI', Arial, sans-serif;
    }}
  }}
  @page :first {{
    @bottom-left {{ content: none; }}
    @bottom-right {{ content: none; }}
  }}
  body {{
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Arial, sans-serif;
    color: #1e293b;
    line-height: 1.44;
    font-size: 9.6pt;
    margin: 0;
  }}
  .cover {{
    page-break-after: always;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    min-height: 225mm;
    max-height: 245mm;
    padding: 6mm 4mm;
    border-top: 6px solid #0284c7;
  }}
  .cover-tag {{
    display: inline-block;
    background: #e0f2fe;
    color: #0369a1;
    font-weight: 700;
    font-size: 9.5pt;
    padding: 4px 12px;
    border-radius: 4px;
    letter-spacing: 0.05em;
    text-transform: uppercase;
  }}
  .cover h1 {{
    font-size: 28pt;
    color: #0f172a;
    margin: 14px 0 8px 0;
    line-height: 1.15;
    border: none;
  }}
  .cover-sub {{
    font-size: 13pt;
    color: #475569;
    margin-bottom: 24px;
  }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 10px;
    margin: 22px 0;
  }}
  .kpi {{
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-top: 3px solid #0284c7;
    border-radius: 6px;
    padding: 10px 12px;
  }}
  .kpi-val {{
    font-size: 16pt;
    font-weight: 700;
    color: #0f172a;
  }}
  .kpi-lbl {{
    font-size: 8.5pt;
    color: #64748b;
    margin-top: 2px;
  }}
  .meta-box {{
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 14px 18px;
    font-size: 9.5pt;
  }}
  .meta-box p {{ margin: 4px 0; }}
  h1, h2, h3 {{
    color: #0f172a;
    page-break-after: avoid;
    break-after: avoid;
  }}
  h1 {{
    font-size: 16pt;
    border-bottom: 2px solid #0284c7;
    padding-bottom: 4px;
    margin-top: 22px;
  }}
  h2 {{
    font-size: 12.5pt;
    color: #0369a1;
    margin-top: 16px;
  }}
  h3 {{
    font-size: 10.8pt;
    margin-top: 12px;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 10px 0 14px 0;
    font-size: 8.8pt;
    page-break-inside: avoid;
  }}
  th {{
    background-color: #0f172a;
    color: #f8fafc;
    text-align: left;
    padding: 6px 8px;
    font-weight: 600;
  }}
  td {{
    border-bottom: 1px solid #cbd5e1;
    padding: 5px 8px;
    vertical-align: top;
  }}
  tr:nth-child(even) td {{
    background-color: #f8fafc;
  }}
  code {{
    background: #f1f5f9;
    padding: 1px 4px;
    border-radius: 3px;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 8.8pt;
    color: #0f172a;
  }}
  pre {{
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-left: 3px solid #0284c7;
    padding: 8px 10px;
    border-radius: 4px;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 8.5pt;
    white-space: pre-wrap;
    page-break-inside: avoid;
  }}
  .chart-wrap {{
    text-align: center;
    margin: 12px 0;
    page-break-inside: avoid;
  }}
  .chart-wrap img {{
    max-width: 92%;
    max-height: 95mm;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
  }}
  .chart-cap {{
    font-size: 8.5pt;
    color: #475569;
    margin-top: 4px;
    font-style: italic;
  }}
  .page-break {{ page-break-before: always; }}
  .toc {{
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 14px 18px;
    margin-bottom: 18px;
  }}
  .toc ol {{ margin: 6px 0 0 18px; padding: 0; }}
  .toc li {{ margin: 4px 0; }}
</style>
</head>
<body>

<div class="cover">
  <div>
    <span class="cover-tag">Technical Project Report · v1.0.0</span>
    <h1>SentinelFlow</h1>
    <div class="cover-sub">
      ML-Powered Network Threat Analytics Platform<br/>
      <em>"Catch more, explain why" — Supervised Intrusion Classification, Unsupervised Zero-Day Detection &amp; SHAP Explainability</em>
    </div>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-val">0.9428</div>
        <div class="kpi-lbl">Held-Out Macro-F1</div>
      </div>
      <div class="kpi">
        <div class="kpi-val">0.21%</div>
        <div class="kpi-lbl">Benign False-Positive Rate</div>
      </div>
      <div class="kpi">
        <div class="kpi-val">100.0%</div>
        <div class="kpi-lbl">Zero-Day PortScan Recall</div>
      </div>
      <div class="kpi">
        <div class="kpi-val">15 / 15</div>
        <div class="kpi-lbl">Automated Pytest Checks</div>
      </div>
    </div>

    <div class="toc">
      <strong>Table of Contents</strong>
      <ol>
        <li>Executive Summary, Goals &amp; System Architecture</li>
        <li>Data Ingestion, Hygiene &amp; Exploratory Analysis</li>
        <li>Evaluation Protocol &amp; Classification Benchmarks</li>
        <li>SHAP Explainability &amp; Unsupervised Zero-Day Detection</li>
        <li>Detailed Threat Intelligence &amp; Mitigation Playbooks</li>
        <li>Architectural Decisions, Serving Stack &amp; Limitations</li>
      </ol>
    </div>
  </div>

  <div class="meta-box">
    <p><strong>Project Repository:</strong> https://github.com/kazz06n-ai/sentinal-flow.git</p>
    <p><strong>Corpus Analyzed:</strong> 113,950 Cleaned Network Flows (75 Columns, 8 Canonical Traffic Groups)</p>
    <p><strong>Serving Stack:</strong> FastAPI (:8000), Streamlit SOC Dashboard (:8501), Docker Compose, PostgreSQL/SQLite, MLflow</p>
    <p><strong>Report Date:</strong> 2026-11-28</p>
  </div>
</div>

<h1>1. Executive Summary &amp; System Architecture</h1>
<p>
  SentinelFlow is a network-security machine learning platform that inspects bidirectional flow metadata (ports, packet counts, byte volumes, durations, inter-arrival times, and TCP flags) instead of blocking live traffic. It solves two structural failure modes in enterprise intrusion detection:
</p>
<ul>
  <li><strong>Missed Novel Attacks:</strong> Signature-based firewalls only match documented rules. SentinelFlow runs an unsupervised anomaly ensemble (Isolation Forest, Local Outlier Factor, and Top-5 Z-Score deviations) fitted strictly on normal baseline traffic to flag unseen threats as <code>suspicious_unknown</code>.</li>
  <li><strong>Alert Fatigue:</strong> Black-box ML produces raw scores analysts distrust. SentinelFlow attaches plain-language SHAP attributions and Z-score deviations to every alert.</li>
</ul>

{svg_arch}

<h2>1.1 Success Criteria vs. Achieved Measurements</h2>
<table>
  <thead>
    <tr><th>Criterion</th><th>Target</th><th>Measured Result</th><th>Status</th></tr>
  </thead>
  <tbody>
    <tr><td>Held-Out Macro-F1</td><td>Clearly above RF / SVM baselines</td><td><strong>0.9428</strong> (vs LinearSVC 0.7642, RF 0.9348, Dummy 0.1117)</td><td>Met</td></tr>
    <tr><td>Rare-Class Recall</td><td>Reported individually per class</td><td>Botnet 100%, BruteForce 100%, WebAttack 94.14%, Other 100%</td><td>Met</td></tr>
    <tr><td>Benign False-Positive Rate</td><td>&le; 1.0%</td><td><strong>0.21%</strong> supervised / <strong>0.85%</strong> unsupervised p99</td><td>Met</td></tr>
    <tr><td>Single-Flow Latency</td><td>&lt; 100 ms on laptop</td><td><strong>&lt; 5 ms</strong> per single-flow API score</td><td>Met</td></tr>
    <tr><td>Automated Testing</td><td>Clean pytest pass</td><td><strong>15 / 15 passed</strong> (data, pipeline, decision, API, smoke)</td><td>Met</td></tr>
  </tbody>
</table>

<div class="page-break"></div>
<h1>2. Data Ingestion, Hygiene &amp; Exploratory Analysis</h1>
{analysis_html}

<div class="chart-wrap">
  <img src="{chart_dist}" alt="Class Distribution"/>
  <div class="chart-cap">Figure 1: Traffic group distribution across 113,950 cleaned flows (log scale showing 80.74% Benign majority).</div>
</div>
<div class="chart-wrap">
  <img src="{chart_corr}" alt="Feature Correlation Heatmap"/>
  <div class="chart-cap">Figure 2: Top-20 feature correlation matrix identifying collinear flow attributes for pruning.</div>
</div>

<div class="page-break"></div>
<h1>3. Evaluation Protocol &amp; Classification Benchmarks</h1>
{eval_html}
<hr/>
{results_html}

<div class="chart-wrap">
  <img src="{chart_cm}" alt="Normalized Confusion Matrix"/>
  <div class="chart-cap">Figure 3: Normalized confusion matrix evaluated once on the 22,790-flow held-out test set.</div>
</div>

<div class="page-break"></div>
<h1>4. SHAP Explainability &amp; Unsupervised Zero-Day Detection</h1>
<div class="chart-wrap">
  <img src="{chart_shap}" alt="SHAP Summary"/>
  <div class="chart-cap">Figure 4: Global SHAP feature attributions explaining model predictions across held-out test flows.</div>
</div>
{zeroday_html}

<div class="page-break"></div>
<h1>5. Detailed Threat Intelligence &amp; Mitigation Playbooks</h1>
{threat_html}

<div class="page-break"></div>
<h1>6. Architectural Decisions, Serving &amp; Limitations</h1>
{decisions_html}

<h2>6.1 Serving Layer &amp; Operational Limitations</h2>
<ul>
  <li><strong>Flow Metadata Scope:</strong> Operates exclusively on bidirectional flow metadata (CICFlowMeter schema), not raw packet payloads or deep packet inspection (DPI).</li>
  <li><strong>Simulated Live Replay:</strong> Live streaming in the Streamlit SOC dashboard replays held-out test records to <code>POST /score</code>; production deployment requires NetFlow/IPFIX or Zeek collectors.</li>
  <li><strong>Single-Flow Temporal Blindness:</strong> While volumetric floods and port scans stand out immediately in single-flow statistics, low-and-slow Botnet C2 beacons (0.83% unsupervised recall) require multi-flow temporal aggregation for unsupervised zero-day isolation.</li>
</ul>

</body>
</html>
"""
    html_path = BUILD_DIR / "project_report.html"
    pdf_path = ROOT / "SentinelFlow_Project_Report.pdf"
    html_path.write_text(html_doc, encoding="utf-8")
    render_html_to_pdf(html_path, pdf_path, browser_exe)
    return pdf_path


def extract_lines(rel_path: str, start: int, end: int) -> str:
    """Return exact line slice from a repository file."""
    lines = (ROOT / rel_path).read_text(encoding="utf-8").splitlines()
    return "\n".join(lines[start - 1 : end])


def render_snippet(title: str, rel_path: str, snippet: str, start_line: int = 1) -> str:
    """Render a compact syntax-highlighted code excerpt with an explanatory header."""
    fpath = ROOT / rel_path
    total_lines = len(fpath.read_text(encoding="utf-8").splitlines())
    try:
        lexer = get_lexer_for_filename(fpath.name, stripall=False)
    except Exception:
        lexer = TextLexer()
    formatter = HtmlFormatter(style="friendly", linenos="inline", linenostart=start_line, cssclass="codehilite")
    highlighted = highlight(snippet, lexer, formatter)
    return (
        f'<div class="snippet-block">'
        f'<div class="file-header"><span>{html.escape(title)} — <code>{html.escape(rel_path)}</code></span>'
        f'<span>Lines {start_line}–{start_line + len(snippet.splitlines()) - 1} (of {total_lines})</span></div>'
        f'<div class="code-box">{highlighted}</div>'
        f'</div>'
    )


def build_code_file_pdf(browser_exe: str) -> Path:
    print("Building SentinelFlow_Code_File.pdf (Database Diagram + Explained Code Walkthrough) ...")

    formatter = HtmlFormatter(style="friendly", linenos="inline", cssclass="codehilite")
    pygments_css = formatter.get_style_defs(".codehilite")

    db_erd_svg = """
    <svg viewBox="0 0 880 390" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:840px;margin:8px auto 12px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <defs>
        <marker id="erd-arrow" markerWidth="10" markerHeight="10" refX="8" refY="3.5" orient="auto">
          <path d="M0,0 L9,3.5 L0,7 Z" fill="#0284c7"/>
        </marker>
      </defs>

      <!-- Table 1: flows -->
      <rect x="12" y="14" width="380" height="275" rx="7" fill="#ffffff" stroke="#0f172a" stroke-width="2"/>
      <rect x="12" y="14" width="380" height="32" rx="7" fill="#0f172a"/>
      <rect x="12" y="36" width="380" height="10" fill="#0f172a"/>
      <text x="24" y="35" font-size="12" font-weight="700" fill="#f8fafc">TABLE: flows (113,950 rows · 75 columns)</text>

      <text x="24" y="64" font-size="9.5" font-weight="700" fill="#0369a1">PK*  flow_id</text>
      <text x="245" y="64" font-size="9" fill="#475569">BIGINT (unique row ID)</text>
      <text x="24" y="81" font-size="9.5" font-weight="700" fill="#b45309">IDX  destination_port</text>
      <text x="245" y="81" font-size="9" fill="#475569">BIGINT (0 – 65535)</text>
      <text x="24" y="98" font-size="9.5" font-weight="700" fill="#7c3aed">FK   attack_group</text>
      <text x="245" y="98" font-size="9" fill="#475569">TEXT (indexed canonical target)</text>
      <text x="24" y="115" font-size="9.5" fill="#1e293b">     label</text>
      <text x="245" y="115" font-size="9" fill="#475569">TEXT (raw CICIDS2017 label)</text>

      <line x1="20" y1="125" x2="384" y2="125" stroke="#cbd5e1" stroke-width="1"/>
      <text x="24" y="141" font-size="9" font-weight="700" fill="#334155">Grouped Flow Feature Columns (71 numeric features):</text>
      <text x="24" y="158" font-size="8.7" fill="#334155">• Duration &amp; Rates: flow_duration (BIGINT), flow_bytes_s, flow_packets_s</text>
      <text x="24" y="174" font-size="8.7" fill="#334155">• Packet Counts &amp; Bytes: total_fwd_packets, total_backward_packets,</text>
      <text x="32" y="187" font-size="8.7" fill="#334155">total_length_of_fwd_packets, total_length_of_bwd_packets</text>
      <text x="24" y="203" font-size="8.7" fill="#334155">• Packet Length Stats: fwd/bwd_packet_length_{max,min,mean,std},</text>
      <text x="32" y="216" font-size="8.7" fill="#334155">packet_length_{mean,std,variance}, average_packet_size</text>
      <text x="24" y="232" font-size="8.7" fill="#334155">• Inter-Arrival Times: flow_iat_*, fwd_iat_*, bwd_iat_* (DOUBLE)</text>
      <text x="24" y="248" font-size="8.7" fill="#334155">• TCP Flags &amp; Window: syn/fin/rst/psh/ack_flag_count, init_win_bytes_*</text>
      <text x="24" y="264" font-size="8.7" fill="#334155">• Subflow &amp; Timing: subflow_fwd/bwd_*, active_*, idle_* (DOUBLE)</text>
      <text x="24" y="281" font-size="8.3" font-weight="600" fill="#0284c7">Indexes: idx_flows_attack_group, idx_flows_destination_port</text>

      <!-- Relationship line N:1 -->
      <line x1="392" y1="95" x2="518" y2="95" stroke="#0284c7" stroke-width="2.2" marker-end="url(#erd-arrow)"/>
      <text x="404" y="88" font-size="9.5" font-weight="700" fill="#0f172a">N</text>
      <text x="502" y="88" font-size="9.5" font-weight="700" fill="#0f172a">1</text>
      <rect x="406" y="102" width="104" height="28" rx="4" fill="#e0f2fe" stroke="#0284c7" stroke-width="1"/>
      <text x="458" y="114" text-anchor="middle" font-size="8" font-weight="700" fill="#0369a1">JOIN ON</text>
      <text x="458" y="125" text-anchor="middle" font-size="7.8" fill="#0369a1">attack_group</text>

      <!-- Table 2: attack_groups -->
      <rect x="522" y="14" width="345" height="175" rx="7" fill="#ffffff" stroke="#0f172a" stroke-width="2"/>
      <rect x="522" y="14" width="345" height="32" rx="7" fill="#0369a1"/>
      <rect x="522" y="36" width="345" height="10" fill="#0369a1"/>
      <text x="534" y="35" font-size="12" font-weight="700" fill="#f8fafc">TABLE: attack_groups (8 lookup rows)</text>

      <text x="534" y="65" font-size="9.5" font-weight="700" fill="#0369a1">PK   attack_group</text>
      <text x="680" y="65" font-size="9" fill="#475569">TEXT PRIMARY KEY</text>
      <text x="534" y="83" font-size="9.5" fill="#1e293b">     severity</text>
      <text x="680" y="83" font-size="9" fill="#475569">TEXT NOT NULL (Low/Med/High/Crit)</text>
      <text x="534" y="101" font-size="9.5" fill="#1e293b">     description</text>
      <text x="680" y="101" font-size="9" fill="#475569">TEXT NOT NULL</text>

      <line x1="530" y1="112" x2="858" y2="112" stroke="#cbd5e1" stroke-width="1"/>
      <text x="534" y="128" font-size="8.6" font-weight="700" fill="#334155">Seeded Taxonomy Values:</text>
      <text x="534" y="144" font-size="8.4" fill="#334155">• Critical: DDoS, Botnet, Other (Infiltration/Heartbleed)</text>
      <text x="534" y="159" font-size="8.4" fill="#334155">• High: DoS, BruteForce, WebAttack</text>
      <text x="534" y="174" font-size="8.4" fill="#334155">• Medium: PortScan   |   Low: Benign</text>

      <!-- Supporting Data & ML Stores -->
      <rect x="522" y="205" width="345" height="84" rx="7" fill="#f8fafc" stroke="#64748b" stroke-width="1.5"/>
      <text x="534" y="224" font-size="10" font-weight="700" fill="#0f172a">Supporting Analytics &amp; ML Tracking Stores</text>
      <text x="534" y="241" font-size="8.6" fill="#334155">• data/sentinelflow.db — SQLite mirror for local SQL queries</text>
      <text x="534" y="256" font-size="8.6" fill="#334155">• data/processed/flows.parquet — Float32 columnar ML dataset</text>
      <text x="534" y="271" font-size="8.6" fill="#334155">• data/mlflow.db &amp; data/optuna_study.db — Experiment &amp; CV stores</text>

      <!-- Bottom SQL Analytics Flow -->
      <rect x="12" y="305" width="855" height="72" rx="7" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.5"/>
      <text x="26" y="325" font-size="10.5" font-weight="700" fill="#0369a1">SQL Analytics Library (sql/queries/01_*.sql – 08_*.sql) → PostgreSQL 16 &amp; SQLite</text>
      <text x="26" y="343" font-size="8.8" fill="#1e293b">Q1: Traffic Share (%)  |  Q2: Avg Duration, Packets &amp; Bytes  |  Q3: Port Breakdown  |  Q4: Top-3 Ports (ROW_NUMBER Window)</text>
      <text x="26" y="360" font-size="8.8" fill="#1e293b">Q5: Duration &gt; 99th Percentile (PERCENTILE_CONT)  |  Q6: Severity JOIN  |  Q7: Group vs Overall Avg (OVER ())  |  Q8: Rolling 5-Window Avg</text>
    </svg>
    """

    # Concise, high-signal snippets
    snip_clean = extract_lines("src/sentinelflow/data/clean.py", 30, 82)
    snip_pipeline = extract_lines("src/sentinelflow/features/pipeline.py", 36, 76)
    snip_decision = extract_lines("src/sentinelflow/models/decision.py", 68, 119)
    snip_reasons = extract_lines("src/sentinelflow/explain/reasons.py", 28, 58)
    snip_api = extract_lines("src/sentinelflow/api/main.py", 81, 127)
    snip_dash = extract_lines("dashboard/app.py", 102, 130)
    snip_train = extract_lines("scripts/train_models.py", 188, 220)
    snip_anom = extract_lines("scripts/train_models.py", 290, 326)
    snip_sql = extract_lines("sql/queries/04_top_destination_ports.sql", 1, 18)
    snip_test = extract_lines("tests/test_api.py", 32, 53)
    snip_docker = extract_lines("docker/Dockerfile", 1, 24)

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>SentinelFlow Code &amp; Database Architecture Guide</title>
<style>
  @page {{
    size: A4;
    margin: 15mm 14mm 15mm 14mm;
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font-size: 8.5pt;
      color: #64748b;
      font-family: 'Segoe UI', Arial, sans-serif;
    }}
    @bottom-left {{
      content: "SentinelFlow v1.0.0 — Code & Database Guide";
      font-size: 8.5pt;
      color: #64748b;
      font-family: 'Segoe UI', Arial, sans-serif;
    }}
  }}
  @page :first {{
    @bottom-left {{ content: none; }}
    @bottom-right {{ content: none; }}
  }}
  body {{
    font-family: 'Segoe UI', Arial, sans-serif;
    color: #1e293b;
    font-size: 9.4pt;
    line-height: 1.44;
    margin: 0;
  }}
  .cover {{
    border-top: 6px solid #0284c7;
    padding-top: 8mm;
    page-break-after: always;
  }}
  .cover h1 {{
    font-size: 24pt;
    color: #0f172a;
    margin: 8px 0 4px 0;
    border: none;
  }}
  .cover-sub {{
    font-size: 11pt;
    color: #475569;
    margin-bottom: 14px;
  }}
  h1 {{
    font-size: 14.5pt;
    color: #0f172a;
    border-bottom: 2px solid #0284c7;
    padding-bottom: 4px;
    margin: 16px 0 10px 0;
    page-break-after: avoid;
  }}
  h2 {{
    font-size: 11.5pt;
    color: #0369a1;
    margin: 14px 0 6px 0;
    page-break-after: avoid;
  }}
  .explain-card {{
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-left: 4px solid #0284c7;
    border-radius: 5px;
    padding: 9px 12px;
    margin: 6px 0 10px 0;
    page-break-inside: avoid;
  }}
  .explain-card p {{ margin: 3px 0; }}
  .explain-card ul {{ margin: 4px 0 2px 18px; padding: 0; }}
  .explain-card li {{ margin: 2px 0; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 8pt;
    margin: 8px 0 12px 0;
    page-break-inside: avoid;
  }}
  th {{
    background: #0f172a;
    color: #f8fafc;
    text-align: left;
    padding: 5px 7px;
  }}
  td {{
    border-bottom: 1px solid #cbd5e1;
    padding: 3.5px 7px;
    vertical-align: top;
  }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  code {{
    background: #e2e8f0;
    padding: 1px 4px;
    border-radius: 3px;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 8.3pt;
    color: #0f172a;
  }}
  .page-break {{ page-break-before: always; }}
  .snippet-block {{
    margin: 6px 0 14px 0;
    page-break-inside: avoid;
  }}
  .file-header {{
    display: flex;
    justify-content: space-between;
    background: #0f172a;
    color: #f8fafc;
    font-size: 8.3pt;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 5px 5px 0 0;
  }}
  .file-header code {{
    background: #1e293b;
    color: #38bdf8;
    font-size: 8pt;
  }}
  .code-box {{
    border: 1px solid #cbd5e1;
    border-top: none;
    border-radius: 0 0 5px 5px;
    background: #f8fafc;
  }}
  .codehilite {{
    background: #f8fafc !important;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 7.4pt;
    line-height: 1.32;
  }}
  .codehilite .linenos {{
    color: #94a3b8;
    margin-right: 10px;
    user-select: none;
  }}
  .codehilite pre {{
    margin: 0;
    padding: 6px 8px;
    white-space: pre-wrap;
    word-break: break-word;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 7.4pt;
  }}
  {pygments_css}
</style>
</head>
<body>

<div class="cover">
  <span style="display:inline-block;background:#e0f2fe;color:#0369a1;font-weight:700;font-size:9pt;padding:3px 10px;border-radius:4px;">CODE &amp; DATABASE ARCHITECTURE GUIDE · V1.0.0</span>
  <h1>SentinelFlow — Codebase &amp; Database Reference</h1>
  <div class="cover-sub">
    Detailed architectural walkthrough, database schema &amp; ER diagram, module responsibilities, and annotated core code excerpts.<br/>
    Repository: <code>https://github.com/kazz06n-ai/sentinal-flow.git</code>
  </div>

  <table>
    <thead>
      <tr><th>Layer / Directory</th><th>Key Files</th><th>Role &amp; Responsibility</th></tr>
    </thead>
    <tbody>
      <tr><td><strong>Database &amp; SQL</strong></td><td><code>sql/schema.sql</code>, <code>sql/queries/01..08.sql</code></td><td>PostgreSQL/SQLite DDL, <code>attack_groups</code> lookup table, B-tree indexes, and 8 SOC analytical queries.</td></tr>
      <tr><td><strong>Data Ingestion</strong></td><td><code>src/sentinelflow/data/clean.py</code></td><td>CSV ingestion, header normalization, Inf/NaN removal, deduplication, canonical label mapping, float32 casting.</td></tr>
      <tr><td><strong>Feature Pipeline</strong></td><td><code>src/sentinelflow/features/pipeline.py</code></td><td>Drops 17 zero-variance columns, isolates metadata, preserves strict feature order, applies <code>log1p</code> to heavy tails.</td></tr>
      <tr><td><strong>Decision Engine</strong></td><td><code>src/sentinelflow/models/decision.py</code></td><td>Combines LightGBM classifier with IsoForest + LOF + Z-score anomaly ensemble into 3 triage labels.</td></tr>
      <tr><td><strong>Explainability</strong></td><td><code>src/sentinelflow/explain/reasons.py</code>, <code>threats.py</code></td><td>Converts SHAP attributions &amp; Z-scores into analyst-readable text and MITRE-mapped threat playbooks.</td></tr>
      <tr><td><strong>REST API</strong></td><td><code>src/sentinelflow/api/main.py</code></td><td>FastAPI service exposing <code>/health</code>, <code>/score</code> (with 422 validation), and capped <code>/alerts</code> feed.</td></tr>
      <tr><td><strong>SOC Dashboard</strong></td><td><code>dashboard/app.py</code>, <code>.streamlit/config.toml</code></td><td>Dark-theme Streamlit UI with live incremental replay, Altair charts, alert triage, What-If inspector, SQL explorer.</td></tr>
      <tr><td><strong>ML Scripts</strong></td><td><code>scripts/*.py</code></td><td>Flow generator, SQL runner, EDA plotter, Optuna + MLflow trainer, model bundle serializer, PDF generator.</td></tr>
      <tr><td><strong>Tests &amp; Docker</strong></td><td><code>tests/test_*.py</code>, <code>docker/*</code></td><td>15 pytest checks (unit, API, smoke) and multi-container Docker Compose stack (Postgres, API, UI).</td></tr>
    </tbody>
  </table>

  <div class="explain-card">
    <p><strong>Design Philosophy ("Single Source of Truth"):</strong></p>
    <ul>
      <li>Every preprocessing rule, class encoder, anomaly detector, reference percentile array, and SHAP explainer is serialized together into one atomic artifact (<code>models/sentinelflow_v1.joblib</code>) so training and FastAPI serving can never drift.</li>
      <li>Full source files live in the repository; this document focuses on <strong>architecture explanations, database design, and core logic excerpts</strong>.</li>
    </ul>
  </div>
</div>

<h1>1. Database Structure Diagram &amp; Schema Design</h1>
<div class="explain-card">
  <p><strong>Relational Data Model (PostgreSQL 16 &amp; SQLite Mirror):</strong></p>
  <p>The storage layer mirrors a real SOC telemetry warehouse. Raw CICFlowMeter CSVs are sanitized first by <code>clean.py</code>, and <code>generate_ddl()</code> dynamically builds <code>sql/schema.sql</code> directly from the cleaned DataFrame dtypes so bulk <code>COPY</code> ingestion never suffers column-order or type mismatches.</p>
  <ul>
    <li><strong><code>flows</code> (Fact Table):</strong> Stores <strong>113,950</strong> bidirectional network flow records across 75 columns (integer counts/ports as <code>BIGINT</code>, rate/byte/timing metrics as <code>DOUBLE PRECISION</code>, raw and consolidated labels as <code>TEXT</code>).</li>
    <li><strong><code>attack_groups</code> (Dimension Lookup Table):</strong> Maps the 8 canonical traffic groups (<code>Benign</code>, <code>DoS</code>, <code>DDoS</code>, <code>PortScan</code>, <code>BruteForce</code>, <code>WebAttack</code>, <code>Botnet</code>, <code>Other</code>) to SOC severity tiers (<code>Low</code>, <code>Medium</code>, <code>High</code>, <code>Critical</code>) and analyst descriptions.</li>
    <li><strong>Indexes:</strong> Two B-tree indexes (<code>idx_flows_attack_group</code> and <code>idx_flows_destination_port</code>) accelerate GROUP BY aggregations, window-function port rankings, and severity JOIN queries.</li>
  </ul>
</div>

{db_erd_svg}

{render_snippet("Window-Function Port Ranking Query (Q4)", "sql/queries/04_top_destination_ports.sql", snip_sql, 1)}

<div class="page-break"></div>
<h1>2. Data Ingestion &amp; Feature Transformation Pipeline</h1>

<h2>2.1 Data Cleaning &amp; Canonicalization (<code>clean.py</code>)</h2>
<div class="explain-card">
  <p><strong>Purpose:</strong> Guarantees repeatable, leakage-free data preparation outside Jupyter notebooks.</p>
  <ul>
    <li><strong>Header Sanitization:</strong> Raw CICIDS2017 CSV headers contain stray spaces and punctuation (e.g., <code>' Destination Port'</code>, <code>'Flow Bytes/s'</code>); regex normalization converts all headers to clean <code>snake_case</code>.</li>
    <li><strong>Rate Cleanup &amp; Deduplication:</strong> Zero-duration flows produce <code>+Inf/-Inf</code> in byte/packet rate columns; converting infinities to <code>NaN</code>, dropping incomplete rows, and deduplicating <em>before</em> train/test splitting prevents data leakage.</li>
    <li><strong>Label Mapping &amp; Memory Downcasting:</strong> Maps 12+ fine-grained labels into 8 canonical classes (handling garbled Latin-1 en-dash characters in <code>Web Attack</code> labels via <code>startswith()</code>), fails fast via <code>AssertionError</code> if an unknown label appears, and casts <code>float64</code> to <code>float32</code>.</li>
  </ul>
</div>
{render_snippet("Core Sanitization Logic", "src/sentinelflow/data/clean.py", snip_clean, 30)}

<h2>2.2 Shared Scikit-Learn Feature Pipeline (<code>pipeline.py</code>)</h2>
<div class="explain-card">
  <p><strong>Purpose:</strong> Ensures training, validation, test, and real-time FastAPI requests pass through the exact same feature transformations.</p>
  <ul>
    <li><strong><code>ColumnFilterAndSanitizer</code>:</strong> Strips identifier/target metadata (<code>flow_id</code>, <code>label</code>, <code>attack_group</code>), automatically detects and drops 17 zero-variance constant columns on the training split only, and locks the remaining 55 columns into <code>feature_order_</code>.</li>
    <li><strong><code>HeavyTailLogTransformer</code>:</strong> Applies <code>np.log1p(clip(x, 0))</code> across 18 power-law volume, duration, and rate features spanning 8 orders of magnitude, compressing extreme spikes without dropping legitimate high-volume signals.</li>
    <li><strong>Optional Scaling:</strong> Tree models (LightGBM/XGBoost/RF) consume unscaled log-features directly, while <code>create_feature_pipeline(with_scaling=True)</code> appends a <code>StandardScaler</code> only for linear/SVM baselines.</li>
  </ul>
</div>
{render_snippet("Column Pruning, Ordering & Imputation", "src/sentinelflow/features/pipeline.py", snip_pipeline, 36)}

<div class="page-break"></div>
<h1>3. Two-Layer Decision Engine &amp; Explainability</h1>

<h2>3.1 Hybrid Supervised + Unsupervised Decision Logic (<code>decision.py</code>)</h2>
<div class="explain-card">
  <p><strong>Purpose:</strong> Implements the <em>"catch more, explain why"</em> detection flow by routing every incoming flow through two complementary layers:</p>
  <ul>
    <li><strong>Layer 1 — Known Attack Classifier:</strong> LightGBM predicts class probabilities. If the top class is not <code>Benign</code> and confidence &ge; <code>0.80</code>, it returns <code>known_attack</code> paired with top-3 SHAP feature attributions.</li>
    <li><strong>Layer 2 — Zero-Day Anomaly Ensemble:</strong> Independently scores the flow against three benign-only detectors (Isolation Forest, Local Outlier Factor with <code>novelty=True</code>, and Top-5 Z-score mean), normalizes each raw score against benign-validation CDF references (<code>np.searchsorted</code>), and averages them into a bounded <code>[0, 1]</code> anomaly score.</li>
    <li><strong>Routing:</strong> Flows not confidently matched to a known attack but scoring &ge; <code>threshold</code> (<code>0.9623</code>, calibrated at the 99th percentile of benign validation traffic) are escalated as <code>suspicious_unknown</code> with Z-score deviation reasons.</li>
  </ul>
</div>
{render_snippet("Combined Decision Routing", "src/sentinelflow/models/decision.py", snip_decision, 68)}

<h2>3.2 Human-Readable Explanations &amp; Threat Playbooks (<code>reasons.py</code>, <code>threats.py</code>)</h2>
<div class="explain-card">
  <p><strong>Purpose:</strong> Eliminates black-box alert fatigue by translating raw math into concise analyst English and actionable playbooks.</p>
  <ul>
    <li><strong><code>alert_reason()</code>:</strong> Selects the top <code>k=3</code> features by <code>|SHAP value|</code>, maps technical identifiers via <code>FEATURE_ALIASES</code> (e.g., <code>flow_duration</code> &rarr; <code>connection length (duration)</code>), and states whether each feature raises or lowers risk.</li>
    <li><strong><code>top_z_reasons()</code> &amp; <code>threats.py</code>:</strong> Formats multi-sigma deviations (<code>+8.4&sigma; from normal</code>) for zero-day alerts and attaches MITRE ATT&amp;CK tactics and remediation checklists via <code>THREAT_PROFILES</code> and <code>build_session_threat_report()</code>.</li>
  </ul>
</div>
{render_snippet("SHAP-to-English Alert Formatter", "src/sentinelflow/explain/reasons.py", snip_reasons, 28)}

<div class="page-break"></div>
<h1>4. Serving API, SOC Dashboard &amp; ML Pipeline Scripts</h1>

<h2>4.1 FastAPI Inference Service (<code>src/sentinelflow/api/main.py</code>)</h2>
<div class="explain-card">
  <p><strong>Purpose:</strong> Exposes SentinelFlow as a low-latency (&lt;5 ms) HTTP microservice suitable for container deployment.</p>
  <ul>
    <li><strong>Startup Singleton:</strong> Loads <code>models/sentinelflow_v1.joblib</code> once via FastAPI <code>lifespan</code> so per-request scoring incurs zero disk I/O.</li>
    <li><strong>Strict Contract Validation:</strong> Validates incoming JSON payloads against the exact 55 <code>feature_names</code> expected by the bundle, returning HTTP <code>422</code> listing missing features on malformed input.</li>
    <li><strong>Alert Buffer:</strong> Appends all non-benign detections to an in-memory ring buffer capped at 1,000 alerts served via <code>GET /alerts</code>.</li>
  </ul>
</div>
{render_snippet("Health Check, Validation & Scoring Endpoints", "src/sentinelflow/api/main.py", snip_api, 81)}

<h2>4.2 Interactive SOC Dashboard (<code>dashboard/app.py</code>)</h2>
<div class="explain-card">
  <p><strong>Purpose:</strong> Provides a three-tab operational console for SOC analysts without writing code.</p>
  <ul>
    <li><strong>Tab 1 (Live Threat Monitor):</strong> Streams held-out replay flows into <code>st.empty()</code> placeholders at 1–25 flows/sec, renders an Altair anomaly timeline + severity bar chart, disables triage buttons during active streaming (preventing duplicate widget keys), and exports CSV/Markdown reports.</li>
    <li><strong>Tab 2 &amp; Tab 3:</strong> Offers a "What-If" Manual Flow Inspector to test how feature edits shift SHAP explanations, alongside a Threat Playbook &amp; SQL Analytics Explorer backed by <code>data/sentinelflow.db</code>.</li>
  </ul>
</div>
{render_snippet("Dual-Mode Scoring Helper (HTTP API + Fallback)", "dashboard/app.py", snip_dash, 102)}

<h2>4.3 Training, Optuna Tuning &amp; Benign-Only Anomaly Calibration (<code>scripts/train_models.py</code>)</h2>
<div class="explain-card">
  <p><strong>Purpose:</strong> Executes the end-to-end ML workflow under strict anti-leakage rules (<code>docs/eval_protocol.md</code>) and tracks every run in MLflow.</p>
  <ul>
    <li><strong>Stratified Split &amp; Baselines:</strong> Persists an 80/20 split (<code>train_idx.npy</code>, <code>test_idx.npy</code>), benchmarks Dummy, balanced Random Forest, and LinearSVC against LightGBM and XGBoost.</li>
    <li><strong>Optuna Tuning &amp; Single Test Evaluation:</strong> Runs 5-fold stratified CV maximizing <code>f1_macro</code> inside the training set, refits the champion LightGBM, and evaluates on the test set once (0.9428 Macro-F1, 0.21% Benign FPR).</li>
    <li><strong>Benign-Only Unsupervised Fit:</strong> Filters training rows strictly to <code>Benign</code>, splits 80/20 into detector-train and benign-validation, fits IsoForest + LOF + Z-score, and locks the 99th-percentile threshold (<code>0.9623</code>).</li>
  </ul>
</div>
{render_snippet("Optuna 5-Fold Macro-F1 Objective", "scripts/train_models.py", snip_train, 188)}
{render_snippet("Benign-Only Anomaly Detectors & Threshold Calibration", "scripts/train_models.py", snip_anom, 290)}

<div class="page-break"></div>
<h1>5. Automated Verification &amp; Container Deployment</h1>

<h2>5.1 Pytest Suite (<code>tests/</code> — 15/15 Passing)</h2>
<div class="explain-card">
  <p><strong>Purpose:</strong> Guards data hygiene, pipeline invariants, decision logic, REST endpoints, and bundle serialization against regressions.</p>
  <table>
    <thead><tr><th>Test File</th><th>Checks Covered</th></tr></thead>
    <tbody>
      <tr><td><code>tests/test_clean.py</code> (4)</td><td>Removes <code>Inf/NaN</code>, maps all canonical labels including garbled WebAttack strings, raises <code>AssertionError</code> on unknown labels, validates SQL DDL output.</td></tr>
      <tr><td><code>tests/test_pipeline.py</code> (3)</td><td>Drops constant &amp; metadata columns, guarantees zero <code>NaN/Inf</code> outputs, preserves strict column ordering regardless of input dict order.</td></tr>
      <tr><td><code>tests/test_decision.py</code> (2)</td><td>Verifies benign and known-attack routing, confidence bounds, and explanation generation using a deterministic mock bundle.</td></tr>
      <tr><td><code>tests/test_api.py</code> (4)</td><td>Uses FastAPI <code>TestClient</code> to verify <code>/health</code> (200), valid <code>/score</code> (200), malformed missing-feature input (<code>422</code>), and <code>/alerts</code>.</td></tr>
      <tr><td><code>tests/test_smoke.py</code> (2)</td><td>Loads the real 21.1 MB <code>sentinelflow_v1.joblib</code> bundle to score a real parquet flow, and verifies Markdown threat report generation.</td></tr>
    </tbody>
  </table>
</div>
{render_snippet("FastAPI Contract & 422 Validation Tests", "tests/test_api.py", snip_test, 32)}

<h2>5.2 Docker Packaging &amp; Compose Stack (<code>docker/</code>)</h2>
<div class="explain-card">
  <p><strong>Purpose:</strong> Enables one-command portable deployment across any machine with Docker installed.</p>
  <ul>
    <li><strong><code>docker/Dockerfile</code>:</strong> Uses slim <code>python:3.12-slim</code>, installs <code>libgomp1</code> (required at runtime by LightGBM's OpenMP binaries) and <code>curl</code> for container healthchecks, and starts Uvicorn on port <code>8000</code>.</li>
    <li><strong><code>docker/docker-compose.yml</code>:</strong> Orchestrates three services—<code>db</code> (PostgreSQL 16 with healthcheck), <code>api</code> (FastAPI mounting <code>models/</code> read-only), and <code>dashboard</code> (Streamlit on port <code>8501</code>).</li>
  </ul>
</div>
{render_snippet("Production FastAPI Container Definition", "docker/Dockerfile", snip_docker, 1)}

</body>
</html>
"""
    html_path = BUILD_DIR / "code_file.html"
    pdf_path = ROOT / "SentinelFlow_Code_File.pdf"
    html_path.write_text(html_doc, encoding="utf-8")
    render_html_to_pdf(html_path, pdf_path, browser_exe)
    return pdf_path


def main():
    browser_exe = find_browser_exe()
    print(f"Using headless browser: {browser_exe}")

    report_pdf = build_project_report_pdf(browser_exe)
    code_pdf = build_code_file_pdf(browser_exe)

    for p in (report_pdf, code_pdf):
        reader = PdfReader(str(p))
        size_kb = p.stat().st_size / 1024.0
        print(f"Verified {p.name}: {len(reader.pages)} pages, {size_kb:.1f} KB")


if __name__ == "__main__":
    main()
