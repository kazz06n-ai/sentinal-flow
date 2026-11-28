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


def build_code_file_pdf(browser_exe: str) -> Path:
    print("Building SentinelFlow_Code_File.pdf ...")

    sections = [
        ("1. Core Python Package (src/sentinelflow)", [
            "src/sentinelflow/__init__.py",
            "src/sentinelflow/data/clean.py",
            "src/sentinelflow/features/pipeline.py",
            "src/sentinelflow/explain/reasons.py",
            "src/sentinelflow/explain/threats.py",
            "src/sentinelflow/models/decision.py",
            "src/sentinelflow/api/main.py",
        ]),
        ("2. Interactive SOC Dashboard & Theme", [
            "dashboard/app.py",
            ".streamlit/config.toml",
        ]),
        ("3. Pipeline, EDA, Training & Bundling Scripts", [
            "scripts/generate_cicids_flows.py",
            "scripts/run_sql_analytics.py",
            "scripts/eda_analysis.py",
            "scripts/train_models.py",
            "scripts/build_bundle.py",
        ]),
        ("4. Database Schema & SQL Analytics Library", [
            "sql/schema.sql",
            "sql/queries/01_attack_share.sql",
            "sql/queries/02_duration_packets_bytes.sql",
            "sql/queries/03_protocol_breakdown.sql",
            "sql/queries/04_top_destination_ports.sql",
            "sql/queries/05_p99_duration.sql",
            "sql/queries/06_join_severity.sql",
            "sql/queries/07_packet_size_vs_overall.sql",
            "sql/queries/08_rolling_flows_per_minute.sql",
        ]),
        ("5. Automated Test Suite (tests/)", [
            "tests/test_clean.py",
            "tests/test_pipeline.py",
            "tests/test_decision.py",
            "tests/test_api.py",
            "tests/test_smoke.py",
        ]),
        ("6. Packaging & Docker Deployment", [
            "pyproject.toml",
            "requirements.txt",
            "requirements-api.txt",
            "docker/Dockerfile",
            "docker/docker-compose.yml",
        ]),
    ]

    formatter = HtmlFormatter(style="friendly", linenos="inline", cssclass="codehilite")
    pygments_css = formatter.get_style_defs(".codehilite")

    manifest_rows = []
    body_blocks = []
    total_files = 0
    total_lines = 0

    for sec_title, rel_paths in sections:
        body_blocks.append(f'<div class="page-break"></div><h1>{html.escape(sec_title)}</h1>')
        for rel_path in rel_paths:
            fpath = ROOT / rel_path
            if not fpath.exists():
                continue
            code_text = fpath.read_text(encoding="utf-8")
            line_count = len(code_text.splitlines())
            total_files += 1
            total_lines += line_count
            manifest_rows.append(
                f"<tr><td><code>{html.escape(rel_path)}</code></td><td>{line_count}</td><td>{html.escape(sec_title.split('.', 1)[1].strip())}</td></tr>"
            )
            try:
                lexer = get_lexer_for_filename(fpath.name, stripall=False)
            except Exception:
                lexer = TextLexer()
            highlighted = highlight(code_text, lexer, formatter)
            body_blocks.append(
                f'<div class="file-header"><span>{html.escape(rel_path)}</span><span>{line_count} lines</span></div>'
                f'<div class="code-box">{highlighted}</div>'
            )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>SentinelFlow Complete Code Compendium</title>
<style>
  @page {{
    size: A4;
    margin: 16mm 14mm 16mm 14mm;
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font-size: 8.5pt;
      color: #64748b;
      font-family: 'Segoe UI', Arial, sans-serif;
    }}
    @bottom-left {{
      content: "SentinelFlow v1.0.0 — Source Code Compendium";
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
    color: #0f172a;
    font-size: 9.5pt;
    line-height: 1.4;
    margin: 0;
  }}
  .cover {{
    border-top: 6px solid #0284c7;
    padding-top: 10mm;
  }}
  .cover h1 {{
    font-size: 24pt;
    margin: 8px 0 4px 0;
    border: none;
  }}
  .cover-sub {{
    font-size: 11.5pt;
    color: #475569;
    margin-bottom: 16px;
  }}
  h1 {{
    font-size: 14pt;
    border-bottom: 2px solid #0284c7;
    padding-bottom: 4px;
    margin: 14px 0 10px 0;
    page-break-after: avoid;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 7.6pt;
    margin-top: 6px;
  }}
  th {{
    background: #0f172a;
    color: #f8fafc;
    text-align: left;
    padding: 4px 6px;
  }}
  td {{
    border-bottom: 1px solid #cbd5e1;
    padding: 2.5px 6px;
  }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  .page-break {{ page-break-before: always; }}
  .file-header {{
    display: flex;
    justify-content: space-between;
    background: #0f172a;
    color: #f8fafc;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 8.5pt;
    font-weight: 700;
    padding: 5px 10px;
    border-radius: 5px 5px 0 0;
    margin-top: 14px;
    page-break-after: avoid;
    break-after: avoid;
  }}
  .code-box {{
    border: 1px solid #cbd5e1;
    border-top: none;
    border-radius: 0 0 5px 5px;
    margin-bottom: 12px;
    background: #f8fafc;
    overflow-wrap: anywhere;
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
    padding: 4px 6px;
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
    <h1>SentinelFlow — Complete Code Compendium</h1>
    <div class="cover-sub">
      Version 1.0.0 · {total_files} Source, Script, SQL, Config &amp; Test Files · {total_lines:,} Total Lines<br/>
      Repository: https://github.com/kazz06n-ai/sentinal-flow.git
    </div>
    <table>
      <thead>
        <tr><th>File Path</th><th>Lines</th><th>Module Group</th></tr>
      </thead>
      <tbody>
        {''.join(manifest_rows)}
      </tbody>
    </table>
  </div>

  {''.join(body_blocks)}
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
