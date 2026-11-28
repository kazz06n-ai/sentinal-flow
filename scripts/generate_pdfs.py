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
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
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
    print("Building visual, easy-to-read SentinelFlow_Project_Report.pdf ...")

    chart_dist = img_to_data_uri(ROOT / "docs/charts/01_class_distribution_log.png")
    chart_corr = img_to_data_uri(ROOT / "docs/charts/02_correlation_heatmap.png")
    chart_cm = img_to_data_uri(ROOT / "docs/charts/03_confusion_matrix.png")
    chart_shap = img_to_data_uri(ROOT / "docs/charts/04_shap_summary.png")
    chart_models = img_to_data_uri(ROOT / "docs/charts/05_model_comparison.png")
    chart_per_class = img_to_data_uri(ROOT / "docs/charts/06_per_class_metrics.png")
    chart_zeroday = img_to_data_uri(ROOT / "docs/charts/07_zeroday_recall.png")
    chart_top_feat = img_to_data_uri(ROOT / "docs/charts/08_top_features.png")

    svg_compare = """
    <svg viewBox="0 0 880 175" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:840px;margin:8px auto 12px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <!-- Card 1: Legacy Signature Firewall -->
      <rect x="8" y="8" width="272" height="158" rx="8" fill="#fef2f2" stroke="#fca5a5" stroke-width="1.5"/>
      <text x="24" y="34" font-size="11.5" font-weight="700" fill="#991b1b">Legacy Signature Firewalls</text>
      <text x="24" y="56" font-size="9.5" fill="#7f1d1d">✓ Fast on known attack rules</text>
      <text x="24" y="76" font-size="9.5" fill="#7f1d1d">✗ Blind to zero-day attacks</text>
      <text x="24" y="96" font-size="9.5" fill="#7f1d1d">✗ Needs constant manual rule updates</text>
      <rect x="24" y="114" width="240" height="36" rx="5" fill="#fee2e2"/>
      <text x="144" y="136" text-anchor="middle" font-size="9" font-weight="700" fill="#991b1b">Gap: Misses Novel Threats</text>

      <!-- Card 2: Black-Box ML Detector -->
      <rect x="304" y="8" width="272" height="158" rx="8" fill="#fffbeb" stroke="#fcd34d" stroke-width="1.5"/>
      <text x="320" y="34" font-size="11.5" font-weight="700" fill="#92400e">Black-Box ML Models</text>
      <text x="320" y="56" font-size="9.5" fill="#78350f">✓ Learns complex traffic patterns</text>
      <text x="320" y="76" font-size="9.5" fill="#78350f">✗ Outputs raw unexplained numbers</text>
      <text x="320" y="96" font-size="9.5" fill="#78350f">✗ Analysts ignore untrusted flags</text>
      <rect x="320" y="114" width="240" height="36" rx="5" fill="#fef3c7"/>
      <text x="440" y="136" text-anchor="middle" font-size="9" font-weight="700" fill="#92400e">Gap: Causes Alert Fatigue</text>

      <!-- Card 3: SentinelFlow -->
      <rect x="600" y="8" width="272" height="158" rx="8" fill="#ecfdf5" stroke="#34d399" stroke-width="2"/>
      <text x="616" y="34" font-size="11.5" font-weight="700" fill="#065f46">SentinelFlow (Hybrid + SHAP)</text>
      <text x="616" y="56" font-size="9.5" fill="#064e3b">✓ LightGBM catches known attacks</text>
      <text x="616" y="76" font-size="9.5" fill="#064e3b">✓ Anomaly ensemble flags zero-days</text>
      <text x="616" y="96" font-size="9.5" fill="#064e3b">✓ Plain-English reason on every alert</text>
      <rect x="616" y="114" width="240" height="36" rx="5" fill="#059669"/>
      <text x="736" y="136" text-anchor="middle" font-size="9" font-weight="700" fill="#ffffff">Solution: Catch More, Explain Why</text>
    </svg>
    """

    svg_arch = """
    <svg viewBox="0 0 880 280" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:840px;margin:8px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <defs>
        <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
          <path d="M0,0 L8,3 L0,6 Z" fill="#0284c7"/>
        </marker>
      </defs>
      <rect x="10" y="12" width="155" height="68" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
      <text x="87" y="36" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0f172a">1. Flow Ingestion</text>
      <text x="87" y="53" text-anchor="middle" font-size="9.5" fill="#334155">CICIDS2017 CSVs</text>
      <text x="87" y="67" text-anchor="middle" font-size="9.5" fill="#334155">Clean &amp; Dedupe</text>
      <line x1="165" y1="46" x2="205" y2="46" stroke="#0284c7" stroke-width="1.8" marker-end="url(#arrow)"/>

      <rect x="207" y="12" width="165" height="68" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
      <text x="289" y="36" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0f172a">2. Storage &amp; SQL</text>
      <text x="289" y="53" text-anchor="middle" font-size="9.5" fill="#334155">PostgreSQL / SQLite</text>
      <text x="289" y="67" text-anchor="middle" font-size="9.5" fill="#334155">8 Analyst Queries</text>
      <line x1="372" y1="46" x2="412" y2="46" stroke="#0284c7" stroke-width="1.8" marker-end="url(#arrow)"/>

      <rect x="414" y="12" width="180" height="68" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
      <text x="504" y="36" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0f172a">3. Feature Pipeline</text>
      <text x="504" y="53" text-anchor="middle" font-size="9.5" fill="#334155">Prune 17 Constant Cols</text>
      <text x="504" y="67" text-anchor="middle" font-size="9.5" fill="#334155">Log1p Skewed Features</text>
      <line x1="594" y1="46" x2="640" y2="46" stroke="#0284c7" stroke-width="1.8" marker-end="url(#arrow)"/>

      <rect x="642" y="12" width="225" height="68" rx="8" fill="#eef2ff" stroke="#4f46e5" stroke-width="1.8"/>
      <text x="754" y="36" text-anchor="middle" font-size="11.5" font-weight="700" fill="#1e1b4b">4. Unified Model Bundle</text>
      <text x="754" y="53" text-anchor="middle" font-size="9.5" fill="#312e81">sentinelflow_v1.joblib</text>
      <text x="754" y="67" text-anchor="middle" font-size="9.5" fill="#312e81">MLflow Tracked (v1.0.0)</text>

      <line x1="504" y1="80" x2="504" y2="115" stroke="#0284c7" stroke-width="1.8" marker-end="url(#arrow)"/>

      <rect x="20" y="117" width="250" height="72" rx="8" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
      <text x="145" y="139" text-anchor="middle" font-size="11.5" font-weight="700" fill="#7f1d1d">Supervised Classifier</text>
      <text x="145" y="156" text-anchor="middle" font-size="9.5" fill="#991b1b">Optuna-Tuned LightGBM (8 classes)</text>
      <text x="145" y="172" text-anchor="middle" font-size="9.5" fill="#991b1b">Macro-F1: 0.9428 | Benign FPR: 0.21%</text>

      <rect x="305" y="117" width="270" height="72" rx="8" fill="#faf5ff" stroke="#9333ea" stroke-width="1.8"/>
      <text x="440" y="139" text-anchor="middle" font-size="11.5" font-weight="700" fill="#581c87">Unsupervised Anomaly Ensemble</text>
      <text x="440" y="156" text-anchor="middle" font-size="9.5" fill="#6b21a8">IsoForest + LOF + Top-5 Z-Score</text>
      <text x="440" y="172" text-anchor="middle" font-size="9.5" fill="#6b21a8">Benign-Only Fit | Threshold: 0.9623 (p99)</text>

      <rect x="610" y="117" width="257" height="72" rx="8" fill="#ecfdf5" stroke="#059669" stroke-width="1.8"/>
      <text x="738" y="139" text-anchor="middle" font-size="11.5" font-weight="700" fill="#064e3b">Explainability Layer</text>
      <text x="738" y="156" text-anchor="middle" font-size="9.5" fill="#065f46">SHAP TreeExplainer + Z-Deviations</text>
      <text x="738" y="172" text-anchor="middle" font-size="9.5" fill="#065f46">Plain-English Alert Reasons</text>

      <line x1="145" y1="189" x2="145" y2="216" stroke="#0284c7" stroke-width="1.6"/>
      <line x1="440" y1="189" x2="440" y2="216" stroke="#0284c7" stroke-width="1.6"/>
      <line x1="738" y1="189" x2="738" y2="216" stroke="#0284c7" stroke-width="1.6"/>
      <line x1="145" y1="216" x2="738" y2="216" stroke="#0284c7" stroke-width="1.6"/>

      <rect x="130" y="224" width="620" height="46" rx="8" fill="#0f172a" stroke="#38bdf8" stroke-width="2"/>
      <text x="440" y="244" text-anchor="middle" font-size="11.5" font-weight="700" fill="#f8fafc">5. Serving &amp; SOC Operations Layer</text>
      <text x="440" y="261" text-anchor="middle" font-size="9.8" fill="#bae6fd">FastAPI (&lt; 5 ms scoring) · Live Streamlit SOC Dashboard · Docker Compose</text>
    </svg>
    """

    svg_funnel = """
    <svg viewBox="0 0 880 120" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:840px;margin:8px auto 12px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <defs>
        <marker id="f-arr" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
          <path d="M0,0 L8,3 L0,6 Z" fill="#0369a1"/>
        </marker>
      </defs>
      <rect x="8" y="14" width="190" height="86" rx="7" fill="#f8fafc" stroke="#64748b" stroke-width="1.6"/>
      <text x="103" y="38" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0f172a">Raw Daily CSVs</text>
      <text x="103" y="57" text-anchor="middle" font-size="9.5" fill="#334155">113,950 flows</text>
      <text x="103" y="73" text-anchor="middle" font-size="9.5" fill="#334155">75 raw columns</text>
      <text x="103" y="89" text-anchor="middle" font-size="8.5" fill="#64748b">Stray spaces &amp; Inf rates</text>
      <line x1="198" y1="57" x2="228" y2="57" stroke="#0369a1" stroke-width="1.8" marker-end="url(#f-arr)"/>

      <rect x="230" y="14" width="195" height="86" rx="7" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.6"/>
      <text x="327" y="38" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0369a1">Clean &amp; Deduplicate</text>
      <text x="327" y="57" text-anchor="middle" font-size="9.5" fill="#1e293b">Remove Inf/NaN rows</text>
      <text x="327" y="73" text-anchor="middle" font-size="9.5" fill="#1e293b">Map 12+ labels &rarr; 8 classes</text>
      <text x="327" y="89" text-anchor="middle" font-size="8.5" fill="#475569">Cast float64 &rarr; float32</text>
      <line x1="425" y1="57" x2="455" y2="57" stroke="#0369a1" stroke-width="1.8" marker-end="url(#f-arr)"/>

      <rect x="457" y="14" width="195" height="86" rx="7" fill="#eef2ff" stroke="#4f46e5" stroke-width="1.6"/>
      <text x="554" y="38" text-anchor="middle" font-size="10.5" font-weight="700" fill="#3730a3">Prune &amp; Log1p Scale</text>
      <text x="554" y="57" text-anchor="middle" font-size="9.5" fill="#1e293b">Drop 17 constant cols</text>
      <text x="554" y="73" text-anchor="middle" font-size="9.5" fill="#1e293b">Drop 3 ID/label cols</text>
      <text x="554" y="89" text-anchor="middle" font-size="8.5" fill="#4338ca">log1p on 18 heavy-tail cols</text>
      <line x1="652" y1="57" x2="682" y2="57" stroke="#0369a1" stroke-width="1.8" marker-end="url(#f-arr)"/>

      <rect x="684" y="14" width="188" height="86" rx="7" fill="#ecfdf5" stroke="#059669" stroke-width="1.8"/>
      <text x="778" y="38" text-anchor="middle" font-size="10.5" font-weight="700" fill="#065f46">ML-Ready Split</text>
      <text x="778" y="57" text-anchor="middle" font-size="9.8" font-weight="700" fill="#064e3b">55 Active Features</text>
      <text x="778" y="73" text-anchor="middle" font-size="9.2" fill="#065f46">Train: 91,160 (80%)</text>
      <text x="778" y="89" text-anchor="middle" font-size="9.2" fill="#065f46">Test: 22,790 (20% once)</text>
    </svg>
    """

    svg_decision_flow = """
    <svg viewBox="0 0 880 225" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:840px;margin:8px auto 12px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <defs>
        <marker id="d-arr" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
          <path d="M0,0 L8,3 L0,6 Z" fill="#334155"/>
        </marker>
      </defs>

      <!-- Incoming flow -->
      <rect x="10" y="78" width="145" height="64" rx="8" fill="#0f172a"/>
      <text x="82" y="105" text-anchor="middle" font-size="11" font-weight="700" fill="#f8fafc">Incoming Flow</text>
      <text x="82" y="123" text-anchor="middle" font-size="9" fill="#94a3b8">55 sanitized features</text>
      <line x1="155" y1="110" x2="195" y2="110" stroke="#334155" stroke-width="1.8" marker-end="url(#d-arr)"/>

      <!-- Decision 1 -->
      <rect x="197" y="68" width="215" height="84" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="2"/>
      <text x="304" y="92" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0369a1">Layer 1: LightGBM Classifier</text>
      <text x="304" y="110" text-anchor="middle" font-size="9.2" fill="#1e293b">Predicted Attack != Benign</text>
      <text x="304" y="125" text-anchor="middle" font-size="9.2" fill="#1e293b">AND Confidence &ge; 0.80?</text>

      <!-- YES -> Known Attack -->
      <line x1="304" y1="68" x2="304" y2="28" stroke="#dc2626" stroke-width="1.8"/>
      <line x1="304" y1="28" x2="452" y2="28" stroke="#dc2626" stroke-width="1.8" marker-end="url(#d-arr)"/>
      <text x="370" y="21" text-anchor="middle" font-size="9" font-weight="700" fill="#dc2626">YES (Known Signature)</text>
      <rect x="455" y="6" width="415" height="48" rx="7" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
      <text x="470" y="26" font-size="10.5" font-weight="700" fill="#991b1b">ALERT: known_attack (e.g., DoS, PortScan, BruteForce)</text>
      <text x="470" y="43" font-size="8.8" fill="#7f1d1d">Reason attached via SHAP TreeExplainer top-3 contributing features</text>

      <!-- NO -> Layer 2 -->
      <line x1="412" y1="110" x2="462" y2="110" stroke="#334155" stroke-width="1.8" marker-end="url(#d-arr)"/>
      <text x="437" y="102" text-anchor="middle" font-size="9" font-weight="700" fill="#475569">NO</text>

      <rect x="464" y="68" width="215" height="84" rx="8" fill="#faf5ff" stroke="#9333ea" stroke-width="2"/>
      <text x="571" y="92" text-anchor="middle" font-size="10.5" font-weight="700" fill="#6b21a8">Layer 2: Anomaly Ensemble</text>
      <text x="571" y="109" text-anchor="middle" font-size="9" fill="#1e293b">IsoForest + LOF + Top-5 Z-Score</text>
      <text x="571" y="124" text-anchor="middle" font-size="9.2" fill="#1e293b">Anomaly Score &ge; 0.9623?</text>

      <!-- YES -> Zero-Day -->
      <line x1="571" y1="152" x2="571" y2="194" stroke="#9333ea" stroke-width="1.8"/>
      <line x1="571" y1="194" x2="455" y2="194" stroke="#9333ea" stroke-width="1.8" marker-end="url(#d-arr)"/>
      <text x="588" y="176" text-anchor="start" font-size="9" font-weight="700" fill="#7e22ce">YES</text>
      <rect x="145" y="168" width="306" height="50" rx="7" fill="#faf5ff" stroke="#9333ea" stroke-width="1.8"/>
      <text x="160" y="188" font-size="10.2" font-weight="700" fill="#581c87">ALERT: suspicious_unknown (Zero-Day)</text>
      <text x="160" y="205" font-size="8.6" fill="#6b21a8">Reason: Top-3 Z-score deviations (+N&sigma; from normal)</text>

      <!-- NO -> Benign -->
      <line x1="679" y1="110" x2="725" y2="110" stroke="#059669" stroke-width="1.8" marker-end="url(#d-arr)"/>
      <text x="702" y="102" text-anchor="middle" font-size="9" font-weight="700" fill="#059669">NO</text>
      <rect x="727" y="80" width="143" height="60" rx="7" fill="#ecfdf5" stroke="#059669" stroke-width="1.8"/>
      <text x="798" y="106" text-anchor="middle" font-size="11" font-weight="700" fill="#065f46">benign</text>
      <text x="798" y="123" text-anchor="middle" font-size="8.8" fill="#064e3b">Normal baseline traffic</text>
    </svg>
    """

    svg_alert_anatomy = """
    <svg viewBox="0 0 880 155" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:840px;margin:8px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <!-- Left Alert: Known Attack -->
      <rect x="10" y="8" width="420" height="138" rx="8" fill="#0f172a" stroke="#ef4444" stroke-width="2"/>
      <rect x="24" y="20" width="88" height="20" rx="4" fill="#dc2626"/>
      <text x="68" y="34" text-anchor="middle" font-size="9" font-weight="700" fill="#ffffff">KNOWN ATTACK</text>
      <text x="122" y="34" font-size="11" font-weight="700" fill="#f8fafc">Class: DoS  |  Confidence: 99.4%  |  Anomaly: 1.000</text>
      <text x="24" y="58" font-size="9.2" font-weight="700" fill="#38bdf8">SHAP Plain-English Reason:</text>
      <text x="24" y="75" font-size="8.8" fill="#e2e8f0">• outbound packet count = 6.11 (log1p) raises score</text>
      <text x="24" y="91" font-size="8.8" fill="#e2e8f0">• inbound payload volume = 12.8 (log1p) raises score</text>
      <text x="24" y="107" font-size="8.8" fill="#e2e8f0">• connection length (duration) = 14.8 raises score</text>
      <text x="24" y="131" font-size="8.5" fill="#94a3b8">Analyst Action: Enforce HTTP timeouts &amp; per-IP rate limits on 80/443/8080</text>

      <!-- Right Alert: Zero-Day -->
      <rect x="450" y="8" width="420" height="138" rx="8" fill="#0f172a" stroke="#a855f7" stroke-width="2"/>
      <rect x="464" y="20" width="112" height="20" rx="4" fill="#9333ea"/>
      <text x="520" y="34" text-anchor="middle" font-size="9" font-weight="700" fill="#ffffff">ZERO-DAY UNKNOWN</text>
      <text x="586" y="34" font-size="11" font-weight="700" fill="#f8fafc">Class: None  |  Anomaly: 0.989 (&ge; 0.962)</text>
      <text x="464" y="58" font-size="9.2" font-weight="700" fill="#c084fc">Statistical Z-Score Deviation Reason:</text>
      <text x="464" y="75" font-size="8.8" fill="#e2e8f0">• connection length = 5.99e+07 (+8.4&sigma; from normal)</text>
      <text x="464" y="91" font-size="8.8" fill="#e2e8f0">• destination_port = 8080 (+5.2&sigma; from normal)</text>
      <text x="464" y="107" font-size="8.8" fill="#e2e8f0">• data transfer rate = 4.2e+05 (+3.8&sigma; from normal)</text>
      <text x="464" y="131" font-size="8.5" fill="#94a3b8">Analyst Action: Inspect host/PCAP; label &amp; retrain if confirmed malicious</text>
    </svg>
    """

    # Build clean color-coded Threat Cards from THREAT_PROFILES + verified stats
    from sentinelflow.explain.threats import THREAT_PROFILES
    threat_stats = {
        "DoS": ("7,000 flows (6.14%)", "11.85 s avg | 401.2 pkts | 303.7 KB", "Supervised F1: 0.8374 · Zero-Day: 83.79%"),
        "DDoS": ("4,000 flows (3.51%)", "35.02 s avg | 19.1 pkts | Ports 80, 443, 8080", "Supervised F1: 0.7984 · Zero-Day: 44.50%"),
        "PortScan": ("4,500 flows (3.95%)", "249 us avg | 1.2 pkts | 40 B | Random ports", "Supervised F1: 0.9994 · Zero-Day: 100.00%"),
        "BruteForce": ("3,500 flows (3.07%)", "27.6 ms avg | 32.0 pkts | Ports 21 & 22", "Supervised F1: 1.0000 · Zero-Day: 24.71%"),
        "WebAttack": ("1,450 flows (1.27%)", "200 ms avg | 1,108.7 B pkt size | 44.0 KB", "Supervised F1: 0.9085 · Zero-Day: 81.38%"),
        "Botnet": ("1,200 flows (1.05%)", "8.00 s avg | 19.5 pkts | Ports 6667, 80, 4444", "Supervised F1: 1.0000 · Zero-Day: 0.83%"),
        "Other": ("300 flows (0.26%)", "4.04 s avg | 73.0 pkts | Ports 443, 4444, 22", "Supervised F1: 1.0000 · Zero-Day: 83.33%"),
        "Zero-Day": ("Novel Unseen Traffic", "Confidence < 0.80 & Anomaly Score >= 0.9623", "Calibrated at <= 1.0% Benign FPR"),
    }
    sev_color = {
        "Critical": ("#dc2626", "#fef2f2"),
        "High": ("#ea580c", "#fff7ed"),
        "Medium": ("#d97706", "#fffbeb"),
        "Unknown / High": ("#9333ea", "#faf5ff"),
    }

    threat_cards_html = []
    for key in ["DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Botnet", "Other", "Zero-Day"]:
        prof = THREAT_PROFILES[key]
        vol, footprint, perf = threat_stats[key]
        border_c, bg_c = sev_color.get(prof["severity"], ("#0284c7", "#f8fafc"))
        mit_items = "".join(
            f"<li>{html.escape(m).replace('`/var/log/auth.log`', '<code>/var/log/auth.log</code>')}</li>"
            for m in prof["mitigation"]
        )
        threat_cards_html.append(f"""
        <div class="threat-card" style="border-left:4px solid {border_c};">
          <div class="tc-head" style="background:{bg_c};">
            <strong>{html.escape(prof['title'])}</strong>
            <span class="tc-badge" style="background:{border_c};">{html.escape(prof['severity'])} · {html.escape(prof['mitre_tactic'])}</span>
          </div>
          <div class="tc-body">
            <div class="tc-pills">
              <span><strong>Volume:</strong> {html.escape(vol)}</span>
              <span><strong>Telemetry:</strong> {html.escape(footprint)}</span>
              <span><strong>Detection:</strong> {html.escape(perf)}</span>
            </div>
            <p><strong>What it is:</strong> {html.escape(prof['summary'])}</p>
            <p><strong>How SentinelFlow spots it:</strong> {html.escape(prof['flow_indicators'])}</p>
            <p style="margin-bottom:2px;"><strong>Recommended Analyst Response:</strong></p>
            <ul>{mit_items}</ul>
          </div>
        </div>
        """)

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>SentinelFlow Project Report</title>
<style>
  @page {{
    size: A4;
    margin: 14mm 14mm 14mm 14mm;
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font-size: 8.5pt;
      color: #64748b;
      font-family: 'Segoe UI', Arial, sans-serif;
    }}
    @bottom-left {{
      content: "SentinelFlow v1.0.0 — Project Report";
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
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Arial, sans-serif;
    color: #1e293b;
    line-height: 1.45;
    font-size: 9.5pt;
    margin: 0;
  }}
  .cover {{
    page-break-after: always;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    min-height: 235mm;
    max-height: 252mm;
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
    font-size: 12.5pt;
    color: #475569;
    margin-bottom: 20px;
  }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 10px;
    margin: 18px 0;
  }}
  .kpi {{
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-top: 3px solid #0284c7;
    border-radius: 6px;
    padding: 10px 12px;
  }}
  .kpi-val {{ font-size: 16pt; font-weight: 700; color: #0f172a; }}
  .kpi-lbl {{ font-size: 8.5pt; color: #64748b; margin-top: 2px; }}
  .toc {{
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 14px 18px;
    margin-bottom: 16px;
  }}
  .toc ol {{ margin: 6px 0 0 18px; padding: 0; }}
  .toc li {{ margin: 4px 0; }}
  .meta-box {{
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 12px 16px;
    font-size: 9pt;
  }}
  .meta-box p {{ margin: 3px 0; }}
  h1, h2, h3 {{ color: #0f172a; page-break-after: avoid; break-after: avoid; }}
  h1 {{
    font-size: 15pt;
    border-bottom: 2px solid #0284c7;
    padding-bottom: 4px;
    margin: 14px 0 10px 0;
  }}
  h2 {{ font-size: 11.8pt; color: #0369a1; margin: 12px 0 6px 0; }}
  .takeaway {{
    background: #f0f9ff;
    border: 1px solid #bae6fd;
    border-left: 4px solid #0284c7;
    border-radius: 5px;
    padding: 8px 12px;
    margin: 8px 0 12px 0;
    font-size: 9.2pt;
    page-break-inside: avoid;
  }}
  .chart-wrap {{
    text-align: center;
    margin: 8px 0 12px 0;
    page-break-inside: avoid;
  }}
  .chart-wrap img {{
    max-width: 96%;
    max-height: 92mm;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    background: #ffffff;
  }}
  .chart-cap {{
    font-size: 8.4pt;
    color: #475569;
    margin-top: 4px;
    font-style: italic;
  }}
  .two-col {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
    align-items: start;
    margin: 6px 0;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 8px 0 12px 0;
    font-size: 8.5pt;
    page-break-inside: avoid;
  }}
  th {{
    background-color: #0f172a;
    color: #f8fafc;
    text-align: left;
    padding: 5.5px 7px;
    font-weight: 600;
  }}
  td {{ border-bottom: 1px solid #cbd5e1; padding: 4.5px 7px; vertical-align: top; }}
  tr:nth-child(even) td {{ background-color: #f8fafc; }}
  code {{
    background: #f1f5f9;
    padding: 1px 4px;
    border-radius: 3px;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 8.5pt;
    color: #0f172a;
  }}
  .threat-grid {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
    margin-top: 6px;
  }}
  .threat-card {{
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    overflow: hidden;
    page-break-inside: avoid;
    display: flex;
    flex-direction: column;
  }}
  .tc-head {{
    padding: 5.5px 9px;
    border-bottom: 1px solid #e2e8f0;
    font-size: 9pt;
  }}
  .tc-head strong {{ display: block; margin-bottom: 3px; }}
  .tc-badge {{
    display: inline-block;
    color: #ffffff;
    font-size: 7.3pt;
    font-weight: 700;
    padding: 1.5px 7px;
    border-radius: 4px;
  }}
  .tc-body {{ padding: 6px 9px; font-size: 8.1pt; line-height: 1.38; }}
  .tc-body p {{ margin: 3px 0; }}
  .tc-body ul {{ margin: 2px 0 2px 15px; padding: 0; }}
  .tc-body li {{ margin: 1.5px 0; }}
  .tc-pills {{
    display: flex;
    flex-direction: column;
    gap: 1.5px;
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 4px;
    padding: 4px 7px;
    margin-bottom: 4px;
    font-size: 7.7pt;
  }}
  .page-break {{ page-break-before: always; }}
</style>
</head>
<body>

<div class="cover">
  <div>
    <span class="cover-tag">Visual Technical Project Report · v1.0.0</span>
    <h1>SentinelFlow</h1>
    <div class="cover-sub">
      ML-Powered Network Threat Analytics Platform<br/>
      <em>"Catch more, explain why" — Clear visual guide to architecture, threat detection, zero-day defense &amp; explainability</em>
    </div>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-val">0.9428</div><div class="kpi-lbl">Held-Out Macro-F1</div></div>
      <div class="kpi"><div class="kpi-val">0.21%</div><div class="kpi-lbl">Benign False-Positive Rate</div></div>
      <div class="kpi"><div class="kpi-val">100.0%</div><div class="kpi-lbl">Zero-Day PortScan Recall</div></div>
      <div class="kpi"><div class="kpi-val">15 / 15</div><div class="kpi-lbl">Automated Pytest Checks</div></div>
    </div>

    <div class="toc">
      <strong>Report Sections</strong>
      <ol>
        <li>The Security Problem &amp; How SentinelFlow Works</li>
        <li>Network Flow Data, Cleanup Funnel &amp; Class Imbalance</li>
        <li>Traffic Signatures &amp; Feature Correlation Insights</li>
        <li>Model Comparison &amp; Anti-Gaming Evaluation</li>
        <li>Per-Class Accuracy &amp; Confusion Analysis</li>
        <li>How Zero-Day Detection Works (Unsupervised Layer)</li>
        <li>Explainability ("Explain Why") &amp; Alert Anatomy</li>
        <li>Detected Threats Playbook (Visual Threat Cards)</li>
        <li>Serving Stack, Architectural Decisions &amp; Limitations</li>
      </ol>
    </div>
  </div>

  <div class="meta-box">
    <p><strong>GitHub Repository:</strong> https://github.com/kazz06n-ai/sentinal-flow.git</p>
    <p><strong>Corpus Analyzed:</strong> 113,950 Cleaned Network Flows (80% Train: 91,160 · 20% Test: 22,790)</p>
    <p><strong>Live Serving Stack:</strong> FastAPI (:8000, &lt; 5 ms latency) · Streamlit SOC Dashboard (:8501) · Docker Compose</p>
    <p><strong>Report Date:</strong> 2026-11-28</p>
  </div>
</div>

<h1>1. The Security Problem &amp; How SentinelFlow Works</h1>
<p>
  Traditional network security tools fail in two opposite ways: signature firewalls miss brand-new attacks that aren't in a rule list yet, while black-box AI tools overwhelm SOC analysts with mysterious scores that nobody trusts. SentinelFlow reads lightweight network flow metadata (ports, packet counts, byte volume, connection length, TCP flags) without blocking live packets and solves both gaps together.
</p>
{svg_compare}
<h2>End-to-End Platform Architecture</h2>
{svg_arch}

<div class="page-break"></div>
<h1>2. Network Flow Data, Cleanup Funnel &amp; Class Imbalance</h1>
<p>
  Raw network captures from CICIDS2017 are messy: column headers contain extra spaces, zero-duration flows create infinity (<code>Inf</code>) rates, web-attack labels contain garbled characters, and duplicate rows can leak between training and testing. SentinelFlow runs a single deterministic cleaning script and feature pipeline to turn raw logs into clean ML inputs.
</p>
{svg_funnel}
<div class="chart-wrap">
  <img src="{chart_dist}" alt="Attack Group Distribution"/>
  <div class="chart-cap">Figure 1: Traffic breakdown across 113,950 cleaned flows (log scale). Normal Benign traffic makes up 80.74% of all flows.</div>
</div>
<div class="takeaway">
  <strong>Why This Matters:</strong> Because 4 out of 5 flows are normal Benign traffic, a lazy model that always guesses "Benign" still looks 80.7% accurate while missing 100% of attacks. That is why SentinelFlow uses <strong>Macro-F1</strong>, which scores every rare attack equally.
</div>

<div class="page-break"></div>
<h1>3. Traffic Signatures &amp; Feature Correlation Insights</h1>
<p>
  Running our 8 SQL analytics queries on the cleaned flow database reveals clear physical differences between normal traffic and attacks. Some network attributes mirror each other closely (for example, forward packet length mean and standard deviation), so mapping correlations helps avoid redundant noise.
</p>
<table>
  <thead>
    <tr><th>Traffic Group</th><th>Flows (Share)</th><th>Avg Duration</th><th>Avg Packets</th><th>Avg Bytes</th><th>Top Target Ports</th></tr>
  </thead>
  <tbody>
    <tr><td><strong>Benign</strong></td><td>92,000 (80.74%)</td><td>1.00 s</td><td>9.0</td><td>4.96 KB</td><td>443, 80, 53</td></tr>
    <tr><td><strong>DoS</strong></td><td>7,000 (6.14%)</td><td>11.85 s</td><td>401.2</td><td>303.71 KB</td><td>8080, 443, 80</td></tr>
    <tr><td><strong>PortScan</strong></td><td>4,500 (3.95%)</td><td>249 &mu;s</td><td>1.2</td><td>48 B</td><td>Random ephemeral ports</td></tr>
    <tr><td><strong>DDoS</strong></td><td>4,000 (3.51%)</td><td>35.02 s</td><td>19.1</td><td>1.11 KB</td><td>80, 443, 8080</td></tr>
    <tr><td><strong>BruteForce</strong></td><td>3,500 (3.07%)</td><td>27.6 ms</td><td>32.0</td><td>3.59 KB</td><td>21 (FTP), 22 (SSH)</td></tr>
    <tr><td><strong>WebAttack</strong></td><td>1,450 (1.27%)</td><td>200 ms</td><td>39.2</td><td>44.03 KB</td><td>8080, 443, 80</td></tr>
    <tr><td><strong>Botnet</strong></td><td>1,200 (1.05%)</td><td>8.00 s</td><td>19.5</td><td>2.81 KB</td><td>6667, 80, 4444</td></tr>
    <tr><td><strong>Other</strong></td><td>300 (0.26%)</td><td>4.04 s</td><td>73.0</td><td>40.32 KB</td><td>443, 4444, 22</td></tr>
  </tbody>
</table>
<div class="chart-wrap">
  <img src="{chart_corr}" alt="Feature Correlation Heatmap" style="max-height:105mm;"/>
  <div class="chart-cap">Figure 2: Correlation heatmap of the top 20 numeric flow features. Red blocks show strongly correlated feature clusters.</div>
</div>

<div class="page-break"></div>
<h1>4. Model Comparison &amp; Anti-Gaming Evaluation</h1>
<p>
  To keep results completely honest, we locked our evaluation rules before writing any training code (<code>docs/eval_protocol.md</code>). The 20% held-out test set (<strong>22,790 flows</strong>) was kept untouched during all baseline runs and Optuna hyperparameter tuning, and evaluated <strong>exactly once</strong> at the end.
</p>
<div class="chart-wrap">
  <img src="{chart_models}" alt="Model Comparison Chart" style="max-height:105mm;"/>
  <div class="chart-cap">Figure 3: Held-out Macro-F1 across all 6 tested models. Gradient-boosted trees decisively outperform linear and baseline models.</div>
</div>
<table>
  <thead>
    <tr><th>Success Metric</th><th>Target</th><th>Achieved Result</th></tr>
  </thead>
  <tbody>
    <tr><td><strong>Held-Out Macro-F1</strong></td><td>Clearly beat RF / SVM baselines</td><td><strong>0.9428</strong> (vs LinearSVC 0.7642, RF 0.9348, Dummy 0.1117)</td></tr>
    <tr><td><strong>Overall Accuracy</strong></td><td>High across all 22,790 test flows</td><td><strong>98.02%</strong> overall accuracy</td></tr>
    <tr><td><strong>Benign False-Positive Rate</strong></td><td>&le; 1.0% (prevent alert fatigue)</td><td><strong>0.21%</strong> (only ~2 false alarms per 1,000 normal flows)</td></tr>
    <tr><td><strong>Single-Flow Scoring Speed</strong></td><td>&lt; 100 ms on a standard laptop</td><td><strong>&lt; 5 ms</strong> per flow via FastAPI</td></tr>
  </tbody>
</table>

<div class="page-break"></div>
<h1>5. Per-Class Accuracy &amp; Confusion Analysis</h1>
<p>
  Averaged scores can hide failures on rare attacks, so SentinelFlow inspects precision, recall, and F1 individually for every class. Five of the eight groups achieve near-perfect scores (0.99–1.00 F1), while the confusion matrix explains the single area of overlap.
</p>
<div class="chart-wrap">
  <img src="{chart_per_class}" alt="Per Class Metrics Chart" style="max-height:92mm;"/>
  <div class="chart-cap">Figure 4: Precision, Recall, and F1-Score for every traffic class on the 22,790-flow held-out test set.</div>
</div>
<div class="chart-wrap">
  <img src="{chart_cm}" alt="Normalized Confusion Matrix" style="max-height:92mm;"/>
  <div class="chart-cap">Figure 5: Normalized confusion matrix showing exact predictions vs. true labels.</div>
</div>
<div class="takeaway">
  <strong>Reading the Confusion Matrix:</strong> Notice that <strong>27% of DoS flows</strong> were predicted as <strong>DDoS</strong> (and 2% vice versa). This makes physical sense: both attacks flood HTTP/HTTPS ports (80, 443, 8080), and single-flow metadata does not include source IP count. Crucially, neither is mistaken for Benign traffic!
</div>

<div class="page-break"></div>
<h1>6. How Zero-Day Detection Works (Unsupervised Layer)</h1>
<p>
  Supervised classifiers only recognize attacks they have seen before. To catch brand-new ("zero-day") attacks, SentinelFlow trains three unsupervised anomaly detectors <strong>strictly on normal Benign traffic</strong> (zero attack labels ever shown): <strong>Isolation Forest</strong> (finds isolated outliers), <strong>Local Outlier Factor</strong> (detects sparse neighborhoods), and <strong>Top-5 Z-Score</strong> (spots extreme single-feature spikes). Their percentile scores are averaged and calibrated to the 99th percentile of benign validation traffic (<code>threshold = 0.9623</code>).
</p>
{svg_decision_flow}
<div class="chart-wrap">
  <img src="{chart_zeroday}" alt="Zero-Day Recall Chart" style="max-height:95mm;"/>
  <div class="chart-cap">Figure 6: Share of each attack group flagged by the unsupervised anomaly layer without any attack training labels.</div>
</div>
<div class="takeaway">
  <strong>Honest Strengths &amp; Gaps:</strong> Noisy, structurally extreme attacks like <strong>PortScan (100%)</strong>, <strong>DoS (83.8%)</strong>, <strong>Other Exploits (83.3%)</strong>, and <strong>WebAttack (81.4%)</strong> are caught immediately as zero-days. Stealthy <strong>Botnet C2 beacons (0.83%)</strong> intentionally mimic normal single-flow sizes and require multi-flow time periodicity to catch without signatures.
</div>

<div class="page-break"></div>
<h1>7. Explainability ("Explain Why") &amp; Live Alert Anatomy</h1>
<p>
  Every SentinelFlow alert includes a plain-English reason explaining <em>why</em> the flow was flagged. For known attacks, <strong>SHAP TreeExplainer</strong> extracts the top 3 features driving the prediction; for zero-day anomalies, SentinelFlow reports the top 3 standard-deviation (<code>&sigma;</code>) spikes away from normal traffic.
</p>
<div class="two-col">
  <div class="chart-wrap" style="margin:0;">
    <img src="{chart_top_feat}" alt="Top 12 Features" style="max-width:100%;max-height:78mm;"/>
    <div class="chart-cap">Figure 7: Top 12 flow features driving classifier splits.</div>
  </div>
  <div class="chart-wrap" style="margin:0;">
    <img src="{chart_shap}" alt="SHAP Summary" style="max-width:100%;max-height:78mm;"/>
    <div class="chart-cap">Figure 8: Global SHAP feature attribution distribution.</div>
  </div>
</div>
<h2>Real Alert Examples Produced by SentinelFlow</h2>
{svg_alert_anatomy}

<div class="page-break"></div>
<h1>8. Detected Threats Playbook (Visual Threat Cards)</h1>
<p>
  Each card below summarizes a threat family detected by SentinelFlow—combining its real measured corpus footprint, detection performance, and step-by-step analyst remediation guidance.
</p>
<div class="threat-grid">
{''.join(threat_cards_html[:4])}
</div>

<div class="page-break"></div>
<h1>8. Detected Threats Playbook (Continued)</h1>
<div class="threat-grid">
{''.join(threat_cards_html[4:])}
</div>

<div class="page-break"></div>
<h1>9. Live Serving, Key Decisions &amp; Real-World Limitations</h1>
<p>
  SentinelFlow packages its preprocessing pipeline, tuned classifier, three anomaly detectors, reference CDFs, and SHAP explainer into one versioned file (<code>models/sentinelflow_v1.joblib</code>) served via FastAPI and visualized in a 3-tab Streamlit SOC Dashboard.
</p>
<table>
  <thead>
    <tr><th>Design Decision</th><th>Choice Made</th><th>Why It Matters</th></tr>
  </thead>
  <tbody>
    <tr><td><strong>Primary Metric</strong></td><td>Unweighted Macro-F1 (over Accuracy)</td><td>Treats rare attacks (Botnet, WebAttack) equally with the 80.7% Benign majority.</td></tr>
    <tr><td><strong>Heavy-Tail Scaling</strong></td><td><code>log1p</code> on 18 duration/byte/rate columns</td><td>Compresses 8-order-of-magnitude bursts without clipping legitimate high-volume flows.</td></tr>
    <tr><td><strong>LOF Scalability</strong></td><td>Subsampled <code>novelty=True</code> fit (30k–100k)</td><td>Avoids quadratic memory blow-up while keeping single-flow scoring under 5 ms.</td></tr>
    <tr><td><strong>Zero-Day Threshold</strong></td><td>99th percentile on Benign validation only</td><td>Locks nominal false positives at &le; 1% without peeking at attack data.</td></tr>
    <tr><td><strong>Atomic Serving</strong></td><td>Unified <code>sentinelflow_v1.joblib</code> bundle</td><td>Guarantees identical feature transforms between training and live FastAPI scoring.</td></tr>
  </tbody>
</table>

<h2>Operational Limitations &amp; Next Steps</h2>
<ul>
  <li><strong>Flow Metadata Only (No DPI):</strong> SentinelFlow inspects packet counts, sizes, ports, and timing—it cannot read encrypted payload strings inside HTTP bodies.</li>
  <li><strong>Simulated Live Replay:</strong> The SOC dashboard replays historical test flows to <code>POST /score</code>. Live datacenter deployment requires connecting a NetFlow/IPFIX or Zeek collector.</li>
  <li><strong>Temporal C2 Aggregation:</strong> Adding rolling host-to-host beacon interval features across consecutive flows would raise unsupervised zero-day recall on stealthy Botnet C2 traffic.</li>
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


def build_architecture_pdf(browser_exe: str) -> Path:
    """Build SentinelFlow_Architecture.pdf — visual system & ML architecture blueprint."""
    print("Building SentinelFlow_Architecture.pdf ...")

    svg_system_overview = """
    <svg viewBox="0 0 880 305" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:840px;margin:8px auto 12px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <defs>
        <marker id="a-blue" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
          <path d="M0,0 L8,3 L0,6 Z" fill="#0284c7"/>
        </marker>
        <marker id="a-indigo" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
          <path d="M0,0 L8,3 L0,6 Z" fill="#4f46e5"/>
        </marker>
      </defs>

      <!-- Top Row: Offline Ingestion -> Storage -> Feature Pipeline -> Bundle -->
      <rect x="10" y="14" width="165" height="76" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
      <text x="92" y="36" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">1. Ingestion &amp; Cleaning</text>
      <text x="92" y="54" text-anchor="middle" font-size="9" fill="#334155">CICIDS2017 CSVs (8 files)</text>
      <text x="92" y="68" text-anchor="middle" font-size="9" fill="#334155">Dedupe · Inf/NaN · float32</text>
      <text x="92" y="82" text-anchor="middle" font-size="8.2" fill="#0369a1">clean.py</text>

      <line x1="175" y1="52" x2="212" y2="52" stroke="#0284c7" stroke-width="1.8" marker-end="url(#a-blue)"/>

      <rect x="214" y="14" width="175" height="76" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
      <text x="301" y="36" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">2. Relational Analytics</text>
      <text x="301" y="54" text-anchor="middle" font-size="9" fill="#334155">PostgreSQL 16 + SQLite</text>
      <text x="301" y="68" text-anchor="middle" font-size="9" fill="#334155">8 SOC Queries · EDA</text>
      <text x="301" y="82" text-anchor="middle" font-size="8.2" fill="#0369a1">schema.sql · queries/*.sql</text>

      <line x1="389" y1="52" x2="426" y2="52" stroke="#0284c7" stroke-width="1.8" marker-end="url(#a-blue)"/>

      <rect x="428" y="14" width="185" height="76" rx="8" fill="#eef2ff" stroke="#4f46e5" stroke-width="1.8"/>
      <text x="520" y="36" text-anchor="middle" font-size="11" font-weight="700" fill="#1e1b4b">3. Shared Feature Pipe</text>
      <text x="520" y="54" text-anchor="middle" font-size="9" fill="#312e81">Prune 17 Constant Cols</text>
      <text x="520" y="68" text-anchor="middle" font-size="9" fill="#312e81">Log1p on 18 Heavy Tails</text>
      <text x="520" y="82" text-anchor="middle" font-size="8.2" fill="#4338ca">pipeline.py (55 active feats)</text>

      <line x1="613" y1="52" x2="650" y2="52" stroke="#4f46e5" stroke-width="1.8" marker-end="url(#a-indigo)"/>

      <rect x="652" y="14" width="218" height="76" rx="8" fill="#0f172a" stroke="#4f46e5" stroke-width="2"/>
      <text x="761" y="36" text-anchor="middle" font-size="11" font-weight="700" fill="#ffffff">4. Atomic Model Bundle</text>
      <text x="761" y="54" text-anchor="middle" font-size="9" fill="#c7d2fe">sentinelflow_v1.joblib</text>
      <text x="761" y="68" text-anchor="middle" font-size="9" fill="#c7d2fe">Tracked in data/mlflow.db</text>
      <text x="761" y="82" text-anchor="middle" font-size="8.2" fill="#38bdf8">build_bundle.py (21.1 MB)</text>

      <!-- Connectors down to 3 engines -->
      <line x1="520" y1="90" x2="520" y2="112" stroke="#4f46e5" stroke-width="1.8"/>
      <line x1="145" y1="112" x2="738" y2="112" stroke="#4f46e5" stroke-width="1.8"/>
      <line x1="145" y1="112" x2="145" y2="132" stroke="#4f46e5" stroke-width="1.8" marker-end="url(#a-indigo)"/>
      <line x1="440" y1="112" x2="440" y2="132" stroke="#4f46e5" stroke-width="1.8" marker-end="url(#a-indigo)"/>
      <line x1="738" y1="112" x2="738" y2="132" stroke="#4f46e5" stroke-width="1.8" marker-end="url(#a-indigo)"/>

      <!-- Middle Row: 3 Detection & Explainability Pillars -->
      <rect x="18" y="135" width="254" height="78" rx="8" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
      <text x="145" y="156" text-anchor="middle" font-size="11" font-weight="700" fill="#7f1d1d">Supervised Multiclass Classifier</text>
      <text x="145" y="173" text-anchor="middle" font-size="9" fill="#991b1b">Optuna-Tuned LightGBM (8 groups)</text>
      <text x="145" y="188" text-anchor="middle" font-size="9" fill="#991b1b">Macro-F1: 0.9428 · Benign FPR: 0.21%</text>
      <text x="145" y="203" text-anchor="middle" font-size="8.2" fill="#b91c1c">Confidence Gate &ge; 0.80</text>

      <rect x="302" y="135" width="276" height="78" rx="8" fill="#faf5ff" stroke="#9333ea" stroke-width="1.8"/>
      <text x="440" y="156" text-anchor="middle" font-size="11" font-weight="700" fill="#581c87">Unsupervised Anomaly Ensemble</text>
      <text x="440" y="173" text-anchor="middle" font-size="9" fill="#6b21a8">IsoForest + LOF (novelty) + Top-5 Z-Score</text>
      <text x="440" y="188" text-anchor="middle" font-size="9" fill="#6b21a8">Trained Strictly on Benign Baseline</text>
      <text x="440" y="203" text-anchor="middle" font-size="8.2" fill="#7e22ce">p99 Threshold: 0.9623 (0.85% FPR)</text>

      <rect x="608" y="135" width="260" height="78" rx="8" fill="#ecfdf5" stroke="#059669" stroke-width="1.8"/>
      <text x="738" y="156" text-anchor="middle" font-size="11" font-weight="700" fill="#064e3b">Explainability &amp; Playbooks</text>
      <text x="738" y="173" text-anchor="middle" font-size="9" fill="#065f46">SHAP TreeExplainer + Z-Deviations</text>
      <text x="738" y="188" text-anchor="middle" font-size="9" fill="#065f46">MITRE ATT&amp;CK Mapping &amp; Playbooks</text>
      <text x="738" y="203" text-anchor="middle" font-size="8.2" fill="#047857">reasons.py · threats.py</text>

      <!-- Converge to Serving -->
      <line x1="145" y1="213" x2="145" y2="235" stroke="#0284c7" stroke-width="1.6"/>
      <line x1="440" y1="213" x2="440" y2="235" stroke="#0284c7" stroke-width="1.6"/>
      <line x1="738" y1="213" x2="738" y2="235" stroke="#0284c7" stroke-width="1.6"/>
      <line x1="145" y1="235" x2="738" y2="235" stroke="#0284c7" stroke-width="1.6"/>
      <line x1="440" y1="235" x2="440" y2="248" stroke="#0284c7" stroke-width="1.8" marker-end="url(#a-blue)"/>

      <!-- Bottom Row: Serving & UI -->
      <rect x="75" y="250" width="730" height="46" rx="8" fill="#0f172a" stroke="#38bdf8" stroke-width="2"/>
      <text x="440" y="270" text-anchor="middle" font-size="11.5" font-weight="700" fill="#f8fafc">5. Serving &amp; SOC Operations Layer</text>
      <text x="440" y="286" text-anchor="middle" font-size="9.5" fill="#bae6fd">FastAPI REST Service (:8000 · /health, /score, /alerts)  ·  Streamlit SOC Dashboard (:8501)  ·  Docker Compose</text>
    </svg>
    """

    svg_training_arch = """
    <svg viewBox="0 0 880 285" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:840px;margin:8px auto 12px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <defs>
        <marker id="t-arr" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
          <path d="M0,0 L8,3 L0,6 Z" fill="#334155"/>
        </marker>
      </defs>

      <!-- Cleaned Flows -->
      <rect x="10" y="95" width="155" height="84" rx="8" fill="#f8fafc" stroke="#475569" stroke-width="1.8"/>
      <text x="87" y="118" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0f172a">Cleaned Parquet</text>
      <text x="87" y="135" text-anchor="middle" font-size="9" fill="#334155">113,950 Deduplicated</text>
      <text x="87" y="150" text-anchor="middle" font-size="9" fill="#334155">Stratified 80/20 Split</text>
      <text x="87" y="166" text-anchor="middle" font-size="8.2" fill="#0284c7">random_state = 42</text>

      <!-- Split Up (Train) & Down (Test) -->
      <line x1="165" y1="120" x2="215" y2="62" stroke="#334155" stroke-width="1.8" marker-end="url(#t-arr)"/>
      <line x1="165" y1="158" x2="215" y2="232" stroke="#dc2626" stroke-width="1.8" stroke-dasharray="4,3" marker-end="url(#t-arr)"/>

      <!-- Train Partition -->
      <rect x="218" y="16" width="190" height="84" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
      <text x="313" y="38" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0369a1">80% Training Partition</text>
      <text x="313" y="55" text-anchor="middle" font-size="9" fill="#1e293b">91,160 flows (all 8 classes)</text>
      <text x="313" y="70" text-anchor="middle" font-size="9" fill="#1e293b">Fit Feature Pipeline Here Only</text>
      <text x="313" y="86" text-anchor="middle" font-size="8.2" fill="#0284c7">55 features locked in order</text>

      <!-- Branch A: Supervised Optuna -->
      <line x1="408" y1="42" x2="462" y2="42" stroke="#334155" stroke-width="1.8" marker-end="url(#t-arr)"/>
      <rect x="465" y="10" width="215" height="66" rx="8" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
      <text x="572" y="30" text-anchor="middle" font-size="10" font-weight="700" fill="#991b1b">Branch A: Supervised Training</text>
      <text x="572" y="46" text-anchor="middle" font-size="8.7" fill="#7f1d1d">Baselines + 5-Fold Optuna CV (35k sub)</text>
      <text x="572" y="61" text-anchor="middle" font-size="8.7" fill="#7f1d1d">Refit Tuned LightGBM on 91,160 rows</text>

      <!-- Branch B: Benign-only Detectors -->
      <line x1="408" y1="78" x2="462" y2="128" stroke="#9333ea" stroke-width="1.8" marker-end="url(#t-arr)"/>
      <rect x="465" y="92" width="215" height="78" rx="8" fill="#faf5ff" stroke="#9333ea" stroke-width="1.8"/>
      <text x="572" y="112" text-anchor="middle" font-size="10" font-weight="700" fill="#581c87">Branch B: Benign-Only Detectors</text>
      <text x="572" y="128" text-anchor="middle" font-size="8.6" fill="#6b21a8">Filter Benign (73,600) &rarr; 80/20 Split</text>
      <text x="572" y="143" text-anchor="middle" font-size="8.6" fill="#6b21a8">Fit IsoForest + LOF (30k) + Z-Score</text>
      <text x="572" y="158" text-anchor="middle" font-size="8.4" fill="#7e22ce">Val p99 &rarr; threshold = 0.9623</text>

      <!-- Never-Touched Test Partition -->
      <rect x="218" y="196" width="462" height="74" rx="8" fill="#fffbeb" stroke="#d97706" stroke-width="1.8"/>
      <text x="449" y="218" text-anchor="middle" font-size="10.5" font-weight="700" fill="#92400e">20% Held-Out Test Set (22,790 flows) — Evaluated Strictly Once</text>
      <text x="449" y="236" text-anchor="middle" font-size="9" fill="#78350f">• Supervised Check: Macro-F1 = 0.9428 | Accuracy = 98.02% | Benign FPR = 0.21%</text>
      <text x="449" y="253" text-anchor="middle" font-size="9" fill="#78350f">• Zero-Day Check: Per-group recall + Leave-One-Attack-Out (Botnet withheld)</text>

      <!-- Bundle Output -->
      <line x1="680" y1="43" x2="725" y2="112" stroke="#4f46e5" stroke-width="1.8" marker-end="url(#t-arr)"/>
      <line x1="680" y1="131" x2="725" y2="131" stroke="#4f46e5" stroke-width="1.8" marker-end="url(#t-arr)"/>
      <rect x="728" y="74" width="142" height="114" rx="8" fill="#0f172a" stroke="#4f46e5" stroke-width="2"/>
      <text x="799" y="99" text-anchor="middle" font-size="10.5" font-weight="700" fill="#ffffff">Unified Bundle</text>
      <text x="799" y="117" text-anchor="middle" font-size="8.5" fill="#c7d2fe">pipeline + classifier</text>
      <text x="799" y="132" text-anchor="middle" font-size="8.5" fill="#c7d2fe">3 detectors + refs</text>
      <text x="799" y="147" text-anchor="middle" font-size="8.5" fill="#c7d2fe">threshold + SHAP</text>
      <text x="799" y="168" text-anchor="middle" font-size="8.2" font-weight="700" fill="#38bdf8">sentinelflow_v1.joblib</text>
    </svg>
    """

    svg_inference_seq = """
    <svg viewBox="0 0 880 250" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:840px;margin:8px auto 12px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <defs>
        <marker id="i-arr" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
          <path d="M0,0 L8,3 L0,6 Z" fill="#0f172a"/>
        </marker>
      </defs>

      <!-- Step 1: HTTP POST /score -->
      <rect x="8" y="85" width="135" height="72" rx="8" fill="#0f172a"/>
      <text x="75" y="112" text-anchor="middle" font-size="10.5" font-weight="700" fill="#ffffff">POST /score</text>
      <text x="75" y="129" text-anchor="middle" font-size="8.6" fill="#cbd5e1">JSON Flow Dict</text>
      <text x="75" y="144" text-anchor="middle" font-size="8.2" fill="#38bdf8">Pydantic Validation</text>
      <line x1="143" y1="121" x2="176" y2="121" stroke="#0f172a" stroke-width="1.8" marker-end="url(#i-arr)"/>

      <!-- Step 2: Contract & Pipeline -->
      <rect x="178" y="85" width="150" height="72" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
      <text x="253" y="108" text-anchor="middle" font-size="10" font-weight="700" fill="#0369a1">Schema &amp; Transform</text>
      <text x="253" y="125" text-anchor="middle" font-size="8.5" fill="#1e293b">Missing feat &rarr; HTTP 422</text>
      <text x="253" y="140" text-anchor="middle" font-size="8.5" fill="#1e293b">Order 55 cols + log1p</text>
      <line x1="328" y1="121" x2="361" y2="121" stroke="#0f172a" stroke-width="1.8" marker-end="url(#i-arr)"/>

      <!-- Step 3: Parallel Scoring -->
      <rect x="363" y="34" width="195" height="74" rx="8" fill="#fef2f2" stroke="#dc2626" stroke-width="1.6"/>
      <text x="460" y="56" text-anchor="middle" font-size="9.8" font-weight="700" fill="#991b1b">LightGBM predict_proba()</text>
      <text x="460" y="73" text-anchor="middle" font-size="8.5" fill="#7f1d1d">Class k = argmax(proba)</text>
      <text x="460" y="88" text-anchor="middle" font-size="8.5" fill="#7f1d1d">Check class != Benign &amp; p &ge; 0.80</text>

      <rect x="363" y="132" width="195" height="84" rx="8" fill="#faf5ff" stroke="#9333ea" stroke-width="1.6"/>
      <text x="460" y="153" text-anchor="middle" font-size="9.8" font-weight="700" fill="#581c87">Anomaly CDF Scoring</text>
      <text x="460" y="170" text-anchor="middle" font-size="8.5" fill="#6b21a8">raw = (-iso, -lof, top5_z)</text>
      <text x="460" y="185" text-anchor="middle" font-size="8.5" fill="#6b21a8">pct = searchsorted(refs, raw)/N</text>
      <text x="460" y="200" text-anchor="middle" font-size="8.5" fill="#6b21a8">score = mean(pct) &ge; 0.9623?</text>

      <!-- Outputs -->
      <line x1="558" y1="71" x2="596" y2="42" stroke="#dc2626" stroke-width="1.6" marker-end="url(#i-arr)"/>
      <rect x="598" y="12" width="272" height="58" rx="7" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
      <text x="612" y="32" font-size="9.8" font-weight="700" fill="#991b1b">1. known_attack + SHAP Reason</text>
      <text x="612" y="48" font-size="8.3" fill="#7f1d1d">TreeExplainer top-3 contributors &rarr; ALERTS</text>
      <text x="612" y="61" font-size="8.1" fill="#b91c1c">e.g. outbound packet count=6.11 raises score</text>

      <line x1="558" y1="158" x2="596" y2="122" stroke="#9333ea" stroke-width="1.6" marker-end="url(#i-arr)"/>
      <rect x="598" y="88" width="272" height="58" rx="7" fill="#faf5ff" stroke="#9333ea" stroke-width="1.8"/>
      <text x="612" y="108" font-size="9.8" font-weight="700" fill="#581c87">2. suspicious_unknown + Z-Score</text>
      <text x="612" y="124" font-size="8.3" fill="#6b21a8">Top-3 multi-sigma deviations &rarr; ALERTS</text>
      <text x="612" y="137" font-size="8.1" fill="#7e22ce">e.g. connection length (+8.4&sigma; from normal)</text>

      <line x1="558" y1="190" x2="596" y2="195" stroke="#059669" stroke-width="1.6" marker-end="url(#i-arr)"/>
      <rect x="598" y="166" width="272" height="56" rx="7" fill="#ecfdf5" stroke="#059669" stroke-width="1.8"/>
      <text x="612" y="187" font-size="9.8" font-weight="700" fill="#065f46">3. benign (Normal Baseline)</text>
      <text x="612" y="204" font-size="8.3" fill="#064e3b">Returned with anomaly_score &amp; confidence</text>
      <text x="612" y="216" font-size="8.1" fill="#047857">Not written to ALERTS ring buffer (cap 1,000)</text>
    </svg>
    """

    svg_db_schema = """
    <svg viewBox="0 0 880 265" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:840px;margin:8px auto 12px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <defs>
        <marker id="db-arr" markerWidth="10" markerHeight="10" refX="8" refY="3.5" orient="auto">
          <path d="M0,0 L9,3.5 L0,7 Z" fill="#0284c7"/>
        </marker>
      </defs>

      <!-- flows table -->
      <rect x="10" y="12" width="380" height="240" rx="7" fill="#ffffff" stroke="#0f172a" stroke-width="2"/>
      <rect x="10" y="12" width="380" height="30" rx="7" fill="#0f172a"/>
      <rect x="10" y="34" width="380" height="8" fill="#0f172a"/>
      <text x="22" y="32" font-size="11" font-weight="700" fill="#f8fafc">TABLE: flows (113,950 rows · 75 columns)</text>
      <text x="22" y="60" font-size="9.2" font-weight="700" fill="#0369a1">PK* flow_id</text>
      <text x="210" y="60" font-size="8.8" fill="#475569">BIGINT</text>
      <text x="22" y="76" font-size="9.2" font-weight="700" fill="#b45309">IDX destination_port</text>
      <text x="210" y="76" font-size="8.8" fill="#475569">BIGINT (idx_flows_destination_port)</text>
      <text x="22" y="92" font-size="9.2" font-weight="700" fill="#7c3aed">FK  attack_group</text>
      <text x="210" y="92" font-size="8.8" fill="#475569">TEXT (idx_flows_attack_group)</text>
      <text x="22" y="108" font-size="9.2" fill="#1e293b">    label</text>
      <text x="210" y="108" font-size="8.8" fill="#475569">TEXT (raw CICIDS2017 label)</text>
      <line x1="20" y1="118" x2="380" y2="118" stroke="#cbd5e1"/>
      <text x="22" y="135" font-size="8.6" font-weight="700" fill="#334155">71 Numeric Telemetry Columns:</text>
      <text x="22" y="152" font-size="8.4" fill="#334155">• Duration &amp; Rates: flow_duration, flow_bytes_s, flow_packets_s</text>
      <text x="22" y="168" font-size="8.4" fill="#334155">• Packet/Byte Counts: total_fwd_packets, total_backward_packets, ...</text>
      <text x="22" y="184" font-size="8.4" fill="#334155">• Length Stats: fwd/bwd_packet_length_{max,min,mean,std}</text>
      <text x="22" y="200" font-size="8.4" fill="#334155">• Inter-Arrival Times: flow_iat_*, fwd_iat_*, bwd_iat_*</text>
      <text x="22" y="216" font-size="8.4" fill="#334155">• TCP Flags &amp; Window: syn/fin/rst/psh/ack_flag_count, init_win_*</text>
      <text x="22" y="232" font-size="8.4" fill="#334155">• Subflow &amp; Timing: subflow_*, active_*, idle_*</text>

      <!-- N:1 join -->
      <line x1="390" y1="90" x2="508" y2="90" stroke="#0284c7" stroke-width="2.2" marker-end="url(#db-arr)"/>
      <text x="402" y="83" font-size="9.5" font-weight="700" fill="#0f172a">N</text>
      <text x="492" y="83" font-size="9.5" font-weight="700" fill="#0f172a">1</text>
      <rect x="404" y="98" width="96" height="24" rx="4" fill="#e0f2fe" stroke="#0284c7"/>
      <text x="452" y="113" text-anchor="middle" font-size="7.8" font-weight="700" fill="#0369a1">JOIN attack_group</text>

      <!-- attack_groups -->
      <rect x="512" y="12" width="358" height="142" rx="7" fill="#ffffff" stroke="#0f172a" stroke-width="2"/>
      <rect x="512" y="12" width="358" height="30" rx="7" fill="#0369a1"/>
      <rect x="512" y="34" width="358" height="8" fill="#0369a1"/>
      <text x="524" y="32" font-size="11" font-weight="700" fill="#f8fafc">TABLE: attack_groups (8 canonical rows)</text>
      <text x="524" y="59" font-size="9.2" font-weight="700" fill="#0369a1">PK  attack_group</text>
      <text x="650" y="59" font-size="8.8" fill="#475569">TEXT PRIMARY KEY</text>
      <text x="524" y="75" font-size="9.2" fill="#1e293b">    severity</text>
      <text x="650" y="75" font-size="8.8" fill="#475569">TEXT (Low / Medium / High / Critical)</text>
      <text x="524" y="91" font-size="9.2" fill="#1e293b">    description</text>
      <text x="650" y="91" font-size="8.8" fill="#475569">TEXT NOT NULL</text>
      <line x1="520" y1="101" x2="860" y2="101" stroke="#cbd5e1"/>
      <text x="524" y="118" font-size="8.3" fill="#334155">Critical: DDoS, Botnet, Other  |  High: DoS, BruteForce, WebAttack</text>
      <text x="524" y="134" font-size="8.3" fill="#334155">Medium: PortScan  |  Low: Benign</text>

      <!-- Persistence & Experiment Stores -->
      <rect x="512" y="168" width="358" height="84" rx="7" fill="#f8fafc" stroke="#64748b" stroke-width="1.5"/>
      <text x="524" y="188" font-size="9.8" font-weight="700" fill="#0f172a">Local Columnar &amp; Tracking Persistence</text>
      <text x="524" y="205" font-size="8.4" fill="#334155">• data/processed/flows.parquet &amp; replay_sample.parquet</text>
      <text x="524" y="221" font-size="8.4" fill="#334155">• data/sentinelflow.db (SQLite mirror for offline SQL Explorer)</text>
      <text x="524" y="237" font-size="8.4" fill="#334155">• data/mlflow.db (Experiments) · data/optuna_study.db (CV Trials)</text>
    </svg>
    """

    svg_docker_deploy = """
    <svg viewBox="0 0 880 215" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:840px;margin:8px auto 12px auto;display:block;font-family:'Segoe UI',Arial,sans-serif;">
      <defs>
        <marker id="k-arr" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
          <path d="M0,0 L8,3 L0,6 Z" fill="#4f46e5"/>
        </marker>
      </defs>

      <!-- Analyst Browser -->
      <rect x="10" y="65" width="145" height="84" rx="8" fill="#0f172a"/>
      <text x="82" y="95" text-anchor="middle" font-size="10.5" font-weight="700" fill="#ffffff">SOC Analyst</text>
      <text x="82" y="113" text-anchor="middle" font-size="8.8" fill="#cbd5e1">Web Browser</text>
      <text x="82" y="129" text-anchor="middle" font-size="8.5" fill="#38bdf8">localhost:8501</text>

      <line x1="155" y1="107" x2="198" y2="107" stroke="#4f46e5" stroke-width="1.8" marker-end="url(#k-arr)"/>

      <!-- Compose Boundary -->
      <rect x="200" y="10" width="670" height="195" rx="12" fill="#f8fafc" stroke="#4f46e5" stroke-width="1.8" stroke-dasharray="6,4"/>
      <text x="218" y="30" font-size="10" font-weight="700" fill="#4f46e5">DOCKER COMPOSE STACK (docker/docker-compose.yml)</text>

      <!-- Container 1: Dashboard -->
      <rect x="218" y="48" width="195" height="136" rx="8" fill="#ffffff" stroke="#4f46e5" stroke-width="1.8"/>
      <text x="315" y="70" text-anchor="middle" font-size="10.5" font-weight="700" fill="#1e1b4b">sf-dashboard (:8501)</text>
      <text x="315" y="88" text-anchor="middle" font-size="8.5" fill="#334155">Streamlit Bento UI (3 tabs)</text>
      <text x="315" y="104" text-anchor="middle" font-size="8.5" fill="#334155">• Replay Stream Controller</text>
      <text x="315" y="120" text-anchor="middle" font-size="8.5" fill="#334155">• What-If Flow Inspector</text>
      <text x="315" y="136" text-anchor="middle" font-size="8.5" fill="#334155">• Threat Playbooks &amp; SQL</text>
      <text x="315" y="160" text-anchor="middle" font-size="8" font-weight="600" fill="#4f46e5">Dual Mode: HTTP or Local</text>

      <line x1="413" y1="115" x2="452" y2="115" stroke="#4f46e5" stroke-width="1.8" marker-end="url(#k-arr)"/>

      <!-- Container 2: FastAPI -->
      <rect x="454" y="48" width="205" height="136" rx="8" fill="#ffffff" stroke="#0284c7" stroke-width="1.8"/>
      <text x="556" y="70" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0369a1">sf-api (:8000)</text>
      <text x="556" y="88" text-anchor="middle" font-size="8.5" fill="#334155">python:3.12-slim + libgomp1</text>
      <text x="556" y="104" text-anchor="middle" font-size="8.5" fill="#334155">Uvicorn FastAPI Worker</text>
      <text x="556" y="120" text-anchor="middle" font-size="8.5" fill="#334155">GET /health · /alerts</text>
      <text x="556" y="136" text-anchor="middle" font-size="8.5" fill="#334155">POST /score (&lt; 5 ms)</text>
      <text x="556" y="160" text-anchor="middle" font-size="8" font-weight="600" fill="#0284c7">Mounts ../models:ro</text>

      <line x1="659" y1="115" x2="695" y2="115" stroke="#0284c7" stroke-width="1.8" marker-end="url(#k-arr)"/>

      <!-- Container 3: PostgreSQL -->
      <rect x="697" y="48" width="155" height="136" rx="8" fill="#ffffff" stroke="#059669" stroke-width="1.8"/>
      <text x="774" y="70" text-anchor="middle" font-size="10.5" font-weight="700" fill="#065f46">sf-postgres (:5432)</text>
      <text x="774" y="88" text-anchor="middle" font-size="8.5" fill="#334155">postgres:16</text>
      <text x="774" y="105" text-anchor="middle" font-size="8.5" fill="#334155">DB: sentinelflow</text>
      <text x="774" y="121" text-anchor="middle" font-size="8.5" fill="#334155">pg_isready healthcheck</text>
      <text x="774" y="160" text-anchor="middle" font-size="8" font-weight="600" fill="#059669">Volume: pgdata</text>
    </svg>
    """

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>SentinelFlow Architecture Blueprint</title>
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
      content: "SentinelFlow v1.0.0 — System & ML Architecture Blueprint";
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
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Arial, sans-serif;
    color: #1e293b;
    line-height: 1.46;
    font-size: 9.5pt;
    margin: 0;
  }}
  .cover {{
    page-break-after: always;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    min-height: 235mm;
    max-height: 252mm;
    padding: 6mm 4mm;
    border-top: 6px solid #4f46e5;
  }}
  .cover-tag {{
    display: inline-block;
    background: #eef2ff;
    color: #4338ca;
    font-weight: 700;
    font-size: 9pt;
    padding: 4px 12px;
    border-radius: 4px;
    letter-spacing: 0.05em;
    text-transform: uppercase;
  }}
  .cover h1 {{
    font-size: 27pt;
    color: #0f172a;
    margin: 14px 0 8px 0;
    line-height: 1.15;
    border: none;
  }}
  .cover-sub {{
    font-size: 12pt;
    color: #475569;
    margin-bottom: 20px;
  }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 10px;
    margin: 16px 0;
  }}
  .kpi {{
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-top: 3px solid #4f46e5;
    border-radius: 6px;
    padding: 10px 12px;
  }}
  .kpi-val {{ font-size: 15.5pt; font-weight: 700; color: #0f172a; }}
  .kpi-lbl {{ font-size: 8.3pt; color: #64748b; margin-top: 2px; }}
  .toc {{
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 14px 18px;
    margin-bottom: 16px;
  }}
  .toc ol {{ margin: 6px 0 0 18px; padding: 0; }}
  .toc li {{ margin: 4px 0; }}
  .meta-box {{
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 12px 16px;
    font-size: 9pt;
  }}
  .meta-box p {{ margin: 3px 0; }}
  h1, h2 {{ color: #0f172a; page-break-after: avoid; break-after: avoid; }}
  h1 {{
    font-size: 15pt;
    border-bottom: 2px solid #4f46e5;
    padding-bottom: 4px;
    margin: 14px 0 10px 0;
  }}
  h2 {{ font-size: 11.5pt; color: #4338ca; margin: 12px 0 6px 0; }}
  .callout {{
    background: #f0f9ff;
    border: 1px solid #bae6fd;
    border-left: 4px solid #0284c7;
    border-radius: 5px;
    padding: 8px 12px;
    margin: 8px 0 10px 0;
    font-size: 9pt;
    page-break-inside: avoid;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 8px 0 12px 0;
    font-size: 8.4pt;
    page-break-inside: avoid;
  }}
  th {{
    background-color: #0f172a;
    color: #f8fafc;
    text-align: left;
    padding: 5.5px 7px;
    font-weight: 600;
  }}
  td {{ border-bottom: 1px solid #cbd5e1; padding: 4.5px 7px; vertical-align: top; }}
  tr:nth-child(even) td {{ background-color: #f8fafc; }}
  code {{
    background: #f1f5f9;
    padding: 1px 4px;
    border-radius: 3px;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 8.3pt;
    color: #0f172a;
  }}
  .page-break {{ page-break-before: always; }}
</style>
</head>
<body>

<div class="cover">
  <div>
    <span class="cover-tag">System &amp; ML Architecture Blueprint · v1.0.0</span>
    <h1>SentinelFlow Architecture</h1>
    <div class="cover-sub">
      End-to-End Platform Design, Data Pipeline, Hybrid Intrusion &amp; Zero-Day Engine, Database Topology, and Container Deployment
    </div>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-val">5 Stages</div><div class="kpi-lbl">End-to-End Data Flow</div></div>
      <div class="kpi"><div class="kpi-val">55 Feats</div><div class="kpi-lbl">Sanitized ML Feature Space</div></div>
      <div class="kpi"><div class="kpi-val">2 Layers</div><div class="kpi-lbl">LightGBM + Anomaly Ensemble</div></div>
      <div class="kpi"><div class="kpi-val">&lt; 5 ms</div><div class="kpi-lbl">Single-Flow Serving Latency</div></div>
    </div>

    <div class="toc">
      <strong>Architecture Blueprint Contents</strong>
      <ol>
        <li>High-Level System Architecture &amp; Data Flow Contracts</li>
        <li>Offline ML Training, Anti-Leakage &amp; Unsupervised Calibration</li>
        <li>Real-Time Inference, Decision Routing &amp; Explainability Flow</li>
        <li>Relational Database, Storage &amp; Experiment Tracking Topology</li>
        <li>Container Deployment Architecture &amp; Technology Stack</li>
      </ol>
    </div>
  </div>

  <div class="meta-box">
    <p><strong>Repository:</strong> https://github.com/kazz06n-ai/sentinal-flow.git</p>
    <p><strong>Runtime Artifact:</strong> <code>models/sentinelflow_v1.joblib</code> (21.1 MB atomic bundle)</p>
    <p><strong>Services:</strong> FastAPI (<code>:8000</code>) · Streamlit SOC Dashboard (<code>:8501</code>) · PostgreSQL 16 (<code>:5432</code>)</p>
    <p><strong>Document Date:</strong> 2026-11-29</p>
  </div>
</div>

<h1>1. High-Level System Architecture &amp; Data Flow</h1>
<p>
  SentinelFlow separates <strong>offline training &amp; analytics</strong> from <strong>low-latency online scoring</strong> through one atomic artifact contract (<code>models/sentinelflow_v1.joblib</code>). Every stage consumes immutable outputs produced by the previous stage so training and serving never drift.
</p>
{svg_system_overview}
<table>
  <thead>
    <tr><th>Stage</th><th>Input</th><th>Core Processing</th><th>Output Artifact</th><th>Module</th></tr>
  </thead>
  <tbody>
    <tr><td><strong>1. Ingestion</strong></td><td>Raw daily CSVs</td><td>Header normalization, <code>Inf/NaN</code> drop, dedupe, 8-class mapping</td><td><code>flows.parquet</code> / <code>flows.csv</code></td><td><code>src/sentinelflow/data/clean.py</code></td></tr>
    <tr><td><strong>2. Analytics</strong></td><td>Cleaned flows</td><td>Generated DDL load, 8 SOC SQL queries, EDA drop analysis</td><td><code>sentinelflow.db</code>, charts, reports</td><td><code>sql/queries/*.sql</code></td></tr>
    <tr><td><strong>3. Features</strong></td><td>DataFrame (75 cols)</td><td>Drop 17 constants + 3 metadata, lock 55-col order, <code>log1p</code></td><td>Fitted scikit-learn <code>Pipeline</code></td><td><code>src/sentinelflow/features/pipeline.py</code></td></tr>
    <tr><td><strong>4. Modeling</strong></td><td>80% Train split</td><td>Optuna LightGBM + Benign-only IsoForest/LOF/Z + SHAP</td><td><code>sentinelflow_v1.joblib</code></td><td><code>scripts/train_models.py</code></td></tr>
    <tr><td><strong>5. Serving</strong></td><td>JSON Flow payload</td><td>FastAPI validation (422), two-layer <code>decide()</code>, Streamlit UI</td><td>Alerts + Plain-English Reasons</td><td><code>api/main.py</code>, <code>dashboard/app.py</code></td></tr>
  </tbody>
</table>

<div class="page-break"></div>
<h1>2. Offline Training &amp; Anti-Leakage Architecture</h1>
<p>
  To guarantee honest generalization metrics on imbalanced traffic (80.74% Benign), SentinelFlow enforces strict isolation boundaries between training, hyperparameter tuning, anomaly threshold calibration, and final evaluation.
</p>
{svg_training_arch}
<div class="callout">
  <strong>Zero-Leakage Guarantees Built into the Architecture:</strong>
  <ul>
    <li><strong>Deduplicate Before Splitting:</strong> Exact duplicate flows are removed in <code>clean.py</code> before creating <code>train_idx.npy</code> and <code>test_idx.npy</code>.</li>
    <li><strong>Train-Only Pipeline Fitting:</strong> Zero-variance column pruning and <code>HeavyTailLogTransformer</code> fit exclusively on the 80% training split.</li>
    <li><strong>Benign-Only Unsupervised Fit:</strong> Isolation Forest, LOF (30k subsample with <code>novelty=True</code>), and Z-Score statistics see zero attack rows; the 99th-percentile threshold (<code>0.9623</code>) is calibrated strictly on held-out Benign validation flows.</li>
  </ul>
</div>

<div class="page-break"></div>
<h1>3. Real-Time Inference &amp; Two-Layer Decision Engine</h1>
<p>
  During live scoring, every incoming flow travels through both detection layers simultaneously inside <code>decide()</code>, producing a deterministic decision label, confidence, bounded <code>[0, 1]</code> anomaly score, and an analyst-readable explanation in under 5 ms.
</p>
{svg_inference_seq}
<table>
  <thead>
    <tr><th>Output Label</th><th>Trigger Rule</th><th>Explanation Engine</th><th>Stored in Alerts?</th></tr>
  </thead>
  <tbody>
    <tr><td><code>known_attack</code></td><td><code>predicted_class != 'Benign'</code> AND <code>confidence &ge; 0.80</code></td><td><strong>SHAP TreeExplainer</strong> top-3 feature contributions mapped to human aliases</td><td>Yes (capped 1,000 buffer)</td></tr>
    <tr><td><code>suspicious_unknown</code></td><td>Not confident known attack, AND <code>anomaly_score &ge; 0.9623</code></td><td><strong>Top-3 Z-Score</strong> multi-sigma deviations (<code>+N&sigma; from normal</code>)</td><td>Yes (flagged for zero-day review)</td></tr>
    <tr><td><code>benign</code></td><td>Below attack confidence gate AND below anomaly threshold</td><td>Empty reason string (normal baseline traffic)</td><td>No (counted in safe rate)</td></tr>
  </tbody>
</table>

<div class="page-break"></div>
<h1>4. Database, Storage &amp; Experiment Tracking Topology</h1>
<p>
  SentinelFlow models network telemetry as a relational star-style schema linking a high-volume flow fact table to a threat taxonomy dimension table, mirrored into SQLite for zero-dependency local analytics alongside MLflow and Optuna SQLite stores.
</p>
{svg_db_schema}
<table>
  <thead>
    <tr><th>Query File</th><th>SQL Technique Used</th><th>SOC Question Answered</th></tr>
  </thead>
  <tbody>
    <tr><td><code>01_attack_share.sql</code></td><td><code>SUM(COUNT(*)) OVER ()</code></td><td>Percentage share of total network traffic per attack family</td></tr>
    <tr><td><code>02_duration_packets_bytes.sql</code></td><td>Multi-metric <code>GROUP BY</code> aggregation</td><td>Average connection duration, packet counts, and byte footprints</td></tr>
    <tr><td><code>03_protocol_breakdown.sql</code></td><td><code>PARTITION BY attack_group</code> share</td><td>Dominant target ports and shares within each threat category</td></tr>
    <tr><td><code>04_top_destination_ports.sql</code></td><td><code>ROW_NUMBER() OVER (...)</code></td><td>Top 3 most targeted destination ports per attack group</td></tr>
    <tr><td><code>05_p99_duration.sql</code></td><td><code>PERCENTILE_CONT(0.99)</code> CTE</td><td>Extreme long-lived flows (Slowloris DoS / C2 beacons) above p99</td></tr>
    <tr><td><code>06_join_severity.sql</code></td><td><code>INNER JOIN attack_groups</code> + <code>CASE</code></td><td>High/Critical alerts enriched with severity descriptions</td></tr>
    <tr><td><code>07_packet_size_vs_overall.sql</code></td><td>Nested <code>AVG(AVG()) OVER ()</code></td><td>Per-group average packet size deviation from network baseline</td></tr>
    <tr><td><code>08_rolling_flows_per_minute.sql</code></td><td><code>ROWS BETWEEN 4 PRECEDING AND CURRENT ROW</code></td><td>5-window rolling moving average of flow ingestion velocity</td></tr>
  </tbody>
</table>

<div class="page-break"></div>
<h1>5. Deployment Architecture &amp; Technology Stack</h1>
<p>
  The complete serving platform runs reproducibly via Docker Compose or locally via Uvicorn and Streamlit. The dashboard supports both direct in-memory bundle scoring and HTTP microservice calls with automatic fallback.
</p>
{svg_docker_deploy}
<table>
  <thead>
    <tr><th>Architecture Layer</th><th>Selected Technology</th><th>Architectural Rationale</th></tr>
  </thead>
  <tbody>
    <tr><td><strong>Data &amp; Serialization</strong></td><td>Pandas, PyArrow (Parquet), <code>float32</code></td><td>Fast columnar reads and 50% lower RAM footprint vs <code>float64</code> CSVs</td></tr>
    <tr><td><strong>SQL Analytics</strong></td><td>PostgreSQL 16 + SQLite mirror</td><td>Production window functions/JOINs with zero-setup offline reproduction</td></tr>
    <tr><td><strong>Feature Engineering</strong></td><td>Custom scikit-learn <code>Pipeline</code></td><td>Zero-skew column order enforcement and <code>log1p</code> variance stabilization</td></tr>
    <tr><td><strong>Supervised ML</strong></td><td>LightGBM + Optuna (5-fold CV)</td><td>Highest Macro-F1 (0.9428) with &lt;5 ms CPU inference</td></tr>
    <tr><td><strong>Zero-Day Layer</strong></td><td>Isolation Forest + LOF + Z-Score</td><td>Covers global outliers, local subspace density drops, and extreme spikes</td></tr>
    <tr><td><strong>Explainability</strong></td><td>SHAP <code>TreeExplainer</code> + Z-deviations</td><td>Per-alert plain-English reasoning attached to every security flag</td></tr>
    <tr><td><strong>Serving &amp; Tracking</strong></td><td>FastAPI, Streamlit, Docker, MLflow</td><td>Validated REST contract (422), live SOC UI, reproducible containers</td></tr>
  </tbody>
</table>

</body>
</html>
"""
    html_path = BUILD_DIR / "architecture.html"
    pdf_path = ROOT / "SentinelFlow_Architecture.pdf"
    html_path.write_text(html_doc, encoding="utf-8")
    render_html_to_pdf(html_path, pdf_path, browser_exe)
    return pdf_path


def main():
    browser_exe = find_browser_exe()
    print(f"Using headless browser: {browser_exe}")

    report_pdf = build_project_report_pdf(browser_exe)
    code_pdf = build_code_file_pdf(browser_exe)
    arch_pdf = build_architecture_pdf(browser_exe)

    for p in (report_pdf, code_pdf, arch_pdf):
        reader = PdfReader(str(p))
        size_kb = p.stat().st_size / 1024.0
        print(f"Verified {p.name}: {len(reader.pages)} pages, {size_kb:.1f} KB")


if __name__ == "__main__":
    main()
