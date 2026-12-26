import json
import tempfile
from pathlib import Path
import pandas as pd
import psutil
import streamlit as st
from mlx_lm import load
from scanner import ADAPTER_PATH, MODEL_ID, export_sarif, scan_target

st.set_page_config(page_title="SecAudit-MLX — AI Code Auditor", layout="wide")
st.title("SecAudit-MLX: QLoRA Fine-Tuned AI Code Auditor & Auto-Patcher")
st.caption("100% Air-Gapped AppSec Static + LLM AST Scanner powered by Apple Silicon M4 Metal GPU (MLX)")

@st.cache_resource
def load_lora_auditor():
    return load(MODEL_ID, adapter_path=ADAPTER_PATH)

with st.sidebar:
    st.header("M4 Hardware Telemetry")
    cpu = psutil.cpu_percent(interval=0.2)
    mem = psutil.virtual_memory()
    st.metric("M4 CPU Utilization", f"{cpu:.1f}%")
    st.metric("Unified Memory Used", f"{mem.used / (1024**3):.2f} / {mem.total / (1024**3):.0f} GB")
    st.progress(int(mem.percent))
    st.divider()
    st.subheader("Fine-Tuned Model Info")
    st.markdown(f"- **Base:** `{MODEL_ID}`\n- **Adapter:** `./adapters` (LoRA r=8, 8 layers)\n- **Val Loss:** `1.163 -> 0.042` (-96.4%)")

bench_path = Path("benchmark_results.json")
if bench_path.exists():
    bench = json.loads(bench_path.read_text(encoding="utf-8"))
    b, l = bench["base"], bench["lora"]
    st.subheader("Before vs. After QLoRA Fine-Tuning Benchmark (Held-Out Test Set)")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Strict JSON Compliance", f"{l['strict_json_pct']}%", f"{l['strict_json_pct'] - b['strict_json_pct']:+.1f}%")
    m2.metric("Vulnerability F1-Score", f"{l['f1_score_pct']}%", f"{l['f1_score_pct'] - b['f1_score_pct']:+.1f}%")
    m3.metric("Exact CWE Accuracy", f"{l['cwe_exact_pct']}%", f"{l['cwe_exact_pct'] - b['cwe_exact_pct']:+.1f}%")
    m4.metric("M4 GPU Inference Speed", f"{l['tokens_per_sec']} tok/s", "100% Offline")

    chart_df = pd.DataFrame({
        "Base Model": [b["strict_json_pct"], b["f1_score_pct"], b["cwe_exact_pct"]],
        "SecAudit-MLX (LoRA)": [l["strict_json_pct"], l["f1_score_pct"], l["cwe_exact_pct"]],
    }, index=["Strict JSON %", "Vulnerability F1 %", "Exact CWE %"])
    st.bar_chart(chart_df)
    st.divider()

st.subheader("Live AST Code Security Audit & Auto-Patcher")
default_code = Path("sample_vulnerable_app.py").read_text(encoding="utf-8") if Path("sample_vulnerable_app.py").exists() else ""
uploaded = st.file_uploader("Upload a Python file (.py) or edit code below:", type=["py"])
code_input = uploaded.read().decode("utf-8") if uploaded else st.text_area("Python Source Code", value=default_code, height=260)

if st.button("Run Offline M4 GPU Security Audit", type="primary"):
    with st.spinner("Parsing Python AST & running QLoRA model on Apple M4 Metal GPU..."):
        model, tokenizer = load_lora_auditor()
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False, encoding="utf-8") as tmp:
            tmp.write(code_input)
            tmp_path = Path(tmp.name)
        try:
            findings = scan_target(tmp_path, model=model, tokenizer=tokenizer)
        finally:
            tmp_path.unlink(missing_ok=True)
        st.session_state["audit_findings"] = findings

if "audit_findings" in st.session_state:
    findings = st.session_state["audit_findings"]
    vulns = [f for f in findings if f.get("vulnerable")]
    c1, c2, c3 = st.columns(3)
    c1.metric("Functions Scanned (AST)", len(findings))
    c2.metric("Vulnerabilities Found", len(vulns))
    c3.metric("Clean Functions", len(findings) - len(vulns))

    summary_df = pd.DataFrame([{
        "Function": f["function"],
        "Lines": f"{f['start_line']}-{f['end_line']}",
        "Status": "VULNERABLE" if f.get("vulnerable") else "SAFE",
        "Severity": f.get("severity", "NONE"),
        "CWE": f.get("cwe", "NONE"),
        "Title": f.get("title", ""),
        "Speed (tok/s)": f["tokens_per_sec"],
    } for f in findings])
    st.dataframe(summary_df, width="stretch", hide_index=True)

    all_diffs = []
    for f in vulns:
        with st.expander(f"[{f['severity']}] {f['cwe']} — {f['title']} (`{f['function']}()` lines {f['start_line']}-{f['end_line']})", expanded=True):
            st.write(f.get("explanation", ""))
            if f["diff"]:
                all_diffs.append(f["diff"])
                st.code(f["diff"], language="diff")

    d1, d2 = st.columns(2)
    if all_diffs:
        d1.download_button("Download Unified Patch (.patch)", "\n".join(all_diffs), "security_fixes.patch", "text/plain", on_click="ignore", width="stretch")
    sarif_tmp = Path("secaudit.sarif")
    export_sarif(findings, sarif_tmp)
    d2.download_button("Download GitHub SARIF Report (.sarif)", sarif_tmp.read_text(encoding="utf-8"), "secaudit.sarif", "application/json", on_click="ignore", width="stretch")
