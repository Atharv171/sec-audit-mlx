# SecAudit-MLX: QLoRA Fine-Tuned AI Code Auditor & Auto-Patcher

An air-gapped, **Apple Silicon (M4 Metal GPU)** Application Security tool that fine-tunes **`Qwen2.5-Coder-3B-Instruct-4bit`** via **Apple MLX QLoRA**, parses Python codebases using **AST function extraction**, flags OWASP/CWE vulnerabilities with strict JSON output, and generates ready-to-apply **unified `git diff` patches** and **GitHub SARIF 2.1.0** security reports.

## Architecture

~~~text
[Python Repository / File]
          |
          v
 [AST Function Extractor (scanner.py)]
          |  (isolated function chunks + exact line ranges)
          v
 [Apple MLX QLoRA Model (M4 Metal GPU — 100% Offline)]
  |-- Base: Qwen2.5-Coder-3B-Instruct-4bit
  +-- Adapter: ./adapters (LoRA rank 8, 8 layers, 3.326M params)
          |
          v
 [Structured JSON Security Verdict]
  |-- Rich Terminal Audit Table
  |-- Unified Diff Auto-Patcher (security_fixes.patch)
  |-- GitHub Code Scanning Export (secaudit.sarif)
  +-- Streamlit Interactive Web Dashboard (app.py)
~~~

## Verified Apple M4 (16 GB) Training & Benchmark Results

* **QLoRA Training:** Trained **0.108%** (`3.326M / 3.09B`) parameters for 100 iterations with gradient checkpointing and prompt masking (`127-133 tok/s` on M4 GPU).
* **Loss Convergence:** Validation loss dropped **96.4%** (`1.163 -> 0.042`); final training loss `0.024`.

| Metric (Held-Out Test Set, n=20) | Base Qwen2.5-Coder-3B | SecAudit-MLX (LoRA) |
| :--- | :---: | :---: |
| **Strict JSON Compliance** | 0.0% | **100.0%** |
| **Vulnerability Detection F1** | 75.0% | **84.6%** |
| **Exact CWE Classification** | 0.0% | **80.0%** |
| **Offline M4 GPU Speed** | 39.5 tok/s | **35.6 tok/s** |

## Covered CWE Categories
`CWE-89` (SQL Injection), `CWE-78` (OS Command Injection), `CWE-22` (Path Traversal), `CWE-798` (Hardcoded Secrets), `CWE-502` (Insecure Pickle & YAML Deserialization), `CWE-79` (XSS), `CWE-918` (SSRF), `CWE-327` (Weak Crypto), `CWE-94` (Code Injection via `eval`), `CWE-639` (IDOR) — balanced with secure code samples to suppress false positives.

## Quick Start

~~~bash
uv venv --python 3.12 && source .venv/bin/activate
uv pip install -r requirements.txt
python scanner.py sample_vulnerable_app.py
streamlit run app.py
~~~
