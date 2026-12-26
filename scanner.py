import ast
import difflib
import json
import re
import sys
import time
from pathlib import Path
from mlx_lm import generate, load
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

MODEL_ID = "mlx-community/Qwen2.5-Coder-3B-Instruct-4bit"
ADAPTER_PATH = "./adapters"

SYSTEM_PROMPT = (
    "You are SecAudit-MLX, a strict Application Security auditor. "
    "Analyze the code snippet and respond ONLY with a valid JSON object containing keys: "
    "vulnerable (boolean), cwe (string or 'NONE'), severity ('CRITICAL','HIGH','MEDIUM','LOW','NONE'), "
    "title (string), explanation (string), fixed_code (string)."
)

def extract_functions(filepath: Path):
    source = filepath.read_text(encoding="utf-8")
    lines = source.splitlines()
    tree = ast.parse(source, filename=str(filepath))
    funcs = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = node.end_lineno
            snippet = "\n".join(lines[start - 1:end])
            funcs.append({
                "file": str(filepath),
                "name": node.name,
                "start_line": start,
                "end_line": end,
                "code": snippet,
            })
    funcs.sort(key=lambda x: x["start_line"])
    return funcs

def parse_json_output(text: str):
    raw = text.strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", raw, re.DOTALL)
        if match:
            try:
                return json.loads(match.group(0))
            except json.JSONDecodeError:
                pass
    return {
        "vulnerable": False,
        "cwe": "NONE",
        "severity": "NONE",
        "title": "Parse Error",
        "explanation": raw[:200],
        "fixed_code": "",
    }

def build_unified_diff(filepath: str, orig_code: str, fixed_code: str, func_name: str):
    diff_lines = difflib.unified_diff(
        orig_code.splitlines(keepends=True),
        fixed_code.splitlines(keepends=True),
        fromfile=f"a/{filepath}::{func_name}",
        tofile=f"b/{filepath}::{func_name}",
        lineterm="\n",
    )
    return "".join(diff_lines)

def audit_function(model, tokenizer, func: dict):
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"Audit this code for security vulnerabilities and provide fixed code:\n```python\n{func['code']}\n```"},
    ]
    prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
    t0 = time.time()
    output = generate(model, tokenizer, prompt=prompt, max_tokens=420, verbose=False)
    elapsed = time.time() - t0
    toks = len(tokenizer.encode(output))
    result = parse_json_output(output)
    result["file"] = func["file"]
    result["function"] = func["name"]
    result["start_line"] = func["start_line"]
    result["end_line"] = func["end_line"]
    result["original_code"] = func["code"]
    result["latency_sec"] = round(elapsed, 2)
    result["tokens_per_sec"] = round(toks / max(elapsed, 0.01), 1)
    if result.get("vulnerable") and result.get("fixed_code"):
        result["diff"] = build_unified_diff(func["file"], func["code"], result["fixed_code"], func["name"])
    else:
        result["diff"] = ""
    return result

def export_sarif(findings: list, out_path: Path):
    rules = {}
    results = []
    sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    for f in findings:
        if not f.get("vulnerable"):
            continue
        cwe = f.get("cwe", "CWE-UNKNOWN")
        rules[cwe] = {
            "id": cwe,
            "name": f.get("title", cwe),
            "shortDescription": {"text": f.get("title", cwe)},
        }
        results.append({
            "ruleId": cwe,
            "level": sev_map.get(f.get("severity", "MEDIUM"), "warning"),
            "message": {"text": f"{f.get('title')}: {f.get('explanation')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": f["start_line"], "endLine": f["end_line"]},
                }
            }],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SecAudit-MLX",
                    "version": "1.0.0",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }
    out_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")

def scan_target(target_path: Path, model=None, tokenizer=None):
    if model is None or tokenizer is None:
        model, tokenizer = load(MODEL_ID, adapter_path=ADAPTER_PATH)
    py_files = [target_path] if target_path.is_file() else sorted(target_path.rglob("*.py"))
    findings = []
    for pf in py_files:
        if ".venv" in pf.parts or "__pycache__" in pf.parts:
            continue
        for func in extract_functions(pf):
            findings.append(audit_function(model, tokenizer, func))
    return findings

def main():
    console = Console()
    if len(sys.argv) < 2:
        console.print("[bold red]Usage:[/bold red] python scanner.py <file_or_directory>")
        sys.exit(1)

    target = Path(sys.argv[1])
    console.print(Panel.fit(f"[bold cyan]SecAudit-MLX[/bold cyan] — Offline Apple M4 LoRA Code Auditor\nTarget: [yellow]{target}[/yellow]"))

    findings = scan_target(target)
    table = Table(title="AST Security Audit Summary", show_lines=True)
    table.add_column("Function", style="cyan")
    table.add_column("Lines", style="dim")
    table.add_column("Status")
    table.add_column("Severity")
    table.add_column("CWE", style="magenta")
    table.add_column("Finding")
    table.add_column("Speed", justify="right")

    all_diffs = []
    vuln_count = 0
    for f in findings:
        is_vuln = bool(f.get("vulnerable"))
        if is_vuln:
            vuln_count += 1
            if f["diff"]:
                all_diffs.append(f["diff"])
        status = "[bold red]VULNERABLE[/bold red]" if is_vuln else "[bold green]SAFE[/bold green]"
        table.add_row(
            f["function"],
            f"{f['start_line']}-{f['end_line']}",
            status,
            str(f.get("severity", "NONE")),
            str(f.get("cwe", "NONE")),
            str(f.get("title", "")),
            f"{f['tokens_per_sec']} tok/s",
        )

    console.print(table)

    if all_diffs:
        patch_text = "\n".join(all_diffs)
        Path("security_fixes.patch").write_text(patch_text, encoding="utf-8")
        console.print("\n[bold green][+] Generated unified patch:[/bold green] security_fixes.patch")
        console.print(Syntax(patch_text, "diff", theme="monokai"))

    export_sarif(findings, Path("secaudit.sarif"))
    console.print(f"[bold green][+] Exported GitHub SARIF 2.1.0 report:[/bold green] secaudit.sarif ({vuln_count}/{len(findings)} functions flagged)")

if __name__ == "__main__":
    main()
