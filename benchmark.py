import gc
import json
import re
import time
from pathlib import Path
import mlx.core as mx
from mlx_lm import generate, load

MODEL_ID = "mlx-community/Qwen2.5-Coder-3B-Instruct-4bit"
ADAPTER_PATH = "./adapters"
TEST_FILE = Path("data/test.jsonl")

def extract_json(text: str):
    raw = text.strip()
    try:
        return json.loads(raw), True
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", raw, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(0)), False
        except json.JSONDecodeError:
            pass
    return None, False

def evaluate(label: str, adapter_path=None):
    print(f"\n[*] Evaluating {label}...")
    model, tokenizer = load(MODEL_ID, adapter_path=adapter_path)
    rows = [json.loads(line) for line in TEST_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]

    strict_json = 0
    valid_json = 0
    cwe_exact = 0
    tp = fp = fn = tn = 0
    total_tokens = 0
    total_time = 0.0

    for idx, row in enumerate(rows, 1):
        messages = row["messages"][:2]
        expected = json.loads(row["messages"][2]["content"])
        prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)

        t0 = time.time()
        output = generate(model, tokenizer, prompt=prompt, max_tokens=380, verbose=False)
        elapsed = time.time() - t0
        total_time += elapsed
        total_tokens += len(tokenizer.encode(output))

        parsed, is_strict = extract_json(output)
        if is_strict:
            strict_json += 1
        if parsed and isinstance(parsed, dict):
            valid_json += 1
            pred_vuln = bool(parsed.get("vulnerable", False))
            true_vuln = bool(expected["vulnerable"])
            if pred_vuln and true_vuln:
                tp += 1
            elif pred_vuln and not true_vuln:
                fp += 1
            elif not pred_vuln and true_vuln:
                fn += 1
            else:
                tn += 1

            pred_cwe = str(parsed.get("cwe", "NONE")).strip().upper()
            true_cwe = str(expected["cwe"]).strip().upper()
            if pred_cwe == true_cwe:
                cwe_exact += 1
        else:
            if expected["vulnerable"]:
                fn += 1
            else:
                fp += 1

        print(f"    [{idx}/{len(rows)}] done ({elapsed:.2f}s)", end="\r")

    n = len(rows)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    acc = (tp + tn) / n if n else 0.0
    tps = total_tokens / max(total_time, 0.01)

    metrics = {
        "label": label,
        "samples": n,
        "strict_json_pct": round(100 * strict_json / n, 1),
        "valid_json_pct": round(100 * valid_json / n, 1),
        "vuln_accuracy_pct": round(100 * acc, 1),
        "f1_score_pct": round(100 * f1, 1),
        "cwe_exact_pct": round(100 * cwe_exact / n, 1),
        "tokens_per_sec": round(tps, 1),
    }
    print(f"\n[+] {label}: {metrics}")

    del model, tokenizer
    gc.collect()
    if hasattr(mx, "clear_cache"):
        mx.clear_cache()
    return metrics

def main():
    base_metrics = evaluate("Base Qwen2.5-Coder-3B-4bit", adapter_path=None)
    lora_metrics = evaluate("SecAudit-MLX (LoRA Fine-Tuned)", adapter_path=ADAPTER_PATH)

    results = {
        "model": MODEL_ID,
        "training": {
            "trainable_params": "3.326M (0.108%)",
            "iters": 100,
            "val_loss_start": 1.163,
            "val_loss_end": 0.042,
            "train_loss_end": 0.024,
        },
        "base": base_metrics,
        "lora": lora_metrics,
    }
    Path("benchmark_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print("\n[+] Saved benchmark_results.json")

if __name__ == "__main__":
    main()
