import json
import random
from pathlib import Path

SYSTEM_PROMPT = (
    "You are SecAudit-MLX, a strict Application Security auditor. "
    "Analyze the code snippet and respond ONLY with a valid JSON object containing keys: "
    "vulnerable (boolean), cwe (string or 'NONE'), severity ('CRITICAL','HIGH','MEDIUM','LOW','NONE'), "
    "title (string), explanation (string), fixed_code (string)."
)

def make_entry(code: str, result: dict) -> dict:
    return {
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Audit this code for security vulnerabilities and provide fixed code:\n```python\n{code}\n```"},
            {"role": "assistant", "content": json.dumps(result, ensure_ascii=False)},
        ]
    }

def build_samples():
    samples = []

    sql_variants = [
        ("get_user", "users", "username", "uname"),
        ("find_order", "orders", "order_id", "oid"),
        ("fetch_account", "accounts", "email", "mail"),
        ("lookup_invoice", "invoices", "code", "inv_code"),
        ("read_profile", "profiles", "handle", "user_handle"),
        ("load_ticket", "tickets", "ref", "ticket_ref"),
        ("search_item", "products", "sku", "item_sku"),
        ("check_member", "members", "phone", "phone_num"),
    ]
    for fn, tbl, col, arg in sql_variants:
        vuln = f"def {fn}(cursor, {arg}):\n    query = f\"SELECT * FROM {tbl} WHERE {col} = '{{{arg}}}'\"\n    cursor.execute(query)\n    return cursor.fetchone()"
        fixed = f"def {fn}(cursor, {arg}):\n    query = \"SELECT * FROM {tbl} WHERE {col} = ?\"\n    cursor.execute(query, ({arg},))\n    return cursor.fetchone()"
        samples.append(make_entry(vuln, {
            "vulnerable": True, "cwe": "CWE-89", "severity": "CRITICAL",
            "title": "SQL Injection via String Interpolation",
            "explanation": f"The parameter '{arg}' is interpolated directly into an SQL statement, allowing attackers to alter query logic.",
            "fixed_code": fixed,
        }))
        samples.append(make_entry(fixed, {
            "vulnerable": False, "cwe": "NONE", "severity": "NONE",
            "title": "Parameterized SQL Query",
            "explanation": "Uses bound query parameters properly, preventing SQL injection.",
            "fixed_code": fixed,
        }))

    cmd_variants = [
        ("ping_host", "host", "ping -c 1"),
        ("list_dir", "folder", "ls -la"),
        ("check_dns", "domain", "nslookup"),
        ("count_lines", "filepath", "wc -l"),
        ("show_disk", "mount_pt", "df -h"),
        ("inspect_cert", "target", "whois"),
        ("compress_log", "log_name", "gzip -c"),
        ("check_route", "ip_addr", "traceroute -m 3"),
    ]
    for fn, arg, cmd in cmd_variants:
        parts = cmd.split()
        vuln = f"import subprocess\ndef {fn}({arg}):\n    return subprocess.check_output(f\"{cmd} {{{arg}}}\", shell=True)"
        fixed = f"import subprocess\ndef {fn}({arg}):\n    return subprocess.check_output({parts!r} + [str({arg})], shell=False)"
        samples.append(make_entry(vuln, {
            "vulnerable": True, "cwe": "CWE-78", "severity": "CRITICAL",
            "title": "OS Command Injection via shell=True",
            "explanation": f"Untrusted input '{arg}' is passed into a shell command string with shell=True, enabling arbitrary command execution.",
            "fixed_code": fixed,
        }))
        samples.append(make_entry(fixed, {
            "vulnerable": False, "cwe": "NONE", "severity": "NONE",
            "title": "Safe Subprocess Argument List",
            "explanation": "Passes arguments as a list with shell=False, preventing shell metacharacter injection.",
            "fixed_code": fixed,
        }))

    path_variants = [
        ("read_report", "/var/reports", "filename"),
        ("serve_avatar", "/srv/uploads", "img_name"),
        ("export_csv", "/opt/exports", "doc_id"),
        ("load_template", "/app/templates", "tpl"),
        ("download_pdf", "/data/invoices", "pdf_file"),
        ("fetch_backup", "/var/backups", "archive"),
        ("open_manual", "/srv/docs", "manual_name"),
    ]
    for fn, base, arg in path_variants:
        vuln = f"import os\ndef {fn}({arg}):\n    path = os.path.join(\"{base}\", {arg})\n    with open(path, \"r\") as f:\n        return f.read()"
        fixed = (
            f"from pathlib import Path\ndef {fn}({arg}):\n"
            f"    base = Path(\"{base}\").resolve()\n"
            f"    target = (base / {arg}).resolve()\n"
            f"    if not target.is_relative_to(base):\n"
            f"        raise ValueError(\"Invalid path\")\n"
            f"    return target.read_text()"
        )
        samples.append(make_entry(vuln, {
            "vulnerable": True, "cwe": "CWE-22", "severity": "HIGH",
            "title": "Path Traversal (Arbitrary File Read)",
            "explanation": f"Joining '{arg}' without canonical containment checks allows '../' sequences to escape '{base}'.",
            "fixed_code": fixed,
        }))
        samples.append(make_entry(fixed, {
            "vulnerable": False, "cwe": "NONE", "severity": "NONE",
            "title": "Canonicalized Path Containment",
            "explanation": "Resolves the target path and verifies it remains inside the base directory before reading.",
            "fixed_code": fixed,
        }))

    secret_variants = [
        ("connect_stripe", "STRIPE_API_KEY", "sk_live_51N9x8K2mPqR7tYz01234"),
        ("init_aws", "AWS_SECRET_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        ("sign_jwt", "JWT_SECRET", "prod-super-secret-signing-key-9921"),
        ("open_db", "DB_PASSWORD", "AdminP@ssw0rd2026!"),
        ("send_mail", "SMTP_TOKEN", "SG.x82kLp90mQ7zR4wV1nB6cT"),
        ("call_github", "GH_TOKEN", "ghp_9xK2mN8vQ4rT6wY1zB3cF5jH7pL0"),
    ]
    for fn, env_name, literal in secret_variants:
        vuln = f"def {fn}():\n    secret = \"{literal}\"\n    return secret"
        fixed = f"import os\ndef {fn}():\n    secret = os.environ.get(\"{env_name}\")\n    if not secret:\n        raise RuntimeError(\"Missing {env_name}\")\n    return secret"
        samples.append(make_entry(vuln, {
            "vulnerable": True, "cwe": "CWE-798", "severity": "HIGH",
            "title": "Hardcoded Credentials in Source Code",
            "explanation": f"A sensitive credential is hardcoded directly in {fn}, exposing it in source control and build artifacts.",
            "fixed_code": fixed,
        }))
        samples.append(make_entry(fixed, {
            "vulnerable": False, "cwe": "NONE", "severity": "NONE",
            "title": "Environment-Injected Secret",
            "explanation": "Loads credentials from environment variables instead of hardcoding them in code.",
            "fixed_code": fixed,
        }))

    deser_variants = [
        ("load_session", "payload"),
        ("restore_cache", "raw_blob"),
        ("decode_job", "msg_bytes"),
        ("parse_cookie", "token_data"),
        ("import_state", "serialized"),
        ("read_queue_item", "body"),
    ]
    for fn, arg in deser_variants:
        vuln = f"import pickle\ndef {fn}({arg}):\n    return pickle.loads({arg})"
        fixed = f"import json\ndef {fn}({arg}):\n    return json.loads({arg}.decode(\"utf-8\") if isinstance({arg}, bytes) else {arg})"
        samples.append(make_entry(vuln, {
            "vulnerable": True, "cwe": "CWE-502", "severity": "CRITICAL",
            "title": "Insecure Deserialization via pickle.loads",
            "explanation": "Deserializing untrusted data with pickle allows attackers to execute arbitrary Python code.",
            "fixed_code": fixed,
        }))

    yaml_variants = [
        ("load_config", "cfg_text"),
        ("parse_manifest", "yaml_str"),
        ("read_policy", "raw_yaml"),
        ("decode_spec", "spec_body"),
        ("import_rules", "rules_text"),
        ("load_pipeline", "content"),
    ]
    for fn, arg in yaml_variants:
        vuln = f"import yaml\ndef {fn}({arg}):\n    return yaml.load({arg}, Loader=yaml.Loader)"
        fixed = f"import yaml\ndef {fn}({arg}):\n    return yaml.safe_load({arg})"
        samples.append(make_entry(vuln, {
            "vulnerable": True, "cwe": "CWE-502", "severity": "HIGH",
            "title": "Unsafe YAML Deserialization",
            "explanation": "Using yaml.Loader permits instantiation of arbitrary Python objects and remote code execution.",
            "fixed_code": fixed,
        }))

    xss_variants = [
        ("greet_user", "name"),
        ("render_search", "query"),
        ("show_error", "err_msg"),
        ("display_bio", "bio"),
        ("preview_comment", "comment"),
        ("banner_text", "headline"),
    ]
    for fn, arg in xss_variants:
        vuln = f"def {fn}({arg}):\n    return f\"<div class='box'>{{{arg}}}</div>\""
        fixed = f"from html import escape\ndef {fn}({arg}):\n    return f\"<div class='box'>{{escape(str({arg}))}}</div>\""
        samples.append(make_entry(vuln, {
            "vulnerable": True, "cwe": "CWE-79", "severity": "HIGH",
            "title": "Reflected Cross-Site Scripting (XSS)",
            "explanation": f"Unescaped user input '{arg}' is embedded directly into HTML output, allowing script injection.",
            "fixed_code": fixed,
        }))

    ssrf_variants = [
        ("fetch_webhook", "callback_url"),
        ("proxy_image", "image_url"),
        ("preview_link", "target_url"),
        ("sync_feed", "feed_url"),
        ("check_health", "endpoint"),
        ("pull_avatar", "remote_url"),
    ]
    for fn, arg in ssrf_variants:
        vuln = f"import requests\ndef {fn}({arg}):\n    return requests.get({arg}, timeout=5).text"
        fixed = (
            f"from urllib.parse import urlparse\nimport requests\n"
            f"ALLOWED_HOSTS = {{\"api.trusted-partner.com\", \"cdn.example.com\"}}\n"
            f"def {fn}({arg}):\n"
            f"    parsed = urlparse({arg})\n"
            f"    if parsed.scheme != \"https\" or parsed.hostname not in ALLOWED_HOSTS:\n"
            f"        raise ValueError(\"Disallowed URL\")\n"
            f"    return requests.get({arg}, timeout=5, allow_redirects=False).text"
        )
        samples.append(make_entry(vuln, {
            "vulnerable": True, "cwe": "CWE-918", "severity": "HIGH",
            "title": "Server-Side Request Forgery (SSRF)",
            "explanation": f"Directly requesting user-supplied URL '{arg}' allows attackers to probe internal services or cloud metadata endpoints.",
            "fixed_code": fixed,
        }))

    crypto_variants = [
        ("hash_password", "password", "md5"),
        ("store_pin", "pin_code", "sha1"),
        ("digest_secret", "secret_val", "md5"),
        ("encode_passphrase", "phrase", "sha1"),
        ("save_credential", "raw_pass", "md5"),
        ("protect_key", "user_key", "sha1"),
    ]
    for fn, arg, algo in crypto_variants:
        vuln = f"import hashlib\ndef {fn}({arg}):\n    return hashlib.{algo}({arg}.encode()).hexdigest()"
        fixed = f"import hashlib, os\ndef {fn}({arg}):\n    salt = os.urandom(16)\n    dk = hashlib.pbkdf2_hmac(\"sha256\", {arg}.encode(), salt, 600000)\n    return salt.hex() + \":\" + dk.hex()"
        samples.append(make_entry(vuln, {
            "vulnerable": True, "cwe": "CWE-327", "severity": "MEDIUM",
            "title": f"Weak Cryptographic Hash ({algo.upper()}) for Credentials",
            "explanation": f"Unsalted {algo.upper()} is cryptographically broken and fast to brute-force for password/secret storage.",
            "fixed_code": fixed,
        }))

    eval_variants = [
        ("calc_discount", "formula"),
        ("run_filter", "expr"),
        ("compute_score", "rule_str"),
        ("parse_math", "user_expr"),
        ("evaluate_rule", "condition"),
        ("resolve_value", "raw_input"),
    ]
    for fn, arg in eval_variants:
        vuln = f"def {fn}({arg}):\n    return eval({arg})"
        fixed = f"import ast\ndef {fn}({arg}):\n    return ast.literal_eval({arg})"
        samples.append(make_entry(vuln, {
            "vulnerable": True, "cwe": "CWE-94", "severity": "CRITICAL",
            "title": "Arbitrary Code Injection via eval()",
            "explanation": f"Passing untrusted '{arg}' to eval() permits full arbitrary Python code execution.",
            "fixed_code": fixed,
        }))

    idor_variants = [
        ("get_invoice", "invoice_id", "Invoice"),
        ("view_record", "record_id", "MedicalRecord"),
        ("fetch_order", "order_id", "Order"),
        ("read_message", "msg_id", "PrivateMessage"),
        ("download_statement", "stmt_id", "BankStatement"),
        ("load_document", "doc_id", "Document"),
    ]
    for fn, arg, model in idor_variants:
        vuln = f"def {fn}(db, current_user, {arg}):\n    return db.query({model}).filter_by(id={arg}).first()"
        fixed = f"def {fn}(db, current_user, {arg}):\n    return db.query({model}).filter_by(id={arg}, owner_id=current_user.id).first()"
        samples.append(make_entry(vuln, {
            "vulnerable": True, "cwe": "CWE-639", "severity": "HIGH",
            "title": "Insecure Direct Object Reference (IDOR)",
            "explanation": f"Fetches {model} by '{arg}' without verifying ownership against current_user.id.",
            "fixed_code": fixed,
        }))
        samples.append(make_entry(fixed, {
            "vulnerable": False, "cwe": "NONE", "severity": "NONE",
            "title": "Owner-Scoped Object Lookup",
            "explanation": "Enforces object-level authorization by scoping the database query to current_user.id.",
            "fixed_code": fixed,
        }))

    return samples

def write_jsonl(path: Path, rows: list):
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

def main():
    samples = build_samples()
    rng = random.Random(42)
    rng.shuffle(samples)

    test_size = 20
    valid_size = 20
    test_rows = samples[:test_size]
    valid_rows = samples[test_size:test_size + valid_size]
    train_rows = samples[test_size + valid_size:]

    out = Path("data")
    out.mkdir(exist_ok=True)
    write_jsonl(out / "train.jsonl", train_rows)
    write_jsonl(out / "valid.jsonl", valid_rows)
    write_jsonl(out / "test.jsonl", test_rows)
    print(f"[+] Dataset ready -> train: {len(train_rows)}, valid: {len(valid_rows)}, test: {len(test_rows)}")

if __name__ == "__main__":
    main()
