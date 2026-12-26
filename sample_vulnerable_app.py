import os
import pickle
import subprocess
from pathlib import Path

def search_customer(cursor, customer_email):
    query = f"SELECT * FROM customers WHERE email = '{customer_email}'"
    cursor.execute(query)
    return cursor.fetchone()

def lookup_order_safe(cursor, order_id):
    query = "SELECT * FROM orders WHERE id = ?"
    cursor.execute(query, (order_id,))
    return cursor.fetchone()

def check_server_uptime(hostname):
    return subprocess.check_output(f"ping -c 1 {hostname}", shell=True)

def load_user_blob(raw_bytes):
    return pickle.loads(raw_bytes)

def read_invoice_safe(filename):
    base = Path("/var/invoices").resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base):
        raise ValueError("Invalid path")
    return target.read_text()

def get_payment_key():
    secret = "demo_payment_secret_99aBcDeFgHiJk"
    return secret
