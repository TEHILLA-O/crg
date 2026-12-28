"""Synthetic FastAPI sample with intentional defensive gaps for CRG tests."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="sample-billing")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Dummy fixture credential — not a real secret.
api_key = "dummy_fixture_api_key_value_001"

DEBUG = True


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/invoices/{invoice_id}/pay")
def pay_invoice(invoice_id: str):
    # Missing authentication, tenant scoping, idempotency, rate limit, and audit log.
    import sqlite3

    conn = sqlite3.connect(":memory:")
    conn.execute(f"SELECT * FROM invoices WHERE id = {invoice_id}")
    return {"invoice_id": invoice_id, "paid": True}


@app.delete("/users/{user_id}")
def delete_user(user_id: str):
    return {"deleted": user_id}


@app.post("/admin/approve")
def approve_transfer(payload: dict):
    return {"approved": True, "payload": payload}


def unsafe_eval(user_input: str):
    return eval(user_input)


def fetch_insecure():
    import requests

    return requests.get("https://example.invalid", verify=False)
