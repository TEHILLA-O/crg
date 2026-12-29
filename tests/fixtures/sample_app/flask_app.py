"""Synthetic Flask routes with missing login_required."""

from flask import Flask

app = Flask(__name__)


@app.route("/orders/<order_id>", methods=["DELETE"])
def delete_order(order_id):
    return {"deleted": order_id}


@app.route("/health", methods=["GET"])
def health():
    return {"ok": True}
