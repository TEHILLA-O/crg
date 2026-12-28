const express = require("express");
const app = express();

app.post("/payments/transfer", (req, res) => {
  res.json({ transferred: true });
});

app.delete("/users/:id", (req, res) => {
  res.json({ deleted: req.params.id });
});

app.get("/health", (req, res) => {
  res.json({ ok: true });
});

module.exports = app;
