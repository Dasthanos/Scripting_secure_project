const express = require("express");
const { exec } = require("child_process");
const db = require("./db");

const app = express();

app.get("/orders", (req, res) => {
  const status = req.query.status;
  db.query("SELECT * FROM orders WHERE status = '" + status + "'", (err, rows) => {
    res.json(rows);
  });
});

app.get("/convert", (req, res) => {
  exec(`convert ${req.query.file} out.png`, (err) => res.send("done"));
});

app.get("/safe", (req, res) => {
  db.query("SELECT * FROM orders WHERE id = ?", [req.query.id], (err, rows) => res.json(rows));
});
