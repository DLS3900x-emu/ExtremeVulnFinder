// DEMO CORPUS — intentionally vulnerable code for SAST validation.
// The interprocedural engine must follow taint across these functions.

import { exec } from 'node:child_process';
import fs from 'node:fs';

const API_KEY = "AKIAIOSFODNN7EXAMPLE"; // hardcoded AWS key (fake, example format)
const dbPassword = "hunter2-prod-password";

// ---- Multi-hop SQL injection: route -> resolveUser -> buildQuery -> db.query ----
export function routeGetUser(req, res) {
  const userId = req.query.id;
  const user = resolveUser(userId);
  res.json(user);
}

function resolveUser(id) {
  const normalized = normalizeId(id);
  return buildQuery(normalized);
}

function normalizeId(value) {
  return value;
}

function buildQuery(userId) {
  const sql = `SELECT * FROM users WHERE id = ${userId}`;
  return db.query(sql);
}

// ---- Sanitized equivalent — must NOT be reported ----
export function routeGetUserSafe(req, res) {
  const userId = req.query.id;
  const safe = parseInt(userId, 10);
  const sql = `SELECT * FROM users WHERE id = ${safe}`;
  return db.query(sql);
}

// ---- OS command injection across helpers ----
export function routePing(req, res) {
  const host = req.query.host;
  return pingHost(host);
}

function pingHost(target) {
  const cmd = `ping -c 1 ${target}`;
  exec(cmd, (err, stdout) => console.log(stdout));
}

// ---- Path traversal ----
export function routeReadFile(req, res) {
  const name = req.body.filename;
  return readFromDisk(name);
}

function readFromDisk(fileName) {
  const base = '/var/www/uploads/';
  return fs.readFileSync(base + fileName);
}

// ---- SSRF ----
export async function routeFetch(req, res) {
  const target = req.query.url;
  return fetch(target);
}

// ---- XSS ----
export function renderProfile(req, res) {
  const bio = req.query.bio;
  document.getElementById('bio').innerHTML = bio;
}

// ---- Weak crypto ----
import crypto from 'node:crypto';
export function hashPassword(pw) {
  return crypto.createHash('md5').update(pw).digest('hex');
}
