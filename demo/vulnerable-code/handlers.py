# DEMO CORPUS — intentionally vulnerable Python for cross-language SAST validation

import os
import pickle
import hashlib
import requests

DASHBOARD_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"  # fake github-style token

def handle_download(request):
    filename = request.args.get("file")
    path = build_path(filename)
    return open(path).read()

def build_path(name):
    base = "/srv/files/"
    return base + name

def handle_search(request):
    term = request.args.get("q")
    query = compose_sql(term)
    cursor = db.cursor()
    cursor.execute(query)
    return cursor.fetchall()

def compose_sql(t):
    return "SELECT * FROM items WHERE name = '" + t + "'"

def handle_search_safe(request):
    term = request.args.get("q")
    cursor = db.cursor()
    cursor.execute("SELECT * FROM items WHERE name = ?", (term,))
    return cursor.fetchall()

def handle_import(request):
    blob = request.files.get("data").read()
    return pickle.loads(blob)

def handle_proxy(request):
    target = request.args.get("url")
    return requests.get(target).text

def handle_template(request):
    from flask import render_template_string
    tpl = request.args.get("tpl")
    return render_template_string(tpl)

def weak_hash(value):
    return hashlib.md5(value.encode()).hexdigest()

def run_backup(request):
    name = request.form.get("name")
    cmd = "tar czf /backup/%s.tgz /data" % name
    os.system(cmd)
