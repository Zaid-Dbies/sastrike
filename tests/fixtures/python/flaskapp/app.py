"""Fixture Flask app for the python-ast indexer tests.

Six intentionally vulnerable routes (sqli, shell, path/file_read, redirect, ssrf, deserialize) plus
decoys that use the recognized sanitizers (int(), shlex.quote, parametrized execute) so the indexer's
sanitizer/guard detection can be asserted alongside the sink detection. Not runnable / not real.
"""

import os
import pickle
import shlex
import subprocess

import requests
from flask import Flask, redirect, request
from flask_login import login_required
from werkzeug.utils import secure_filename

app = Flask(__name__)

UPLOAD_DIR = "/srv/uploads"


def get_db():
    raise NotImplementedError


@app.route("/users/<int:user_id>")
def get_user(user_id):
    """Vulnerable: string-formatted SQL (non-literal first arg to cursor.execute)."""
    cur = get_db().cursor()
    cur.execute("SELECT * FROM users WHERE id = %s" % user_id)
    return "ok"


@app.route("/users-safe/<int:user_id>")
def get_user_safe(user_id):
    """Decoy: parametrized query -- literal SQL text, params passed separately."""
    cur = get_db().cursor()
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    return "ok"


@app.route("/ping")
def ping():
    """Vulnerable: shell=True with a concatenated command string."""
    host = request.args.get("host")
    subprocess.run("ping -c 1 " + host, shell=True, check=False)
    return "ok"


@app.route("/ping-safe")
def ping_safe():
    """Decoy: list argv, no shell=True, and the value is sanitized with shlex.quote first."""
    host = shlex.quote(request.args.get("host", ""))
    subprocess.run(["ping", "-c", "1", host], check=False)
    return "ok"


@app.route("/files/<path:filename>")
def get_file(filename):
    """Vulnerable: path built from a route param, then opened directly (path + file_read)."""
    full_path = os.path.join(UPLOAD_DIR, filename)
    with open(full_path, "rb") as fh:
        return fh.read()


@app.route("/files-safe/<path:filename>")
def get_file_safe(filename):
    """Decoy: filename run through secure_filename() before use."""
    safe_name = secure_filename(filename)
    full_path = os.path.join(UPLOAD_DIR, safe_name)
    with open(full_path, "rb") as fh:
        return fh.read()


@app.route("/go")
def go():
    """Vulnerable: open redirect to an attacker-controlled `next` param."""
    return redirect(request.args.get("next"))


@app.route("/fetch")
def fetch():
    """Vulnerable: SSRF -- outbound request to an attacker-controlled URL."""
    url = request.args.get("url")
    resp = requests.get(url)
    return resp.text


@app.route("/import-data", methods=["POST"])
def import_data():
    """Vulnerable: insecure deserialization of request body."""
    obj = pickle.loads(request.data)
    return str(obj)


@app.route("/id-safe")
def id_safe():
    """Decoy: int() sanitizes the query param before use."""
    user_id = int(request.args.get("id", "0"))
    cur = get_db().cursor()
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    return "ok"


@app.route("/admin/secret")
@login_required
def admin_secret():
    """Route guarded by @login_required -- auth_required should derive True."""
    return "secret"
