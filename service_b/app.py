"""서비스 B: INU Secret Note - AES-256-GCM으로 암호화해서 저장하는 메모장"""
import os
import sqlite3
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from dotenv import load_dotenv
from flask import Flask, abort, g, redirect, render_template, request
from jinja2 import ChoiceLoader, FileSystemLoader

load_dotenv(ROOT / ".env")
from common.pages import add_token_page
from common.sso import SSO

app = Flask(__name__)
app.jinja_loader = ChoiceLoader([app.jinja_loader, FileSystemLoader(ROOT / "common/templates")])
sso = SSO(app, "inu-secret-note", os.environ["CLIENT_B_SECRET"], "http://localhost:9001",
          cookie_name="secretnote_sid", after_login="/notes")
add_token_page(app, sso)

DATA = ROOT / "data"
DATA.mkdir(exist_ok=True)
MASTER_KEY = bytes.fromhex(os.environ["NOTE_MASTER_KEY"])


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DATA / "note.db")
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.pop("db").close()


with app.app_context():
    db().execute("CREATE TABLE IF NOT EXISTS note(id TEXT PRIMARY KEY, sub TEXT, nonce BLOB, ciphertext BLOB)")
    db().commit()


# ---------- AES-GCM ----------
def user_key(sub: str) -> bytes:
    """마스터키 하나에서 사용자마다 다른 256비트 키를 만든다."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"secret-note:" + sub.encode()).derive(MASTER_KEY)


def encrypt(sub: str, note_id: str, text: str):
    nonce = os.urandom(12)   # 같은 키로 nonce를 재사용하면 안 되므로 매번 새로 만든다
    return nonce, AESGCM(user_key(sub)).encrypt(nonce, text.encode(), note_id.encode())


def decrypt(sub: str, row) -> str | None:
    try:
        return AESGCM(user_key(sub)).decrypt(row["nonce"], row["ciphertext"], row["id"].encode()).decode()
    except InvalidTag:   # 암호문이 1비트라도 바뀌면 인증 태그가 맞지 않는다
        return None


# ---------- 화면 ----------
@app.get("/")
def index():
    return render_template("index.html")


@app.get("/notes")
@sso.login_required
def notes():
    sub = g.user["sub"]
    rows = db().execute("SELECT * FROM note WHERE sub=? ORDER BY rowid DESC", (sub,)).fetchall()
    items = [{"id": r["id"], "text": decrypt(sub, r), "nonce": r["nonce"].hex(),
              "ciphertext": r["ciphertext"].hex()} for r in rows]
    return render_template("notes.html", items=items)


@app.post("/notes")
@sso.login_required
def add_note():
    text = request.form.get("text", "").strip()
    if not text or len(text) > 2000:
        abort(400)
    note_id = str(uuid.uuid4())
    nonce, ciphertext = encrypt(g.user["sub"], note_id, text)
    db().execute("INSERT INTO note VALUES(?,?,?,?)", (note_id, g.user["sub"], nonce, ciphertext))
    db().commit()
    return redirect("/notes")


@app.post("/notes/<note_id>/<action>")
@sso.login_required
def edit_note(note_id, action):
    where = (note_id, g.user["sub"])
    row = db().execute("SELECT * FROM note WHERE id=? AND sub=?", where).fetchone()
    if row is None:
        abort(404)
    if action == "delete":
        db().execute("DELETE FROM note WHERE id=? AND sub=?", where)
    elif action == "tamper":   # 실습용: DB가 조작된 상황을 흉내낸다 (암호문 첫 비트 반전)
        broken = bytes([row["ciphertext"][0] ^ 1]) + row["ciphertext"][1:]
        db().execute("UPDATE note SET ciphertext=? WHERE id=? AND sub=?", (broken, *where))
    else:
        abort(404)
    db().commit()
    return redirect("/notes")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=9001)
