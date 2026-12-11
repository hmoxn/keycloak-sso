"""서비스 A: INU Study Hub - 스터디 모집 + ECDSA 서명 참여확인서"""
import base64
import json
import os
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from dotenv import load_dotenv
from flask import Flask, abort, g, redirect, render_template, request
from jinja2 import ChoiceLoader, FileSystemLoader

load_dotenv(ROOT / ".env")
from common.pages import add_token_page
from common.sso import SSO, full_name

app = Flask(__name__)
app.jinja_loader = ChoiceLoader([app.jinja_loader, FileSystemLoader(ROOT / "common/templates")])
sso = SSO(app, "inu-study-hub", os.environ["CLIENT_A_SECRET"], "http://localhost:9000",
          cookie_name="studyhub_sid", after_login="/studies")
add_token_page(app, sso)

DATA = ROOT / "data"
DATA.mkdir(exist_ok=True)


# ---------- DB ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DATA / "study.db")
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.pop("db").close()


with app.app_context():
    db().executescript("""
    CREATE TABLE IF NOT EXISTS study(id INTEGER PRIMARY KEY, title TEXT, place TEXT, time TEXT);
    CREATE TABLE IF NOT EXISTS member(study_id INTEGER, sub TEXT, PRIMARY KEY(study_id, sub));
    """)
    if db().execute("SELECT COUNT(*) FROM study").fetchone()[0] == 0:
        db().executemany("INSERT INTO study(title, place, time) VALUES(?,?,?)", [
            ("암호와인증 기말 대비 스터디", "정보기술대학 7호관", "화 18:00"),
            ("컴퓨터구조 문제풀이", "학산도서관 스터디룸", "수 17:00"),
            ("백준 실버 탈출하기", "온라인 (디스코드)", "목 21:00"),
        ])
    db().commit()


# ---------- ECDSA ----------
def load_key():
    path = DATA / "ec_private.pem"
    if not path.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        path.chmod(0o600)
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


PRIVATE_KEY = load_key()
PUBLIC_KEY = PRIVATE_KEY.public_key()


def sign(text: str) -> str:
    return base64.b64encode(PRIVATE_KEY.sign(text.encode(), ec.ECDSA(hashes.SHA256()))).decode()


def verify(text: str, signature: str) -> bool:
    try:
        PUBLIC_KEY.verify(base64.b64decode(signature), text.encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------- 화면 ----------
@app.get("/")
def index():
    return render_template("index.html")


@app.get("/studies")
@sso.login_required
def studies():
    rows = db().execute("""SELECT s.*, (SELECT COUNT(*) FROM member WHERE study_id=s.id) AS cnt,
        EXISTS(SELECT 1 FROM member WHERE study_id=s.id AND sub=?) AS joined FROM study s""",
        (g.user["sub"],)).fetchall()
    return render_template("studies.html", rows=rows)


@app.post("/studies/<int:sid>/join")
@sso.login_required
def join(sid):
    if not db().execute("SELECT 1 FROM study WHERE id=?", (sid,)).fetchone():
        abort(404)
    db().execute("INSERT OR IGNORE INTO member VALUES(?,?)", (sid, g.user["sub"]))
    db().commit()
    return redirect("/studies")


@app.get("/studies/<int:sid>/cert")
@sso.login_required
def cert(sid):
    row = db().execute("""SELECT s.title FROM study s JOIN member m ON m.study_id=s.id
                          WHERE s.id=? AND m.sub=?""", (sid, g.user["sub"])).fetchone()
    if row is None:
        abort(403)
    text = json.dumps({
        "이름": full_name(g.user),
        "아이디": g.user["preferred_username"],
        "스터디": row["title"],
        "발급일": datetime.now().strftime("%Y-%m-%d"),
    }, ensure_ascii=False)
    return render_template("cert.html", cert=json.loads(text), text=text, signature=sign(text))


@app.route("/verify", methods=["GET", "POST"])
def verify_page():   # 확인서를 제출받은 사람도 쓸 수 있게 로그인 없이 공개
    text, signature, result = "", "", None
    if request.method == "POST":
        text, signature = request.form.get("text", ""), request.form.get("signature", "").strip()
        result = verify(text, signature)
    pem = PUBLIC_KEY.public_bytes(serialization.Encoding.PEM,
                                  serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return render_template("verify.html", text=text, signature=signature, result=result, pem=pem)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=9000)
