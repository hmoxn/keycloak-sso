"""Keycloak 로그인(OIDC Authorization Code Flow) 처리. 서비스 A, B가 같이 사용한다."""
import base64
import hashlib
import os
import secrets
import time
from functools import wraps
from urllib.parse import urlencode

import jwt
import requests
from flask import abort, g, make_response, redirect, request, url_for

ISSUER = os.getenv("KEYCLOAK_ISSUER", "http://localhost:8080/realms/inu-sso")
SESSION_LIFETIME = 60 * 30   # 서비스 세션 30분
LOGIN_LIFETIME = 60 * 5      # 로그인 진행 중 상태는 5분만 보관


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def full_name(user):
    """Keycloak의 name은 '이름 성' 순서라서 한국식(성+이름)으로 바꾼다."""
    if not user:
        return ""
    return user.get("family_name", "") + user.get("given_name", "") or user["preferred_username"]


class SSO:
    def __init__(self, app, client_id, client_secret, base_url, cookie_name, after_login):
        self.app = app
        self.client_id = client_id
        self.client_secret = client_secret
        self.base_url = base_url
        self.callback_url = base_url + "/callback"
        # 쿠키는 포트를 구분하지 않으므로 localhost:9000과 9001의 쿠키 이름이 달라야 한다
        self.cookie_name = cookie_name
        self.after_login = after_login

        self.sessions = {}   # 세션ID -> 로그인한 사용자 정보 (서버 메모리)
        self.pending = {}    # state  -> 로그인 진행 중인 정보

        # issuer 주소만 알면 나머지 엔드포인트는 Discovery 문서에서 알아낼 수 있다
        self.meta = requests.get(ISSUER + "/.well-known/openid-configuration", timeout=10).json()
        self.jwks = jwt.PyJWKClient(self.meta["jwks_uri"])

        app.before_request(self.load_session)
        app.context_processor(lambda: {"user": g.get("user"), "fullname": full_name(g.get("user")), "csrf": (g.get("session") or {}).get("csrf")})
        app.add_url_rule("/login", "login", self.login)
        app.add_url_rule("/callback", "callback", self.callback)
        app.add_url_rule("/logout", "logout", self.logout, methods=["POST"])
        app.add_url_rule("/backchannel-logout", "backchannel_logout", self.backchannel_logout, methods=["POST"])

    # ---------- 세션 ----------
    def load_session(self):
        sid = request.cookies.get(self.cookie_name)
        session = self.sessions.get(sid)
        if session and session["expires"] < time.time():
            self.sessions.pop(sid, None)
            session = None
        g.session = session
        g.user = session["claims"] if session else None
        # 로그인된 상태의 POST는 CSRF 토큰 확인
        if session and request.method == "POST" and request.path != "/backchannel-logout":
            if not secrets.compare_digest(request.form.get("csrf", ""), session["csrf"]):
                abort(403)

    def login_required(self, view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapper

    # ---------- 1단계: Keycloak으로 보내기 ----------
    def login(self):
        now = time.time()
        self.pending = {k: v for k, v in self.pending.items() if v["expires"] > now}

        state = secrets.token_urlsafe(24)      # CSRF 방지
        nonce = secrets.token_urlsafe(24)      # ID Token 재사용 방지
        verifier = secrets.token_urlsafe(48)   # PKCE: 원본은 서버에만 보관하고
        challenge = b64url(hashlib.sha256(verifier.encode()).digest())  # 해시값만 보낸다
        self.pending[state] = {"nonce": nonce, "verifier": verifier, "expires": now + LOGIN_LIFETIME}

        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "scope": "openid profile email",
            "redirect_uri": self.callback_url,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        resp = redirect(self.meta["authorization_endpoint"] + "?" + urlencode(params))
        # state를 시작한 브라우저와 묶어 두기 위한 쿠키
        resp.set_cookie(self.cookie_name + "_state", state, max_age=LOGIN_LIFETIME,
                        httponly=True, samesite="Lax")
        return resp

    # ---------- 2단계: 인가코드를 받아 ID Token으로 교환 ----------
    def callback(self):
        state = request.args.get("state", "")
        saved = self.pending.pop(state, None)
        if saved is None or request.cookies.get(self.cookie_name + "_state") != state:
            abort(400, "state 값이 일치하지 않습니다.")
        if "code" not in request.args:
            abort(400, "인가코드를 받지 못했습니다.")

        # 브라우저를 거치지 않는 서버 간 통신
        token_resp = requests.post(self.meta["token_endpoint"], timeout=10, data={
            "grant_type": "authorization_code",
            "code": request.args["code"],
            "redirect_uri": self.callback_url,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "code_verifier": saved["verifier"],
        })
        if token_resp.status_code != 200:
            abort(400, "토큰 교환에 실패했습니다.")
        id_token = token_resp.json()["id_token"]

        claims = self.verify(id_token)
        if claims.get("nonce") != saved["nonce"]:
            abort(400, "nonce 값이 일치하지 않습니다.")

        # 로그인 성공 -> 새 세션ID를 만들어 쿠키로 내려준다
        sid = secrets.token_hex(32)
        self.sessions[sid] = {
            "claims": claims,
            "id_token": id_token,
            "csrf": secrets.token_hex(16),
            "expires": time.time() + SESSION_LIFETIME,
        }
        resp = redirect(self.after_login)
        resp.set_cookie(self.cookie_name, sid, max_age=SESSION_LIFETIME, httponly=True, samesite="Lax")
        resp.delete_cookie(self.cookie_name + "_state")
        return resp

    def verify(self, token, required=("exp", "iat", "sub")):
        """Keycloak 공개키(JWKS)로 RS256 서명과 iss, aud, exp를 확인한다."""
        key = self.jwks.get_signing_key_from_jwt(token).key
        return jwt.decode(token, key, algorithms=["RS256"], audience=self.client_id, issuer=ISSUER,
                          leeway=5, options={"require": list(required)})

    # ---------- 로그아웃 ----------
    def logout(self):
        session = self.sessions.pop(request.cookies.get(self.cookie_name), None)
        if session is None:
            return redirect("/")
        # 내 세션만 지우면 Keycloak 세션이 남아 바로 재로그인되므로 Keycloak도 로그아웃
        params = {"id_token_hint": session["id_token"], "post_logout_redirect_uri": self.base_url + "/"}
        resp = redirect(self.meta["end_session_endpoint"] + "?" + urlencode(params))
        resp.delete_cookie(self.cookie_name)
        return resp

    def backchannel_logout(self):
        """다른 서비스에서 로그아웃하면 Keycloak이 직접 호출한다."""
        if os.getenv("BACKCHANNEL_LOGOUT", "on") == "off":   # 비교 실험용
            abort(501)
        try:
            claims = self.verify(request.form.get("logout_token", ""), required=("iat", "jti"))
        except jwt.PyJWTError:
            abort(400)
        event = "http://schemas.openid.net/event/backchannel-logout"
        if event not in claims.get("events", {}) or "nonce" in claims or not claims.get("sid"):
            abort(400)

        targets = [k for k, v in self.sessions.items() if v["claims"].get("sid") == claims["sid"]]
        for k in targets:
            del self.sessions[k]
        self.app.logger.warning("백채널 로그아웃 수신: 서명 검증 성공, 세션 %d개 삭제", len(targets))
        resp = make_response("", 200)
        resp.headers["Cache-Control"] = "no-store"
        return resp
