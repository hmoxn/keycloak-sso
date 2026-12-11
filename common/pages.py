import jwt
from flask import g, render_template

ROWS = [("iss", "토큰을 발급한 곳 (Keycloak realm)"), ("aud", "토큰을 받을 서비스 (client_id)"),
        ("sub", "사용자 고유 ID"), ("preferred_username", "아이디"), ("email", "이메일"),
        ("sid", "Keycloak SSO 세션 ID"), ("auth_time", "실제로 비밀번호를 입력한 시각"),
        ("iat", "토큰 발급 시각"), ("exp", "토큰 만료 시각")]


def add_token_page(app, sso):
    @app.get("/token")
    @sso.login_required
    def token():
        header = jwt.get_unverified_header(g.session["id_token"])
        return render_template("token.html", header=header, rows=ROWS)
