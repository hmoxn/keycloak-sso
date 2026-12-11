# Keycloak SSO 과제

Keycloak으로 웹 서비스 두 개에 SSO를 적용한 과제입니다.

| | 서비스 A: INU Study Hub | 서비스 B: INU Secret Note |
|---|---|---|
| 주소 | http://localhost:9000 | http://localhost:9001 |
| 기능 | 스터디 모집, 참여확인서 발급 | 메모장 |
| 암호 기술 | ECDSA P-256 서명 | AES-256-GCM 암호화 |

로그인은 OIDC Authorization Code Flow + PKCE를 사용하고, 한 서비스에서 로그아웃하면 백채널 로그아웃으로 다른 서비스도 로그아웃됩니다.

## 실행

```bash
cp .env.example .env        # 값을 채운다
docker compose up -d        # Keycloak (http://localhost:8080)
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python service_a/app.py     # 터미널 1
python service_b/app.py     # 터미널 2
```

테스트 계정은 `keycloak/realm-inu-sso.json`에 있습니다. (로컬 실습용)

## 폴더

- `common/sso.py` : 로그인, 토큰 검증, 로그아웃 (두 서비스 공용)
- `service_a/`, `service_b/` : 웹 서비스
- `keycloak/` : realm 설정
