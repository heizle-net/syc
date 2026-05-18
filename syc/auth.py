import base64
import secrets
from datetime import datetime, timedelta

import bcrypt
import jwt
import psycopg
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

from syc.cfg import cfg

auth = APIRouter()
auth_codes: dict[str, User] = {}
dbs: list[psycopg.AsyncConnection] = []


class User(BaseModel):
	user_id: str
	password: str
	nonce: str | None = None


async def connect_dbs() -> None:
	for uri in cfg.dbs:
		dbs.append(await psycopg.AsyncConnection.connect(uri))


async def authenapse(user: str, passwd: str) -> bool:
	if not user.startswith("@") or ":" not in user:
		return False
	for db in dbs:
		cur: psycopg.AsyncCursor = await db.execute(
			"SELECT password_hash FROM users WHERE name = %s", [user]
		)
		hash_row = await cur.fetchone()
		if hash_row is None:
			continue
		if bcrypt.checkpw(passwd.encode("utf-8"), hash_row[0].encode("utf-8")):
			return True
	return False


@auth.post("/login")
async def login_handler(request: Request) -> dict:
	data = await request.form()

	user_id = data.get("user_id")
	password = data.get("password")
	redirect_uri = data.get("redirect_uri")
	state = data.get("state", "")
	nonce = data.get("nonce")

	if not user_id or not password or not redirect_uri:
		raise HTTPException(status_code=400, detail="Missing parameters")

	if not (await authenapse(user_id, password)):
		raise HTTPException(status_code=403, detail="Invalid username or password")

	code = base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")

	auth_codes[code] = User(
		user_id=user_id,
		password=password,
		nonce=nonce,
	)

	separator = "&" if "?" in redirect_uri else "?"
	redirect_url = f"{redirect_uri}{separator}code={code}&state={state}"
	if nonce:
		redirect_url += f"&nonce={nonce}"

	return RedirectResponse(redirect_url, 303)


@auth.post("/token")
async def token_handler(request: Request) -> dict:
	data = await request.form()

	code = data.get("code")
	client_id = data.get("client_id")

	if not code or not client_id:
		raise HTTPException(status_code=400, detail="Missing code or client_id")
	if code not in auth_codes:
		raise HTTPException(status_code=403, detail="Invalid code")

	user = auth_codes.pop(code)

	now = datetime.now()
	payload = {
		"exp": int((now + timedelta(days=7)).timestamp()),
		"nonce": user.nonce,
		"iat": int(now.timestamp()),
		"sub": user.user_id,
		"iss": cfg.base_url,
		"aud": client_id,
	}

	token = jwt.encode(payload, cfg.jwt_secret_key, algorithm="HS256")

	return {
		"id_token": token,
		"access_token": token,
		"token_type": "Bearer",
	}


@auth.get("/ui")
async def userinfo_handler(request: Request) -> dict:
	auth_header = request.headers.get("authorization")
	if not auth_header or not auth_header.startswith("Bearer "):
		raise HTTPException(status_code=401, detail="No token")

	try:
		payload = jwt.decode(
			auth_header[7:],
			cfg.jwt_secret_key,
			algorithms=["HS256"],
			options={"verify_aud": False},
		)
		name = payload["sub"][1:].split(":", 1)[0]

		return {
			"sub": payload["sub"],
			"name": name,
			"first_name": name,
			"last_name": "",
			"nickname": name,
		}
	except jwt.InvalidTokenError:
		raise HTTPException(status_code=403, detail="Invalid token")
