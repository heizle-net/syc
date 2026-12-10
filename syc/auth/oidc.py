#
# Copyright 2026-2027 vel
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
import asyncio
import base64
import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import NoReturn
from urllib.parse import urlencode

import jwt
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

from syc.cfg import cfg

from .authentication import authenticate, get_email

auth_codes: dict[str, User] = {}
auth_codes_lock = asyncio.Lock()
router = APIRouter()
logger = logging.getLogger("uvicorn")


class User(BaseModel):
	user_id: str
	nonce: str | None = None
	expires_at: int


async def expiry_worker() -> NoReturn:
	while True:
		await asyncio.sleep(120)
		now = datetime.now(UTC).timestamp()
		async with auth_codes_lock:
			expired = [
				code for code, data in auth_codes.items() if now > data.expires_at
			]
			for code in expired:
				del auth_codes[code]


async def startup() -> None:
	asyncio.create_task(expiry_worker())


def _sf(data, key: str) -> str | None:
	value = data.get(key)
	return value if isinstance(value, str) else None


@router.post("/oidc/login")
async def login_handler(request: Request) -> RedirectResponse:
	data = await request.form()

	user_id = _sf(data, "user_id")
	password = _sf(data, "password")
	redirect_uri = _sf(data, "redirect_uri")
	state = _sf(data, "state")
	nonce = _sf(data, "nonce")

	if not user_id or not password or not redirect_uri:
		raise HTTPException(status_code=400, detail="Missing parameters")

	if not (await authenticate(user_id, password)):
		raise HTTPException(status_code=403, detail="Invalid username or password")

	code = base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")
	expires_at = int((datetime.now(UTC) + timedelta(minutes=5)).timestamp())

	async with auth_codes_lock:
		auth_codes[code] = User(
			user_id=user_id,
			nonce=nonce,
			expires_at=expires_at,
		)

	separator = "&" if "?" in redirect_uri else "?"
	redirect_url = f"{redirect_uri}{separator}code={code}"
	if state:
		redirect_url += f"&{urlencode({'state': state})}"
	if nonce:
		redirect_url += f"&{urlencode({'nonce': nonce})}"

	logger.info("OIDC: Authenticated as %r", user_id)

	return RedirectResponse(redirect_url, 303)


@router.post("/oidc/token")
async def token_handler(request: Request) -> dict:
	data = await request.form()

	code = _sf(data, "code")
	client_id = _sf(data, "client_id")

	if not code or not client_id:
		raise HTTPException(status_code=400, detail="Missing code or client_id")
	if code not in auth_codes:
		raise HTTPException(status_code=403, detail="Invalid code")

	async with auth_codes_lock:
		user = auth_codes[code]
		if datetime.now(UTC).timestamp() > user.expires_at:
			del auth_codes[code]
			raise HTTPException(status_code=403, detail="Code expired")

		user = auth_codes.pop(code)

	now = datetime.now(UTC)
	payload = {
		"exp": int((now + timedelta(days=7)).timestamp()),
		"nonce": user.nonce,
		"iat": int(now.timestamp()),
		"sub": user.user_id,
		"iss": cfg.base_url,
		"aud": client_id,
	}

	email = await get_email(user.user_id)
	if email:
		payload["email"] = email
		payload["email_verified"] = True

	token = jwt.encode(payload, cfg.oidc.jwt_secret_key, algorithm="HS256")

	logger.info("OIDC: JWT issued for %r", user.user_id)

	return {
		"id_token": token,
		"access_token": token,
		"token_type": "Bearer",
	}


@router.get("/oidc/ui")
async def userinfo_handler(request: Request) -> dict:
	auth_header = request.headers.get("authorization")
	if not auth_header or not auth_header.startswith("Bearer "):
		raise HTTPException(status_code=401, detail="No token")

	try:
		payload = jwt.decode(
			auth_header[7:],
			cfg.oidc.jwt_secret_key,
			algorithms=["HS256"],
			options={"verify_aud": False},
		)
		name = payload["sub"]

		response = {
			"sub": name,
			"name": name,
			"first_name": name,
			"last_name": "",
			"nickname": name,
		}

		email = payload.get("email")
		if isinstance(email, str):
			response["email"] = email
			response["email_verified"] = True

		logger.info("OIDC: User info requested for %r", name)

		return response
	except jwt.InvalidTokenError:
		raise HTTPException(status_code=403, detail="Invalid token")


@router.get("/.well-known/openid-configuration")
async def oidc_config() -> dict[str, str | list]:
	issuer = cfg.base_url
	return {
		"issuer": issuer,
		"authorization_endpoint": cfg.oidc.authorisation_url,
		"token_endpoint": f"{issuer}/oidc/token",
		"userinfo_endpoint": f"{issuer}/oidc/ui",
		"response_types_supported": ["code"],
		"subject_types_supported": ["public"],
		"id_token_signing_alg_values_supported": ["HS256"],
	}
