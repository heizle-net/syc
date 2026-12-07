from typing import Annotated

from fastapi import APIRouter, Query

from syc.auth import authenticate

prosody = APIRouter(prefix="/prosody_http_auth")


@prosody.get("/check_password")
async def check_password(user: str, pass_: Annotated[str | None, Query(alias="pass")]):
	return str(authenticate(user, pass_)).lower()


@prosody.get("/user_exists")
async def user_exists(user: str):
	return str(authenticate(user, None, True)).lower()
