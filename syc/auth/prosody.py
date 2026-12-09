from typing import Annotated

from fastapi import APIRouter, Query, Response

from syc.auth.authentication import authenticate

router = APIRouter(prefix="/prosody_http_auth")


@router.get("/check_password")
async def check_password(user: str, pass_: Annotated[str | None, Query(alias="pass")]):
	return Response(
		str(await authenticate(user, pass_)).lower(),
		200,
		{"Content-Type": "text/plain"},
	)


@router.get("/user_exists")
async def user_exists(user: str):
	return Response(
		str(await authenticate(user, None, True)).lower(),
		200,
		{"Content-Type": "text/plain"},
	)
