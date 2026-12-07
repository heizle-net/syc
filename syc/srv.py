from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, Response

from syc.auth import auth
from syc.auth import kickoff as auth_kickoff
from syc.cfg import cfg
from syc.prosody import prosody


@asynccontextmanager
async def lifespan(app: FastAPI):
	await auth_kickoff()
	yield


app = FastAPI(lifespan=lifespan)
app.include_router(auth)
app.include_router(prosody)


@app.get("/.well-known/openid-configuration")
async def oidc_config() -> dict[str, str | list]:
	issuer = cfg.base_url
	return {
		"issuer": issuer,
		"authorization_endpoint": cfg.authorisation_url,
		"token_endpoint": f"{issuer}/token",
		"userinfo_endpoint": f"{issuer}/ui",
		"introspection_endpoint": f"{issuer}/introspect",
		"end_session_endpoint": "#",
		"response_types_supported": ["code"],
		"subject_types_supported": ["public"],
		"id_token_signing_alg_values_supported": ["HS256"],
	}


@app.exception_handler(404)
async def not_found(req: Request, exc: HTTPException) -> Response:
	return Response(
		f"{req.url.path} not found",
		404,
		{"Content-Type": "text/plain"},
	)
