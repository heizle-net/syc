from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, Response

from syc.auth import routers, shutdown, startup


@asynccontextmanager
async def lifespan(app: FastAPI):
	await startup()
	yield
	await shutdown()


app = FastAPI(lifespan=lifespan, openapi_url=None)
for router in routers:
	app.include_router(router)


@app.exception_handler(404)
async def not_found(req: Request, exc: HTTPException) -> Response:
	return Response(
		f"{req.url.path} not found",
		404,
		{"Content-Type": "text/plain"},
	)
