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
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, Response

from syc.auth import routers, shutdown, startup


@asynccontextmanager
async def lifespan(app: FastAPI):
	await startup()
	for router in routers:
		app.include_router(router)
	yield
	await shutdown()


app = FastAPI(lifespan=lifespan, openapi_url=None)


@app.exception_handler(404)
async def not_found(req: Request, exc: HTTPException) -> Response:
	return Response(
		f"{req.url.path} not found",
		404,
		{"Content-Type": "text/plain"},
	)
