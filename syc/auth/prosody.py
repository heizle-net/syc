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
from typing import Annotated

from fastapi import APIRouter, Query, Response

from syc.auth.authentication import authenticate
from syc.cfg import cfg

router = APIRouter(prefix="/prosody_http_auth")


@router.get("/check_password")
async def check_password(
	user: str, pass_: Annotated[str | None, Query(alias="pass")], server_name: str
):
	return Response(
		str(
			await authenticate(
				user,
				pass_,
				server_name=(server_name if cfg.prosody_http_auth.match_server_name else None),
			)
		).lower(),
		200,
		{"Content-Type": "text/plain"},
	)


@router.get("/user_exists")
async def user_exists(user: str, server_name: str):
	return Response(
		str(
			await authenticate(
				user,
				None,
				True,
				(server_name if cfg.prosody_http_auth.match_server_name else None),
			)
		).lower(),
		200,
		{"Content-Type": "text/plain"},
	)
