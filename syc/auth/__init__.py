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
from syc.cfg import cfg

from .authentication import shutdown as authentication_shutdown
from .authentication import startup as authentication_startup

routers = []


async def startup() -> None:
	if cfg.oidc.enabled:
		from .oidc import router as oidc_router
		from .oidc import startup as oidc_startup

		await oidc_startup()
		routers.append(oidc_router)

	if cfg.ldap.enabled:
		from .ldap import startup as ldap_startup

		await ldap_startup()

	if cfg.prosody_http_auth.enabled:
		from .prosody import router as prosody_router

		routers.append(prosody_router)

	if (
		not cfg.ldap.enabled
		and not cfg.oidc.enabled
		and not cfg.prosody_http_auth.enabled
	):
		import logging

		logging.getLogger("uvicorn").warning(
			"I Have No Authentication Backends, and I Must Scream (there are no authentication backends enabled)"
		)

	await authentication_startup()


async def shutdown() -> None:
	await authentication_shutdown()
