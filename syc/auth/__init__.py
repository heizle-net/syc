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
