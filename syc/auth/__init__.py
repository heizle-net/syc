from syc.cfg import cfg

from .authentication import kickoff as authentication_kickoff
from .prosody import router as prosody_router

routers = [
	prosody_router,
]


async def kickoff() -> None:
	if cfg.oidc.enabled:
		from .oidc import kickoff as oidc_kickoff
		from .oidc import router as oidc_router

		await oidc_kickoff()
		routers.append(oidc_router)
	if cfg.ldap.enabled:
		from .ldap import kickoff as ldap_kickoff

		await ldap_kickoff()

	await authentication_kickoff()
