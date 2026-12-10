import asyncio

from ldaptor.protocols.ldap import ldapserver
from ldaptor.protocols.ldap.distinguishedname import (
	DistinguishedName,
	InvalidRelativeDistinguishedName,
)
from ldaptor.protocols.pureldap import (
	LDAPBindResponse,
)
from twisted.internet import asyncioreactor

asyncioreactor.install()
from twisted.internet import protocol, reactor
from twisted.internet.defer import Deferred

from syc.auth.authentication import authenticate
from syc.cfg import cfg


def localpart_from_dn(dn: str | DistinguishedName) -> str | None:
	try:
		parsed = dn if isinstance(dn, DistinguishedName) else DistinguishedName(dn)
	except InvalidRelativeDistinguishedName:
		return None

	rdns = parsed.split()
	if not rdns:
		return None

	for ava in rdns[0].attributeTypesAndValues:
		if ava.attributeType.lower() in ("uid", "cn"):
			return ava.value.strip() or None

	return None


class LDAPServer(ldapserver.BaseLDAPServer):
	def handle_LDAPBindRequest(self, request, controls, reply):
		dn = request.dn.decode() if isinstance(request.dn, bytes) else str(request.dn)
		password = request.auth
		password = password.decode() if isinstance(password, bytes) else str(password)
		task = asyncio.ensure_future(self._bind(dn, password))
		return Deferred.fromFuture(task)

	async def _bind(self, dn, password):
		if dn == "":
			return LDAPBindResponse(resultCode=48)

		localpart = localpart_from_dn(dn)
		if not localpart or not password:
			return LDAPBindResponse(resultCode=49, errorMessage="Missing parameters")

		ok = await authenticate(localpart, password)

		if ok:
			return LDAPBindResponse(resultCode=0)

		return LDAPBindResponse(
			resultCode=49, errorMessage="Invalid username or password"
		)


class LDAPServerFactory(protocol.ServerFactory):
	protocol = LDAPServer


async def kickoff() -> None:
	reactor.listenTCP(cfg.ldap.port, LDAPServerFactory())  # ty: ignore[invalid-argument-type]
	reactor.startRunning(installSignalHandlers=False)
	print(f"LDAP listening on port {cfg.ldap.port}")
