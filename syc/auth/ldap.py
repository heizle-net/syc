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
import asyncio
import logging

from ldaptor.protocols.ldap import ldapserver
from ldaptor.protocols.ldap.distinguishedname import (
	DistinguishedName,
	InvalidRelativeDistinguishedName,
)
from ldaptor.protocols.pureldap import (
	LDAPBindResponse,
	LDAPSearchResultDone,
	LDAPSearchResultEntry,
)
from twisted.internet import asyncioreactor

asyncioreactor.install()
from twisted.internet import protocol, reactor
from twisted.internet.defer import Deferred

from syc.auth.authentication import authenticate, get_email
from syc.cfg import cfg

logger = logging.getLogger("uvicorn")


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
		self._bound_as = None

		if dn == "":
			return LDAPBindResponse(resultCode=48)

		localpart = localpart_from_dn(dn)
		if not localpart or not password:
			return LDAPBindResponse(resultCode=49, errorMessage="Missing parameters")

		ok = await authenticate(localpart, password)

		if ok:
			self._bound_as = localpart
			logger.info(
				"LDAP: Successful authentication attempt for %r",
				localpart,
			)
			return LDAPBindResponse(resultCode=0)

		logger.warning(
			"LDAP: Failed authentication attempt for %r",
			localpart,
		)
		return LDAPBindResponse(
			resultCode=49, errorMessage="Invalid username or password"
		)

	def handle_LDAPSearchRequest(self, request, controls, reply):
		task = asyncio.ensure_future(self._search(request, reply))
		return Deferred.fromFuture(task)

	async def _search(self, request, reply):
		if not getattr(self, "_bound_as", None):
			logger.warning("LDAP: Unauthenticated search attempted")
			return LDAPSearchResultDone(resultCode=50)

		base = (
			request.baseObject.decode()
			if isinstance(request.baseObject, bytes)
			else str(request.baseObject)
		)
		if base and not base.lower().endswith(cfg.ldap.base_dn.lower()):
			logger.warning(
				"LDAP: Search with an incorrect base (%r) attempted for %r",
				base,
				self._bound_as,
			)
			return LDAPSearchResultDone(resultCode=32)

		wanted = {
			a.decode().lower() if isinstance(a, bytes) else a.lower()
			for a in (request.attributes or [])
		}

		attrs = {
			"objectClass": ["inetOrgPerson"],
			"uid": [self._bound_as],
			"cn": [self._bound_as],
		}

		async def include_email(attrs):
			if not self._bound_as:
				return
			email = await get_email(self._bound_as)
			if email:
				attrs["mail"] = [email]

		if wanted and "*" not in wanted:
			if "mail" in wanted:
				await include_email(attrs)
			attrs = {k: v for k, v in attrs.items() if k.lower() in wanted}
		else:
			await include_email(attrs)

		reply(
			LDAPSearchResultEntry(
				objectName=f"uid={self._bound_as},ou=users,{cfg.ldap.base_dn}",
				attributes=list(attrs.items()),
			)
		)

		logger.info("LDAP: Successful search for %r", self._bound_as)

		return LDAPSearchResultDone(resultCode=0)


class LDAPServerFactory(protocol.ServerFactory):
	protocol = LDAPServer  # ty: ignore[invalid-assignment]


async def startup() -> None:
	reactor.listenTCP(cfg.ldap.port, LDAPServerFactory(), interface="127.0.0.1")  # ty: ignore[invalid-argument-type]
	reactor.startRunning(installSignalHandlers=False)
	logger.info("LDAP listening on port %s", cfg.ldap.port)
