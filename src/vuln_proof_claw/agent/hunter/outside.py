"""Keep a target from being sent to hosts that nobody authorised.

A request can stay in scope and still reach somebody else: an address in a parameter may be
fetched by the target, stored in a page for its users, or used in a redirect. Scope rules look
at where a request goes, so the addresses inside it are checked here.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Iterable
from contextlib import suppress
from typing import Final

from vuln_proof_claw.domain.errors import DomainValidationError
from vuln_proof_claw.policy.scope import EngagementScope, normalize_hostname

#: Names that cannot belong to anyone, by standard, and two that only exist inside a network.
_NOBODYS: Final = frozenset({"example", "invalid", "test", "localhost", "local", "internal"})
#: ``scheme://host``, and ``//host`` where a value starts, with any user part left out.
_ADDRESS: Final = re.compile(
    r"(?:\b[a-z][a-z0-9+.-]{1,15}:|^\s*|[\"'(=])[\\/]{2,}"
    r"(?:[^\s/\\?#\"'<>]*@)?(?P<host>\[[^\]]*\]|[^\s/\\?#:\"'<>()@,;]+)",
    re.IGNORECASE,
)
_BARE_HOST: Final = re.compile(r"\[[^\]]*\]|[^\s:,;/]+")


def _is_outside(host: str, scope: EngagementScope) -> bool:
    with suppress(OSError, UnicodeError):
        # Reads the numeric forms that a server would also accept, such as 2130706433.
        host = socket.inet_ntoa(socket.inet_aton(host))
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        if any(address in network for network in scope.denied_networks):
            return True
        return address.is_global and not any(
            address in network for network in scope.allowed_networks
        )
    try:
        name = normalize_hostname(host)
    except DomainValidationError:
        # Not a name that can be looked up, such as a placeholder or a template expression.
        return False
    if name in scope.denied_hostnames or any(
        name.endswith(rule[1:]) for rule in scope.denied_wildcards
    ):
        return True
    if "." not in name or name.rpartition(".")[2] in _NOBODYS:
        return False
    return name not in scope.allowed_hostnames and not any(
        name.endswith(rule[1:]) for rule in scope.allowed_wildcards
    )


def names_outside_host(
    values: Iterable[str], headers: Iterable[tuple[str, str]], scope: EngagementScope
) -> bool:
    """Return whether any address in a request belongs to a host outside the scope."""
    texts = list(values)
    hosts: list[str] = []
    for name, value in headers:
        texts.append(value)
        if name.strip().lower().endswith("host"):
            hosts += _BARE_HOST.findall(value)[:1]
    hosts += [match["host"] for text in texts for match in _ADDRESS.finditer(text)]
    return any(_is_outside(host, scope) for host in hosts)


__all__ = ["names_outside_host"]
