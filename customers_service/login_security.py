"""Sign-in abuse controls: client address resolution and failure throttling.

IDPAY-G05. The previous throttle keyed failures on ``username`` plus the
left-most ``X-Forwarded-For`` entry. That entry is chosen by the client, so
rotating it gave unlimited password and TOTP guesses. This module fixes that in
three ways:

* :class:`TrustedProxies` resolves the client address from ``X-Forwarded-For``
  only when the TCP peer is a configured proxy, and then walks the header right
  to left, skipping further trusted hops. With no proxies configured the header
  is ignored and the TCP peer is the client.
* :class:`LoginThrottle` limits failures per (account, address) and also per
  account whatever the address, so changing addresses cannot reset the count.
* It also caps wrong TOTP codes per pending sign-in challenge. The challenge
  itself lives in the signed session cookie, which a client can replay, so the
  count is kept here, keyed on a random challenge id, and survives a replay.

The counters are process-local. With several replicas each replica keeps its
own counts, so the effective limit is ``limit x replicas``. A shared store would
remove that slack; it is documented as a known limit in the README.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from typing import Dict, Iterable, List, Optional, Sequence, Union

logger = logging.getLogger(__name__)

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

# Bound memory use if an attacker sprays many usernames or addresses.
_MAX_TRACKED_KEYS = 50_000


def _parse_ip(value: Optional[str]) -> Optional[IPAddress]:
    cleaned = str(value or "").strip()
    if not cleaned:
        return None
    # Some proxies append a port ("1.2.3.4:5678") or wrap IPv6 in brackets.
    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned[1 : cleaned.index("]")]
    elif cleaned.count(":") == 1 and "." in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


class TrustedProxies:
    """The proxy hops whose ``X-Forwarded-For`` entries are believed."""

    def __init__(self, cidrs: Iterable[str]):
        networks: List[IPNetwork] = []
        for raw in cidrs or []:
            cleaned = str(raw or "").strip()
            if not cleaned:
                continue
            try:
                networks.append(ipaddress.ip_network(cleaned, strict=False))
            except ValueError:
                # An unparsable entry only narrows trust, which is the safe way
                # to fail; make the mistake visible instead of crashing the pod.
                logger.error("ignoring invalid CUSTOMERS_TRUSTED_PROXIES entry %r", cleaned)
        self.networks: Sequence[IPNetwork] = tuple(networks)

    def __bool__(self) -> bool:
        return bool(self.networks)

    def contains(self, address: Optional[IPAddress]) -> bool:
        if address is None:
            return False
        return any(address.version == network.version and address in network for network in self.networks)

    def client_ip(self, remote_addr: Optional[str], forwarded_for: Optional[str]) -> str:
        """Return the address of the client that reached the first trusted proxy.

        Only a trusted TCP peer can vouch for ``X-Forwarded-For``. The header is
        then read from the right, because each trusted proxy appends the address
        it saw; anything left of the first untrusted entry was written by the
        client and is ignored. A malformed entry ends the walk, and the last
        address that was vouched for is used.
        """
        remote = str(remote_addr or "").strip()
        peer = _parse_ip(remote)
        if not self.networks or not self.contains(peer):
            return remote
        hops = [item.strip() for item in str(forwarded_for or "").split(",") if item.strip()]
        candidate = remote
        for hop in reversed(hops):
            address = _parse_ip(hop)
            if address is None:
                break
            candidate = str(address)
            if not self.contains(address):
                return candidate
        return candidate


class LoginThrottle:
    """Sliding-window failure counters for sign-in and second-factor checks."""

    def __init__(
        self,
        *,
        per_address_limit: int,
        per_account_limit: int,
        window_seconds: int,
        totp_challenge_limit: int,
        challenge_ttl_seconds: int,
    ) -> None:
        self.per_address_limit = max(1, int(per_address_limit))
        self.per_account_limit = max(1, int(per_account_limit))
        self.window_seconds = max(1, int(window_seconds))
        self.totp_challenge_limit = max(1, int(totp_challenge_limit))
        self.challenge_ttl_seconds = max(60, int(challenge_ttl_seconds))
        self._lock = threading.Lock()
        self._failures: Dict[str, List[float]] = {}
        self._challenges: Dict[str, List[float]] = {}

    @staticmethod
    def _account_key(username: str) -> str:
        return f"account:{str(username or '').strip().lower()}"

    @staticmethod
    def _address_key(username: str, client_ip: str) -> str:
        return f"address:{str(username or '').strip().lower()}:{client_ip}"

    def _recent(self, key: str, now: float) -> List[float]:
        attempts = [ts for ts in self._failures.get(key, []) if now - ts < self.window_seconds]
        if attempts:
            self._failures[key] = attempts
        else:
            self._failures.pop(key, None)
        return attempts

    def _prune(self, table: Dict[str, List[float]], now: float, horizon: float) -> None:
        if len(table) < _MAX_TRACKED_KEYS:
            return
        for key in [key for key, stamps in table.items() if not stamps or now - stamps[-1] >= horizon]:
            table.pop(key, None)
        if len(table) >= _MAX_TRACKED_KEYS:
            # Still full of live keys: drop the oldest half rather than grow.
            ordered = sorted(table.items(), key=lambda item: item[1][-1] if item[1] else 0.0)
            for key, _ in ordered[: len(ordered) // 2]:
                table.pop(key, None)

    def throttled(self, username: str, client_ip: str) -> bool:
        """True when either the account or the (account, address) pair is over its limit."""
        now = time.time()
        with self._lock:
            if len(self._recent(self._account_key(username), now)) >= self.per_account_limit:
                return True
            return len(self._recent(self._address_key(username, client_ip), now)) >= self.per_address_limit

    def record_failure(self, username: str, client_ip: str) -> None:
        now = time.time()
        with self._lock:
            self._prune(self._failures, now, self.window_seconds)
            for key in (self._account_key(username), self._address_key(username, client_ip)):
                attempts = self._recent(key, now)
                attempts.append(now)
                self._failures[key] = attempts

    def challenge_exhausted(self, challenge_id: str) -> bool:
        """True once a pending TOTP challenge has used up its wrong-code allowance."""
        cleaned = str(challenge_id or "").strip()
        if not cleaned:
            return True
        now = time.time()
        with self._lock:
            stamps = [ts for ts in self._challenges.get(cleaned, []) if now - ts < self.challenge_ttl_seconds]
            return len(stamps) >= self.totp_challenge_limit

    def record_challenge_failure(self, challenge_id: str) -> bool:
        """Count a wrong code; return True when the challenge is now exhausted."""
        cleaned = str(challenge_id or "").strip()
        if not cleaned:
            return True
        now = time.time()
        with self._lock:
            self._prune(self._challenges, now, self.challenge_ttl_seconds)
            stamps = [ts for ts in self._challenges.get(cleaned, []) if now - ts < self.challenge_ttl_seconds]
            stamps.append(now)
            self._challenges[cleaned] = stamps
            return len(stamps) >= self.totp_challenge_limit

    def clear(self) -> None:
        with self._lock:
            self._failures.clear()
            self._challenges.clear()
