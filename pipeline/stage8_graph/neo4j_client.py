"""Neo4j driver management for the BankShield knowledge graph.

The client is deliberately synchronous (the ``neo4j`` driver's sync API) so
it can be used both by the Celery worker and by the FastAPI endpoints. The
driver is created lazily and reused for the lifetime of the process; every
query runs in a short-lived session which is closed automatically.

A single timeout bound is applied to all operations so an unreachable graph
degrades quickly instead of hanging a job.
"""

from __future__ import annotations

from typing import Any

from loguru import logger


class Neo4jClientError(RuntimeError):
    """Raised when Neo4j is unavailable or a query fails."""


class Neo4jClient:
    """Thin wrapper around a shared Neo4j driver with a small query helper.

    Args:
        uri: Bolt URI, e.g. ``bolt://localhost:7687``.
        user: Authenticated user (default ``neo4j``).
        password: Password for ``user``.
        timeout: Per-operation timeout in seconds.
    """

    def __init__(self, uri: str, user: str = "neo4j", password: str = "", timeout: float = 10.0):
        self.uri = uri
        self.user = user
        self.password = password
        self.timeout = timeout
        self._driver = None

    # ── lifecycle ────────────────────────────────────────────────────────
    @property
    def driver(self):
        """Lazily create (and cache) the driver."""
        if self._driver is None:
            try:
                from neo4j import GraphDatabase
            except Exception as exc:  # pragma: no cover - env dependent
                raise Neo4jClientError(f"neo4j driver not installed: {exc}") from exc

            logger.debug(f"Creating Neo4j driver -> {self.uri}")
            self._driver = GraphDatabase.driver(
                self.uri,
                auth=(self.user, self.password),
                connection_timeout=self.timeout,
                max_connection_lifetime=30 * 60,
            )
        return self._driver

    def close(self) -> None:
        if self._driver is not None:
            try:
                self._driver.close()
            except Exception:  # pragma: no cover - best effort
                pass
            self._driver = None

    # ── connectivity ─────────────────────────────────────────────────────
    def ping(self) -> bool:
        """Return True when the graph answers a trivial query."""
        try:
            self.driver.verify_connectivity()
            return True
        except Exception:
            return False

    def is_available(self) -> bool:
        """Alias for :meth:`ping` used by feature-flag checks."""
        return self.ping()

    # ── query execution ──────────────────────────────────────────────────
    def run(self, query: str, **params: Any) -> list[dict]:
        """Run a Cypher query and return the records as plain dicts.

        Values that are not JSON-serializable (e.g. ``neo4j.time``
        instants) are coerced with a best-effort ``str()``.
        """
        if not self.ping():
            raise Neo4jClientError(f"Neo4j unavailable at {self.uri}")

        try:
            with self.driver.session() as session:
                result = session.run(query, **params)
                records = [dict(record) for record in result]
                return [_coerce(record) for record in records]
        except Neo4jClientError:
            raise
        except Exception as exc:
            raise Neo4jClientError(f"Cypher query failed: {exc}") from exc

    # ── schema ───────────────────────────────────────────────────────────
    def ensure_constraints(self) -> list[str]:
        """Create uniqueness constraints (idempotent) on first run.

        Constraints keep the graph consistent across concurrent workers:
        APKs are keyed by SHA-256, certificates by fingerprint, C2 servers
        by address, banks by package name and campaigns by name.
        """
        statements = [
            "CREATE CONSTRAINT IF NOT EXISTS FOR (a:APK) REQUIRE a.sha256 IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (c:Certificate) REQUIRE c.fingerprint IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (s:C2Server) REQUIRE s.address IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (b:Bank) REQUIRE b.package_name IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (g:Campaign) REQUIRE g.name IS UNIQUE",
        ]
        for statement in statements:
            self.run(statement)
        logger.info("Neo4j constraints ensured")
        return statements


def _coerce(value: Any) -> Any:
    """Best-effort JSON coercion for Cypher return values.

    Handles Neo4j ``Node`` / ``Relationship`` objects (converted to plain
    dicts) and ``DateTime`` values (converted to ISO strings) so graph
    query results are directly JSON-serializable.
    """
    if isinstance(value, dict):
        return {k: _coerce(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_coerce(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    try:
        from neo4j.graph import Node, Relationship

        if isinstance(value, Node):
            return _coerce(dict(value))
        if isinstance(value, Relationship):
            return {"type": value.type, **_coerce(dict(value))}
    except Exception:  # pragma: no cover - neo4j optional
        pass
    try:
        from neo4j.time import DateTime

        if isinstance(value, DateTime):
            return value.isoformat()
    except Exception:  # pragma: no cover
        pass
    try:
        return value.to_native() if hasattr(value, "to_native") else str(value)
    except Exception:  # pragma: no cover
        return str(value)
