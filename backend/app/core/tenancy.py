"""Tenant isolation.

Two layers keep tenant A from touching tenant B's rows:

1. `TenantRepository` is built with a required `tenant_id`. Every read and
   write it does filters by that tenant, and it stamps new rows with it.
2. A session-wide guard (`install_tenant_guard`) inspects every ORM
   SELECT/UPDATE/DELETE. If it touches a `TenantScoped` model it must carry
   the `tenant_id` execution option (set by the repository), and the guard then
   adds `tenant_id = :tid` criteria itself, including to joined and related
   entities. Statements without it raise `UnscopedQueryError`.

Code that legitimately needs to cross tenants (retention jobs, tenant admin)
must opt out explicitly with `execution_options(unscoped=True)`. Raw `text()`
SQL is not ORM-aware and must not be used for tenant data.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any, cast

from sqlalchemy import ColumnElement, Table, event, func, select
from sqlalchemy.orm import ORMExecuteState, Session, with_loader_criteria
from sqlalchemy.sql import visitors

from app.models.base import Base, TenantScoped

TENANT_OPTION = "tenant_id"
UNSCOPED_OPTION = "unscoped"


class UnscopedQueryError(RuntimeError):
    """A query touched tenant-scoped data without a tenant scope."""


class CrossTenantError(PermissionError):
    """An object from one tenant was handed to another tenant's repository."""


def _tenant_table_names() -> frozenset[str]:
    return frozenset(
        m.local_table.name  # type: ignore[attr-defined]
        for m in Base.registry.mappers
        if issubclass(m.class_, TenantScoped)
    )


def _touches_tenant_data(state: ORMExecuteState) -> bool:
    if any(issubclass(m.class_, TenantScoped) for m in state.all_mappers):
        return True
    # Models can also appear only in FROM / JOIN / subqueries, e.g.
    # select(func.count()).select_from(Setting). Walk the whole statement.
    names = _tenant_table_names()
    return any(
        isinstance(el, Table) and el.name in names
        for el in visitors.iterate(cast(visitors.ExternallyTraversible, state.statement))
    )


def _guard(state: ORMExecuteState) -> None:
    if not (state.is_select or state.is_update or state.is_delete):
        return
    # Lazy loads of attributes on an object we already loaded through a scoped
    # query are fine: the parent row was tenant-checked.
    if state.is_column_load or state.is_relationship_load:
        return
    if not _touches_tenant_data(state):
        return
    if state.execution_options.get(UNSCOPED_OPTION) is True:
        return
    tenant_id = state.execution_options.get(TENANT_OPTION)
    if not isinstance(tenant_id, uuid.UUID):
        entities = ", ".join(sorted(m.class_.__name__ for m in state.all_mappers))
        raise UnscopedQueryError(
            f"Query on tenant-scoped model(s) {entities} has no tenant scope. "
            "Use a TenantRepository, or pass execution_options(unscoped=True) "
            "for deliberate cross-tenant access."
        )
    state.statement = state.statement.options(
        with_loader_criteria(
            TenantScoped,
            lambda cls: cls.tenant_id == tenant_id,
            include_aliases=True,
        )
    )


def install_tenant_guard(session_cls: type[Session]) -> None:
    if not event.contains(session_cls, "do_orm_execute", _guard):
        event.listen(session_cls, "do_orm_execute", _guard)


class TenantRepository[T: TenantScoped]:
    """Tenant-scoped data access for one model.

    Subclasses set `model`. All methods operate inside `tenant_id` only.
    """

    model: type[T]

    def __init__(self, session: Session, tenant_id: uuid.UUID) -> None:
        if not isinstance(tenant_id, uuid.UUID):
            raise TypeError("tenant_id must be a UUID")
        self.session = session
        self.tenant_id = tenant_id
        self._opts: dict[str, Any] = {TENANT_OPTION: tenant_id}

    # --- reads -----------------------------------------------------------
    def get(self, obj_id: uuid.UUID) -> T | None:
        stmt = select(self.model).where(
            self.model.id == obj_id,  # type: ignore[attr-defined]
            self.model.tenant_id == self.tenant_id,
        )
        return self.session.scalars(stmt, execution_options=self._opts).one_or_none()

    def list(
        self,
        *where: ColumnElement[bool],
        order_by: Sequence[Any] = (),
        limit: int | None = None,
        offset: int = 0,
    ) -> list[T]:
        stmt = (
            select(self.model)
            .where(self.model.tenant_id == self.tenant_id, *where)
            .order_by(*order_by)
            .offset(offset)
            .limit(limit)
        )
        return list(self.session.scalars(stmt, execution_options=self._opts))

    def count(self, *where: ColumnElement[bool]) -> int:
        stmt = (
            select(func.count())
            .select_from(self.model)
            .where(self.model.tenant_id == self.tenant_id, *where)
        )
        return int(self.session.scalar(stmt, execution_options=self._opts) or 0)

    # --- writes ----------------------------------------------------------
    def add(self, obj: T) -> T:
        current = getattr(obj, "tenant_id", None)
        if current is not None and current != self.tenant_id:
            raise CrossTenantError("Object belongs to a different tenant")
        obj.tenant_id = self.tenant_id
        self.session.add(obj)
        self.session.flush()
        return obj

    def update(self, obj_id: uuid.UUID, **values: Any) -> T | None:
        if {"id", "tenant_id"} & values.keys():
            raise ValueError("id and tenant_id cannot be changed")
        obj = self.get(obj_id)
        if obj is None:
            return None
        for key, value in values.items():
            if not hasattr(self.model, key):
                raise AttributeError(f"{self.model.__name__} has no field {key!r}")
            setattr(obj, key, value)
        self.session.flush()
        return obj

    def delete(self, obj_id: uuid.UUID) -> bool:
        obj = self.get(obj_id)
        if obj is None:
            return False
        self.session.delete(obj)
        self.session.flush()
        return True
