"""Tenant isolation: tenant A can never read or modify tenant B data."""

import uuid

import pytest
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.core.repositories import SettingRepository, UserRepository
from app.core.tenancy import CrossTenantError, UnscopedQueryError
from app.models import Setting, User, UserRole
from tests.conftest import TwoTenants


@pytest.fixture
def seeded(db_session: Session, tenants: TwoTenants) -> TwoTenants:
    UserRepository(db_session, tenants.a.id).create("alice@alpha.example", role=UserRole.ADMIN)
    UserRepository(db_session, tenants.b.id).create("bob@beta.example")
    SettingRepository(db_session, tenants.a.id).set_value("retention_days", 90)
    SettingRepository(db_session, tenants.b.id).set_value("retention_days", 30)
    SettingRepository(db_session, tenants.b.id).set_value("notify_min_severity", "high")
    return tenants


def test_scoped_counts_are_exact(db_session: Session, seeded: TwoTenants) -> None:
    assert SettingRepository(db_session, seeded.a.id).count() == 1
    assert SettingRepository(db_session, seeded.b.id).count() == 2


def test_unscoped_subquery_and_join_raise(db_session: Session, seeded: TwoTenants) -> None:
    from app.models import Tenant

    sub = select(Setting.id).scalar_subquery()
    with pytest.raises(UnscopedQueryError):
        db_session.execute(select(Tenant.id).where(Tenant.id == sub)).all()
    with pytest.raises(UnscopedQueryError):
        db_session.execute(select(Tenant.name).join(User, User.tenant_id == Tenant.id)).all()


def test_list_and_count_only_see_own_tenant(db_session: Session, seeded: TwoTenants) -> None:
    users_a = UserRepository(db_session, seeded.a.id)
    users_b = UserRepository(db_session, seeded.b.id)
    assert [u.email for u in users_a.list()] == ["alice@alpha.example"]
    assert [u.email for u in users_b.list()] == ["bob@beta.example"]
    assert users_a.count() == 1


def test_cannot_get_other_tenants_row_by_id(db_session: Session, seeded: TwoTenants) -> None:
    bob = UserRepository(db_session, seeded.b.id).get_by_email("bob@beta.example")
    assert bob is not None
    assert UserRepository(db_session, seeded.a.id).get(bob.id) is None
    assert UserRepository(db_session, seeded.a.id).get_by_email("bob@beta.example") is None


def test_cannot_update_other_tenants_row(db_session: Session, seeded: TwoTenants) -> None:
    bob = UserRepository(db_session, seeded.b.id).get_by_email("bob@beta.example")
    assert bob is not None
    assert UserRepository(db_session, seeded.a.id).update(bob.id, role=UserRole.ADMIN) is None
    db_session.expire_all()
    reloaded = UserRepository(db_session, seeded.b.id).get(bob.id)
    assert reloaded is not None
    assert reloaded.role == UserRole.VIEWER


def test_cannot_delete_other_tenants_row(db_session: Session, seeded: TwoTenants) -> None:
    bob = UserRepository(db_session, seeded.b.id).get_by_email("bob@beta.example")
    assert bob is not None
    assert UserRepository(db_session, seeded.a.id).delete(bob.id) is False
    assert UserRepository(db_session, seeded.b.id).get(bob.id) is not None


def test_cannot_add_object_of_other_tenant(db_session: Session, seeded: TwoTenants) -> None:
    foreign = User(email="mallory@beta.example", tenant_id=seeded.b.id)
    with pytest.raises(CrossTenantError):
        UserRepository(db_session, seeded.a.id).add(foreign)


def test_cannot_move_row_to_other_tenant(db_session: Session, seeded: TwoTenants) -> None:
    alice = UserRepository(db_session, seeded.a.id).get_by_email("alice@alpha.example")
    assert alice is not None
    with pytest.raises(ValueError, match="tenant_id"):
        UserRepository(db_session, seeded.a.id).update(alice.id, tenant_id=seeded.b.id)


def test_settings_are_per_tenant(db_session: Session, seeded: TwoTenants) -> None:
    assert SettingRepository(db_session, seeded.a.id).get_value("retention_days") == 90
    assert SettingRepository(db_session, seeded.b.id).get_value("retention_days") == 30
    SettingRepository(db_session, seeded.a.id).set_value("retention_days", 60)
    assert SettingRepository(db_session, seeded.b.id).get_value("retention_days") == 30


def test_same_email_allowed_in_different_tenants(db_session: Session, seeded: TwoTenants) -> None:
    UserRepository(db_session, seeded.b.id).create("alice@alpha.example")
    assert UserRepository(db_session, seeded.b.id).count() == 2


# --- the guard: unscoped ORM queries fail loudly -------------------------------


def test_unscoped_select_raises(db_session: Session, seeded: TwoTenants) -> None:
    with pytest.raises(UnscopedQueryError, match="User"):
        db_session.scalars(select(User)).all()


def test_unscoped_count_raises(db_session: Session, seeded: TwoTenants) -> None:
    with pytest.raises(UnscopedQueryError):
        db_session.scalar(select(func.count()).select_from(Setting))


def test_unscoped_bulk_update_and_delete_raise(db_session: Session, seeded: TwoTenants) -> None:
    with pytest.raises(UnscopedQueryError):
        db_session.execute(update(User).values(role=UserRole.ADMIN))
    with pytest.raises(UnscopedQueryError):
        db_session.execute(delete(Setting))


def test_manual_where_without_scope_option_still_raises(
    db_session: Session, seeded: TwoTenants
) -> None:
    # Even a hand-written tenant filter must go through the repository.
    with pytest.raises(UnscopedQueryError):
        db_session.scalars(select(User).where(User.tenant_id == seeded.a.id)).all()


def test_scope_option_enforces_tenant_even_if_filter_is_wrong(
    db_session: Session, seeded: TwoTenants
) -> None:
    # A scoped query that asks for tenant B's rows gets nothing back.
    rows = db_session.scalars(
        select(User).where(User.tenant_id == seeded.b.id),
        execution_options={"tenant_id": seeded.a.id},
    ).all()
    assert rows == []


def test_explicit_unscoped_opt_out(db_session: Session, seeded: TwoTenants) -> None:
    rows = db_session.scalars(select(User), execution_options={"unscoped": True}).all()
    assert {u.email for u in rows} == {"alice@alpha.example", "bob@beta.example"}


def test_repository_requires_uuid_tenant(db_session: Session) -> None:
    with pytest.raises(TypeError):
        UserRepository(db_session, "not-a-uuid")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        UserRepository(db_session, None)  # type: ignore[arg-type]
    assert UserRepository(db_session, uuid.uuid4()).list() == []
