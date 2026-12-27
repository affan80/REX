"""Membership, roles and invitation lifecycle end to end on the real dev stack (issue #343).

Acceptance criteria under test:
1. Project owners can add/remove members and assign only permitted roles.
2. Invitations are single-use, expiring and bound to intended identity/project.
3. Removed members lose access immediately (the dev bearer credential IS the
   session credential; the authorizer re-reads the membership row per request,
   so nothing cached survives a removal).
4. Every membership mutation is audited.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import httpx
from rex_api.app import create_api
from rex_api.authorization import DevTokenAuthorizer, _subject_for
from rex_api.settings import ApiSettings
from sqlalchemy.ext.asyncio import create_async_engine

OWNER = "token-owner-of-project"
MEMBER = "token-member-analyst"
OUTSIDER = "token-outsider-nobody"
OTHER_OWNER = "token-owner-of-another-project"

Case = Callable[[httpx.AsyncClient], Awaitable[None]]


def run(settings: ApiSettings, case: Case) -> None:
    """Every identity is a *known token with no static binding*: all access in
    these tests is membership-backed and enforced through the policy engine."""

    async def main() -> None:
        engine = create_async_engine(settings.database_url, pool_size=5, max_overflow=5)
        try:
            app = create_api(
                settings, DevTokenAuthorizer({OWNER: [], MEMBER: [], OUTSIDER: [], OTHER_OWNER: []}, engine=engine)
            )
            async with app.router.lifespan_context(app):
                transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
                async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
                    await case(client)
        finally:
            await engine.dispose()

    asyncio.run(main())


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def subject_of(token: str) -> str:
    return _subject_for(token)


async def owner_fetch(database: dict[str, str], sql: str, *args: object):
    """Query as the migration owner (bypasses RLS) — same helper the conftest uses."""
    import asyncpg

    connection = await asyncpg.connect(
        host=database["REX_POSTGRES_HOST"],
        port=int(database["REX_POSTGRES_PORT"]),
        user=database["REX_POSTGRES_USER"],
        password=database["REX_POSTGRES_PASSWORD"],
        database=database["REX_POSTGRES_DB"],
    )
    try:
        return await connection.fetch(sql, *args)
    finally:
        await connection.close()


async def make_project(client: httpx.AsyncClient, name: str = "Alpha", token: str = OWNER) -> dict:
    created = await client.post("/v1/projects", json={"name": name}, headers=auth(token))
    assert created.status_code == 201, created.text
    return created.json()


def test_the_owner_adds_a_member_who_can_then_act_in_the_project(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = await make_project(client)
        pid = project["id"]
        # Before membership: the outsider with a valid identity cannot even read.
        assert (await client.get(f"/v1/projects/{pid}", headers=auth(MEMBER))).status_code == 403
        added = await client.post(
            f"/v1/projects/{pid}/members",
            json={"subject": subject_of(MEMBER), "role": "analyst"},
            headers=auth(OWNER),
        )
        assert added.status_code == 201, added.text
        body = added.json()
        assert body["role"] == "analyst" and body["subject"] == subject_of(MEMBER)
        # The member can now read the project and write notes.
        assert (await client.get(f"/v1/projects/{pid}", headers=auth(MEMBER))).status_code == 200
        note = await client.post(f"/v1/projects/{pid}/notes", json={"body": "from member"}, headers=auth(MEMBER))
        assert note.status_code == 201

    run(settings, case)


def test_only_permitted_roles_can_be_assigned(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = await make_project(client)
        pid = project["id"]
        # The owner role is only reachable through transfer (single-owner invariant).
        refused = await client.post(
            f"/v1/projects/{pid}/members",
            json={"subject": subject_of(MEMBER), "role": "owner"},
            headers=auth(OWNER),
        )
        assert refused.status_code == 422
        unknown = await client.post(
            f"/v1/projects/{pid}/members",
            json={"subject": subject_of(MEMBER), "role": "superadmin"},
            headers=auth(OWNER),
        )
        assert unknown.status_code == 422

    run(settings, case)


def test_role_escalation_is_denied_for_non_owners(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = await make_project(client)
        pid = project["id"]
        assert (
            await client.post(
                f"/v1/projects/{pid}/members",
                json={"subject": subject_of(OUTSIDER), "role": "analyst"},
                headers=auth(MEMBER),
            )
        ).status_code == 403
        # A member cannot change roles or remove anyone either.
        assert (
            await client.post(
                f"/v1/projects/{pid}/members",
                json={"subject": subject_of(MEMBER), "role": "analyst"},
                headers=auth(OWNER),
            )
        ).status_code == 201
        escalated = await client.patch(
            f"/v1/projects/{pid}/members/{subject_of(MEMBER)}",
            json={"role": "owner"},
            headers=auth(MEMBER),
        )
        assert escalated.status_code == 403
        removed = await client.delete(f"/v1/projects/{pid}/members/{subject_of(OUTSIDER)}", headers=auth(MEMBER))
        assert removed.status_code == 403

    run(settings, case)


def test_a_removed_member_loses_access_immediately(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = await make_project(client)
        pid = project["id"]
        assert (
            await client.post(
                f"/v1/projects/{pid}/members",
                json={"subject": subject_of(MEMBER), "role": "analyst"},
                headers=auth(OWNER),
            )
        ).status_code == 201
        note = await client.post(f"/v1/projects/{pid}/notes", json={"body": "as member"}, headers=auth(MEMBER))
        assert note.status_code == 201
        # The removal is one HTTP call: the member's next request re-reads the
        # membership row (nothing cached) and is refused.
        removed = await client.delete(f"/v1/projects/{pid}/members/{subject_of(MEMBER)}", headers=auth(OWNER))
        assert removed.status_code == 204
        denied = await client.post(f"/v1/projects/{pid}/notes", json={"body": "after removal"}, headers=auth(MEMBER))
        assert denied.status_code == 403
        assert (await client.get(f"/v1/projects/{pid}", headers=auth(MEMBER))).status_code == 403
        # The directory no longer lists the project for the removed member either.
        seen = (await client.get("/v1/projects", headers=auth(MEMBER))).json()
        assert pid not in [p["id"] for p in seen["items"]]

    run(settings, case)


def test_an_invitation_is_single_use_expiring_and_identity_bound(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = await make_project(client)
        pid = project["id"]
        invited = await client.post(
            f"/v1/projects/{pid}/invitations",
            json={"subject": subject_of(MEMBER), "role": "analyst"},
            headers=auth(OWNER),
        )
        assert invited.status_code == 201, invited.text
        invitation = invited.json()
        assert invitation["role"] == "analyst" and invitation["subject"] == subject_of(MEMBER)
        assert invitation["expires_at"] > invitation["created_at"]

        # A different identity cannot redeem someone else's invitation.
        wrong = await client.post(
            f"/v1/projects/{pid}/invitations/{invitation['invitation_id']}/accept", headers=auth(OUTSIDER)
        )
        assert wrong.status_code == 403

        # The intended identity redeems it once.
        accepted = await client.post(
            f"/v1/projects/{pid}/invitations/{invitation['invitation_id']}/accept", headers=auth(MEMBER)
        )
        assert accepted.status_code == 201, accepted.text
        assert accepted.json()["role"] == "analyst"

        # Replay: the same invitation cannot be redeemed again.
        replay = await client.post(
            f"/v1/projects/{pid}/invitations/{invitation['invitation_id']}/accept", headers=auth(MEMBER)
        )
        assert replay.status_code == 409
        assert replay.json()["code"] == "invitation_already_used"

    run(settings, case)


def test_an_expired_invitation_is_refused(settings: ApiSettings, database: dict[str, str]) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = await make_project(client)
        pid = project["id"]
        invited = (
            await client.post(
                f"/v1/projects/{pid}/invitations",
                json={"subject": subject_of(MEMBER), "role": "analyst"},
                headers=auth(OWNER),
            )
        ).json()
        # Backdate the expiry on the owner connection (outside the RLS scope).
        await owner_fetch(
            database,
            "UPDATE api.invitations SET expires_at = now() - interval '1 hour' WHERE invitation_id = $1",
            invited["invitation_id"],
        )
        expired = await client.post(
            f"/v1/projects/{pid}/invitations/{invited['invitation_id']}/accept", headers=auth(MEMBER)
        )
        assert expired.status_code == 410
        assert expired.json()["code"] == "invitation_expired"

    run(settings, case)


def test_a_revoked_invitation_cannot_be_redeemed(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = await make_project(client)
        pid = project["id"]
        invitation = (
            await client.post(
                f"/v1/projects/{pid}/invitations",
                json={"subject": subject_of(MEMBER), "role": "viewer"},
                headers=auth(OWNER),
            )
        ).json()
        revoked = await client.delete(
            f"/v1/projects/{pid}/invitations/{invitation['invitation_id']}", headers=auth(OWNER)
        )
        assert revoked.status_code == 204
        denied = await client.post(
            f"/v1/projects/{pid}/invitations/{invitation['invitation_id']}/accept", headers=auth(MEMBER)
        )
        assert denied.status_code == 409
        assert denied.json()["code"] == "invitation_revoked"

    run(settings, case)


def test_ownership_transfer_moves_the_owner_role(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = await make_project(client)
        pid = project["id"]
        assert (
            await client.post(
                f"/v1/projects/{pid}/members",
                json={"subject": subject_of(MEMBER), "role": "analyst"},
                headers=auth(OWNER),
            )
        ).status_code == 201
        transferred = await client.post(
            f"/v1/projects/{pid}/transfer-ownership",
            json={"subject": subject_of(MEMBER)},
            headers=auth(OWNER),
        )
        assert transferred.status_code == 200, transferred.text
        # The new owner can archive; the old owner (now analyst) cannot update.
        assert (await client.post(f"/v1/projects/{pid}/archive", headers=auth(MEMBER))).status_code == 200
        assert (
            await client.patch(f"/v1/projects/{pid}", json={"name": "nope"}, headers=auth(OWNER))
        ).status_code == 403
        # The directory shows the new owner.
        fetched = (await client.get(f"/v1/projects/{pid}", headers=auth(MEMBER))).json()
        assert fetched["state"] == "archived"

    run(settings, case)


def test_the_members_list_is_paginated(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = await make_project(client)
        pid = project["id"]
        for token in (MEMBER, OUTSIDER, OTHER_OWNER):
            assert (
                await client.post(
                    f"/v1/projects/{pid}/members",
                    json={"subject": subject_of(token), "role": "viewer"},
                    headers=auth(OWNER),
                )
            ).status_code == 201
        first = await client.get(f"/v1/projects/{pid}/members", params={"limit": 2}, headers=auth(OWNER))
        assert first.status_code == 200
        page_one = first.json()
        assert len(page_one["items"]) == 2 and page_one["next_cursor"] is not None
        second = await client.get(
            f"/v1/projects/{pid}/members",
            params={"limit": 2, "cursor": page_one["next_cursor"]},
            headers=auth(OWNER),
        )
        page_two = second.json()
        assert len(page_two["items"]) == 2 and page_two["next_cursor"] is None
        subjects = {m["subject"] for m in [*page_one["items"], *page_two["items"]]}
        assert subjects == {subject_of(t) for t in (OWNER, MEMBER, OUTSIDER, OTHER_OWNER)}

    run(settings, case)


def test_every_membership_mutation_is_audited(settings: ApiSettings, database: dict[str, str]) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = await make_project(client)
        pid = project["id"]
        assert (
            await client.post(
                f"/v1/projects/{pid}/members",
                json={"subject": subject_of(MEMBER), "role": "analyst"},
                headers=auth(OWNER),
            )
        ).status_code == 201
        invitation = (
            await client.post(
                f"/v1/projects/{pid}/invitations",
                json={"subject": subject_of(OUTSIDER), "role": "viewer"},
                headers=auth(OWNER),
            )
        ).json()
        assert (
            await client.post(
                f"/v1/projects/{pid}/invitations/{invitation['invitation_id']}/accept", headers=auth(OUTSIDER)
            )
        ).status_code == 201
        assert (
            await client.patch(
                f"/v1/projects/{pid}/members/{subject_of(MEMBER)}",
                json={"role": "viewer"},
                headers=auth(OWNER),
            )
        ).status_code == 200
        assert (
            await client.delete(f"/v1/projects/{pid}/members/{subject_of(MEMBER)}", headers=auth(OWNER))
        ).status_code == 204
        assert (
            await client.post(
                f"/v1/projects/{pid}/transfer-ownership", json={"subject": subject_of(OUTSIDER)}, headers=auth(OWNER)
            )
        ).status_code == 200
        rows = await owner_fetch(
            database,
            # The operation trail (issue #270); the decision records of issue #342
            # (action 'authz.decide', result allow/deny) are a separate class.
            "SELECT action, result FROM api.audit_log WHERE project_id = $1 AND action <> 'authz.decide' ORDER BY id",
            pid,
        )
        actions = [row["action"] for row in rows]
        for expected in (
            "membership.add",
            "invitation.create",
            "invitation.accept",
            "membership.role",
            "membership.remove",
            "project.transfer",
        ):
            assert expected in actions, f"{expected} missing from the audit trail: {actions}"
        assert all(row["result"] == "success" for row in rows)

    run(settings, case)


def test_cross_project_membership_gives_no_cross_project_access(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        alpha = await make_project(client, name="Alpha", token=OWNER)
        beta = await make_project(client, name="Beta", token=OTHER_OWNER)
        assert (
            await client.post(
                f"/v1/projects/{alpha['id']}/members",
                json={"subject": subject_of(MEMBER), "role": "analyst"},
                headers=auth(OWNER),
            )
        ).status_code == 201
        # The member of Alpha cannot read Beta or its members.
        assert (await client.get(f"/v1/projects/{beta['id']}", headers=auth(MEMBER))).status_code == 403
        assert (await client.get(f"/v1/projects/{beta['id']}/members", headers=auth(MEMBER))).status_code == 403
        # ... and cannot write notes there.
        assert (
            await client.post(f"/v1/projects/{beta['id']}/notes", json={"body": "intrusion"}, headers=auth(MEMBER))
        ).status_code == 403

    run(settings, case)
