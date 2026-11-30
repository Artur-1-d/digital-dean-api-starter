"""Additional security tests for Practice 06."""

import sqlite3

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.db.connection import open_database, write_transaction
from app.practice06.integration import install_practice06
from app.practice06.service import DeanService
from app.practice06.models import CourseInput
from app.practice06.policy import AuthenticationRequired

from tests.practice06_support import (
    p06_settings,
    p06_seed,
    p06_lab,
    headers,
    PASSWORD,
)


def test_extra_transaction_rollback(p06_lab):
    _, path, _, _ = p06_lab

    with open_database(path) as con:
        before = con.execute(
            "SELECT count(*) FROM course"
        ).fetchone()[0]

        with pytest.raises(sqlite3.IntegrityError):
            with write_transaction(con):
                con.execute(
                    "INSERT INTO course(id,name) VALUES (?,?)",
                    (999, "Rollback test"),
                )
                con.execute(
                    "INSERT INTO course(id,name) VALUES (?,?)",
                    (999, "Duplicate"),
                )

        after = con.execute(
            "SELECT count(*) FROM course"
        ).fetchone()[0]

        assert before == after

        assert con.execute(
            "SELECT id FROM course WHERE id=999"
        ).fetchone() is None


def test_extra_sql_injection_login(p06_lab):
    client, path, _, _ = p06_lab

    with open_database(path) as con:
        before = con.execute(
            'SELECT count(*) FROM "user"'
        ).fetchone()[0]

    response = client.post(
        "/api/v1/auth/login",
        json={
            "login": "admin' OR '1'='1",
            "password": PASSWORD,
        },
    )

    assert response.status_code in (401, 422)
    assert "access_token" not in response.json()

    with open_database(path) as con:
        after = con.execute(
            'SELECT count(*) FROM "user"'
        ).fetchone()[0]

    assert before == after


def test_extra_grade_author_spoofing(p06_lab):
    client, path, ids, _ = p06_lab
    h = headers(p06_lab, "teacher_a")

    with open_database(path) as con:
        before = [
            tuple(row)
            for row in con.execute(
                "SELECT * FROM grade ORDER BY course_id, student_id"
            )
        ]

    response = client.patch(
        f'/api/v1/courses/11/grades/{ids["student_a"]}',
        headers=h,
        json={
            "grade": 100,
            "teacher_id": ids["teacher_b"],
        },
    )

    assert response.status_code == 422

    with open_database(path) as con:
        after = [
            tuple(row)
            for row in con.execute(
                "SELECT * FROM grade ORDER BY course_id, student_id"
            )
        ]

    assert before == after


def test_extra_status_rechecked_in_transaction(p06_lab):
    _, path, ids, _ = p06_lab

    service = DeanService(path)
    manager_id = ids["manager"]

    principal = service.principal(manager_id)
    assert principal.id == manager_id

    with open_database(path) as con, write_transaction(con):
        con.execute(
            'UPDATE "user" SET status_id=2 WHERE id=?',
            (manager_id,),
        )

    with pytest.raises(AuthenticationRequired):
        service.create_course(
            manager_id,
            CourseInput(name="Forbidden course"),
        )

    with open_database(path) as con:
        assert con.execute(
            "SELECT id FROM course WHERE name=?",
            ("Forbidden course",),
        ).fetchone() is None


def test_extra_no_legacy_routes():
    from app.main import app

    paths = app.openapi()["paths"]

    assert "/health" in paths
    assert "/api/v1/auth/login" in paths
    assert "/api/v1/auth/me" in paths

    assert "/api/v1/students" not in paths
    assert "/api/v1/secure-notes" not in paths

    user_path = paths.get("/api/v1/users/{user_id}", {})
    assert "delete" not in user_path

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/api/v1/users").status_code == 401
        assert client.get("/api/v1/courses").status_code == 401


def test_extra_persistence_after_restart(
    p06_lab, p06_settings
):
    client, path, _, _ = p06_lab

    response = client.post(
        "/api/v1/courses",
        headers=headers(p06_lab, "manager"),
        json={"name": "Persistent course"},
    )

    assert response.status_code == 201
    course = response.json()

    restarted_app = FastAPI()

    install_practice06(
        restarted_app,
        database_path=path,
        settings=p06_settings,
    )

    with TestClient(restarted_app) as restarted:
        login = restarted.post(
            "/api/v1/auth/login",
            json={
                "login": "manager",
                "password": PASSWORD,
            },
        )

        assert login.status_code == 200

        token = login.json()["access_token"]

        result = restarted.get(
            f'/api/v1/courses/{course["id"]}',
            headers={
                "Authorization": "Bearer " + token
            },
        )

        assert result.status_code == 200
        assert result.json() == course