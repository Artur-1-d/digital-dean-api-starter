"""Atomic additive migration and transactional grade audit."""

from pathlib import Path
import re

from app.db.connection import (
    DB_PATH,
    open_database,
    write_transaction,
)
from app.practice06.migration import validate_database


TABLE_SQL = """CREATE TABLE IF NOT EXISTS grade_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL CHECK(actor_id > 0),
    occurred_at TEXT NOT NULL,
    operation TEXT NOT NULL CHECK(operation IN ('INSERT','UPDATE','DELETE')),
    request_id TEXT NOT NULL,
    old_values TEXT,
    new_values TEXT,
    CHECK((operation='INSERT' AND old_values IS NULL AND new_values IS NOT NULL)
       OR (operation='UPDATE' AND old_values IS NOT NULL AND new_values IS NOT NULL)
       OR (operation='DELETE' AND old_values IS NOT NULL AND new_values IS NULL))
)"""

INDEX_SQL = """
CREATE INDEX IF NOT EXISTS ix_p07_audit_request
ON grade_audit(request_id)
"""

TRIGGER_NAMES = {
    "p07_grade_insert",
    "p07_grade_update",
    "p07_grade_delete",
    "p07_audit_no_update",
    "p07_audit_no_delete",
}

ACTOR_CHECK = """
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM "user"
        WHERE id = p07_actor_id()
          AND status_id = 1
    )
    THEN RAISE(ABORT, 'active audit actor required')
    END;
"""

OLD_SNAPSHOT = """
p07_snapshot(
    OLD.student_id,
    OLD.teacher_id,
    OLD.course_id,
    OLD.grade
)
"""

NEW_SNAPSHOT = """
p07_snapshot(
    NEW.student_id,
    NEW.teacher_id,
    NEW.course_id,
    NEW.grade
)
"""


def trigger_statements() -> tuple[str, ...]:
    return (
        f"""
        CREATE TRIGGER IF NOT EXISTS p07_grade_insert
        AFTER INSERT ON grade
        BEGIN
            {ACTOR_CHECK}
            INSERT INTO grade_audit (
                actor_id, occurred_at, operation,
                request_id, old_values, new_values
            )
            VALUES (
                p07_actor_id(), p07_now(), 'INSERT',
                p07_request_id(), NULL, {NEW_SNAPSHOT}
            );
        END
        """,

        f"""
        CREATE TRIGGER IF NOT EXISTS p07_grade_update
        AFTER UPDATE ON grade
        WHEN OLD.student_id IS NOT NEW.student_id
          OR OLD.teacher_id IS NOT NEW.teacher_id
          OR OLD.course_id IS NOT NEW.course_id
          OR OLD.grade IS NOT NEW.grade
        BEGIN
            {ACTOR_CHECK}
            INSERT INTO grade_audit (
                actor_id, occurred_at, operation,
                request_id, old_values, new_values
            )
            VALUES (
                p07_actor_id(), p07_now(), 'UPDATE',
                p07_request_id(),
                {OLD_SNAPSHOT}, {NEW_SNAPSHOT}
            );
        END
        """,

        f"""
        CREATE TRIGGER IF NOT EXISTS p07_grade_delete
        AFTER DELETE ON grade
        BEGIN
            {ACTOR_CHECK}
            INSERT INTO grade_audit (
                actor_id, occurred_at, operation,
                request_id, old_values, new_values
            )
            VALUES (
                p07_actor_id(), p07_now(), 'DELETE',
                p07_request_id(), {OLD_SNAPSHOT}, NULL
            );
        END
        """,

        """
        CREATE TRIGGER IF NOT EXISTS p07_audit_no_update
        BEFORE UPDATE ON grade_audit
        BEGIN
            SELECT RAISE(
                ABORT, 'audit history is append only'
            );
        END
        """,

        """
        CREATE TRIGGER IF NOT EXISTS p07_audit_no_delete
        BEFORE DELETE ON grade_audit
        BEGIN
            SELECT RAISE(
                ABORT, 'audit history is append only'
            );
        END
        """,
    )


def normalize_sql(sql: str) -> str:
    sql = re.sub(
        r"\bIF\s+NOT\s+EXISTS\b",
        "",
        sql,
        flags=re.IGNORECASE,
    )
    return " ".join(sql.strip().rstrip(";").split())


def verify_object(connection, name, object_type, expected_sql):
    row = connection.execute(
        """
        SELECT type, sql
        FROM sqlite_master
        WHERE name = ?
        """,
        (name,),
    ).fetchone()

    if row is None:
        raise ValueError(f"Missing schema object: {name}")

    if row[0] != object_type or row[1] is None:
        raise ValueError(f"Conflicting schema object: {name}")

    if normalize_sql(row[1]) != normalize_sql(expected_sql):
        raise ValueError(f"Conflicting schema definition: {name}")


def migrate_database(path: Path = DB_PATH) -> None:
    path = Path(path)

    if not path.is_file():
        raise ValueError("Practice 6 database does not exist")

    with open_database(path) as connection:
        with write_transaction(connection):
            validate_database(connection)

            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }

            required_tables = {
                "status",
                "user",
                "role",
                "user_role",
                "course",
                "grade",
                "course_teacher",
                "course_student",
            }

            if not required_tables.issubset(tables):
                raise ValueError("Incomplete Practice 6 schema")

            indexes = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                )
            }

            required_indexes = {
                "ux_p06_user_one_role",
                "ix_p06_teacher",
                "ix_p06_student",
            }

            if not required_indexes.issubset(indexes):
                raise ValueError("Incomplete Practice 6 indexes")

            connection.execute(TABLE_SQL)

            statements = trigger_statements()

            for statement in statements:
                connection.execute(statement)

            connection.execute(INDEX_SQL)

            verify_object(
                connection,
                "grade_audit",
                "table",
                TABLE_SQL,
            )

            expected_columns = (
                "id",
                "actor_id",
                "occurred_at",
                "operation",
                "request_id",
                "old_values",
                "new_values",
            )

            actual_columns = tuple(
                row[1]
                for row in connection.execute(
                    "PRAGMA table_info(grade_audit)"
                )
            )

            if actual_columns != expected_columns:
                raise ValueError("Invalid grade_audit columns")

            for statement in statements:
                match = re.search(
                    r"CREATE\s+TRIGGER\s+IF\s+NOT\s+EXISTS\s+(\w+)",
                    statement,
                    flags=re.IGNORECASE,
                )

                if match is None:
                    raise ValueError("Invalid trigger definition")

                verify_object(
                    connection,
                    match.group(1),
                    "trigger",
                    statement,
                )

            verify_object(
                connection,
                "ix_p07_audit_request",
                "index",
                INDEX_SQL,
            )

            validate_database(connection)


if __name__ == "__main__":
    migrate_database()
    print("Practical 7 audit migration completed")