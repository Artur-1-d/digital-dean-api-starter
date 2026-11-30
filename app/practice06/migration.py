"""Atomic and additive migration for Practice 06."""

from pathlib import Path

from app.db.connection import (
    DB_PATH,
    open_database,
    write_transaction,
)
from app.db.schema import ROLE_ROWS, STATUS_ROWS


STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS course_teacher (
        course_id INTEGER NOT NULL,
        teacher_id INTEGER NOT NULL,
        PRIMARY KEY (course_id, teacher_id),
        FOREIGN KEY (course_id)
            REFERENCES course(id) ON DELETE CASCADE,
        FOREIGN KEY (teacher_id)
            REFERENCES "user"(id) ON DELETE RESTRICT
    )""",

    """CREATE TABLE IF NOT EXISTS course_student (
        course_id INTEGER NOT NULL,
        student_id INTEGER NOT NULL,
        PRIMARY KEY (course_id, student_id),
        FOREIGN KEY (course_id)
            REFERENCES course(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id)
            REFERENCES "user"(id) ON DELETE RESTRICT
    )""",

    """CREATE UNIQUE INDEX IF NOT EXISTS
        ux_p06_user_one_role ON user_role(user_id)""",

    """CREATE INDEX IF NOT EXISTS
        ix_p06_teacher ON course_teacher(teacher_id)""",

    """CREATE INDEX IF NOT EXISTS
        ix_p06_student ON course_student(student_id)""",
)


REQUIRED_TABLES = {
    "status",
    "user",
    "role",
    "user_role",
    "course",
    "grade",
}


def validate_database(connection) -> None:
    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = ?",
            ("table",),
        )
    }

    if not REQUIRED_TABLES.issubset(tables):
        raise ValueError("Practice 5 database is not initialized")

    statuses = tuple(
        tuple(row)
        for row in connection.execute(
            "SELECT id, name FROM status ORDER BY id"
        )
    )

    roles = tuple(
        tuple(row)
        for row in connection.execute(
            "SELECT id, name FROM role ORDER BY id"
        )
    )

    if statuses != STATUS_ROWS:
        raise ValueError("Invalid status lookup")

    if roles != ROLE_ROWS:
        raise ValueError("Invalid role lookup")

    if connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchone() is not None:
        raise ValueError("Foreign key violations detected")

    duplicate = connection.execute(
        """
        SELECT user_id
        FROM user_role
        GROUP BY user_id
        HAVING COUNT(*) > 1
        LIMIT 1
        """
    ).fetchone()

    if duplicate is not None:
        raise ValueError("Multiple roles detected")


def migrate_database(path: Path = DB_PATH) -> None:
    """Apply the migration without losing existing records."""

    path = Path(path)

    if not path.is_file():
        raise ValueError("Practice 5 database does not exist")

    with open_database(path) as connection:
        with write_transaction(connection):

            validate_database(connection)

            for statement in STATEMENTS:
                connection.execute(statement)

            validate_database(connection)


if __name__ == "__main__":
    migrate_database()
    print("Practical 6 migration completed")