"""Transactional business logic for Practice 06."""

import sqlite3
from pathlib import Path
from contextlib import contextmanager

from app.db.connection import open_database, write_transaction
from app.practice07.context import CURRENT, audit_for_actor
from app.practice07.hooks import emit_domain
from app.practice07.database import open_audited_database
from app.schemas.user_account import UserCreate, UserPublic
from app.security.passwords import make_password_record, verify_password

from .models import (
    Role, Principal, Me, CourseInput, CoursePublic,
    GradeCreate, GradeChange, GradePublic, EnrollmentPublic,
)

from .policy import (
    Action, role_allows, AuthenticationRequired,
    Forbidden, NotFound, Conflict,
)


USER_FIELDS = "id, name, email, login, status_id"
GRADE_FIELDS = "student_id, teacher_id, course_id, grade"


class DeanService:
    def __init__(self, database_path: Path):
        self.database_path = Path(database_path)

    @contextmanager
    def _transaction(self, write=False, actor_id=None):
        if actor_id is not None and CURRENT.get() is not None:
            connection = open_audited_database(
                self.database_path, audit_for_actor(actor_id)
            )
        else:
            connection = open_database(self.database_path)
        with connection as con:
            if write:
                with write_transaction(con):
                    yield con
            else:
                con.execute("BEGIN")
                try:
                    yield con
                    con.execute("COMMIT")
                except BaseException:
                    if con.in_transaction:
                        con.execute("ROLLBACK")
                    raise

    def _role(self, con, user_id):
        rows = con.execute(
            """
            SELECT r.name
            FROM user_role ur
            JOIN role r ON r.id = ur.role_id
            WHERE ur.user_id = ?
            """,
            (user_id,),
        ).fetchall()

        if len(rows) != 1:
            raise Forbidden()

        try:
            return Role(rows[0]["name"])
        except ValueError:
            raise Forbidden() from None

    def _principal(self, con, user_id):
        row = con.execute(
            'SELECT status_id FROM "user" WHERE id = ?',
            (user_id,),
        ).fetchone()

        if row is None or row["status_id"] != 1:
            raise AuthenticationRequired()

        return Principal(
            id=user_id,
            role=self._role(con, user_id),
        )

    def _authorize(self, con, actor_id, action):
        actor = self._principal(con, actor_id)

        if not role_allows(actor.role, action):
            raise Forbidden()

        return actor

    def authenticate(self, login, password):
        with self._transaction() as con:
            row = con.execute(
                """
                SELECT id, password, salt, status_id
                FROM "user"
                WHERE login = ?
                """,
                (login,),
            ).fetchone()

            if row is None:
                raise AuthenticationRequired()

            valid = verify_password(
                password,
                row["password"],
                row["salt"],
            )

            if not valid or row["status_id"] != 1:
                raise AuthenticationRequired()

            return row["id"]

    def principal(self, user_id):
        with self._transaction() as con:
            return self._principal(con, user_id)

    def me(self, actor_id):
        with self._transaction() as con:
            actor = self._principal(con, actor_id)

            row = con.execute(
                'SELECT login FROM "user" WHERE id = ?',
                (actor_id,),
            ).fetchone()

            return Me(
                id=actor_id,
                login=row["login"],
                role=actor.role,
                status_id=1,
            )

    def _user(self, con, user_id):
        row = con.execute(
            f'SELECT {USER_FIELDS} FROM "user" WHERE id = ?',
            (user_id,),
        ).fetchone()

        if row is None:
            raise NotFound()

        return UserPublic(**dict(row))

    def list_users(self, actor_id, limit, offset):
        with self._transaction() as con:
            self._authorize(con, actor_id, Action.USER_READ)

            rows = con.execute(
                f'SELECT {USER_FIELDS} FROM "user" '
                'ORDER BY id LIMIT ? OFFSET ?',
                (limit, offset),
            ).fetchall()

            return [UserPublic(**dict(row)) for row in rows]

    def get_user(self, actor_id, user_id):
        with self._transaction() as con:
            self._authorize(con, actor_id, Action.USER_READ)
            return self._user(con, user_id)

    def create_user(self, actor_id, data):
        with self._transaction() as con:
            self._authorize(con, actor_id, Action.USER_CREATE)

        record, salt = make_password_record(
            data.password.get_secret_value()
        )

        try:
            with self._transaction(write=True) as con:
                self._authorize(con, actor_id, Action.USER_CREATE)

                cursor = con.execute(
                    """
                    INSERT INTO "user"
                    (name, email, login, password, salt, status_id)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        data.name,
                        str(data.email),
                        data.login,
                        record,
                        salt,
                        data.status_id,
                    ),
                )

                return self._user(con, cursor.lastrowid)

        except sqlite3.IntegrityError as exc:
            if exc.sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_UNIQUE:
                raise Conflict() from None
            raise

    def set_status(self, actor_id, user_id, status_id):
        with self._transaction(write=True) as con:
            self._authorize(con, actor_id, Action.USER_STATUS)
            self._user(con, user_id)

            if type(status_id) is not int or status_id not in (0, 1, 2):
                raise Conflict()

            con.execute(
                'UPDATE "user" SET status_id = ? '
                'WHERE id = ? AND status_id != ?',
                (status_id, user_id, status_id),
            )

            return self._user(con, user_id)

    def _course(self, con, course_id):
        row = con.execute(
            "SELECT id, name FROM course WHERE id = ?",
            (course_id,),
        ).fetchone()

        if row is None:
            raise NotFound()

        return CoursePublic(**dict(row))

    def _assigned(self, con, course_id, teacher_id):
        return con.execute(
            """
            SELECT 1 FROM course_teacher
            WHERE course_id = ? AND teacher_id = ?
            """,
            (course_id, teacher_id),
        ).fetchone() is not None

    def _enrolled(self, con, course_id, student_id):
        return con.execute(
            """
            SELECT 1 FROM course_student
            WHERE course_id = ? AND student_id = ?
            """,
            (course_id, student_id),
        ).fetchone() is not None

    def _visible_course(self, con, actor, course_id):
        course = self._course(con, course_id)

        if actor.role == Role.MANAGER:
            return course

        if actor.role == Role.TEACHER:
            if self._assigned(con, course_id, actor.id):
                return course

        if actor.role == Role.STUDENT:
            if self._enrolled(con, course_id, actor.id):
                return course

        raise NotFound()

    def list_courses(self, actor_id, limit, offset):
        with self._transaction() as con:
            actor = self._authorize(
                con, actor_id, Action.COURSE_READ
            )

            if actor.role == Role.MANAGER:
                rows = con.execute(
                    """
                    SELECT id, name FROM course
                    ORDER BY id LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()

            elif actor.role == Role.TEACHER:
                rows = con.execute(
                    """
                    SELECT c.id, c.name
                    FROM course c
                    JOIN course_teacher ct ON ct.course_id = c.id
                    WHERE ct.teacher_id = ?
                    ORDER BY c.id LIMIT ? OFFSET ?
                    """,
                    (actor_id, limit, offset),
                ).fetchall()

            else:
                rows = con.execute(
                    """
                    SELECT c.id, c.name
                    FROM course c
                    JOIN course_student cs ON cs.course_id = c.id
                    WHERE cs.student_id = ?
                    ORDER BY c.id LIMIT ? OFFSET ?
                    """,
                    (actor_id, limit, offset),
                ).fetchall()

            return [CoursePublic(**dict(row)) for row in rows]

    def get_course(self, actor_id, course_id):
        with self._transaction() as con:
            actor = self._authorize(
                con, actor_id, Action.COURSE_READ
            )
            return self._visible_course(con, actor, course_id)

    def create_course(self, actor_id, data):
        with self._transaction(write=True) as con:
            self._authorize(con, actor_id, Action.COURSE_WRITE)

            cursor = con.execute(
                "INSERT INTO course(name) VALUES (?)",
                (data.name,),
            )

            return self._course(con, cursor.lastrowid)

    def update_course(self, actor_id, course_id, data):
        with self._transaction(write=True) as con:
            self._authorize(con, actor_id, Action.COURSE_WRITE)
            self._course(con, course_id)

            con.execute(
                "UPDATE course SET name = ? WHERE id = ?",
                (data.name, course_id),
            )

            return self._course(con, course_id)

    def delete_course(self, actor_id, course_id):
        with self._transaction(write=True) as con:
            self._authorize(con, actor_id, Action.COURSE_WRITE)
            self._course(con, course_id)

            row = con.execute(
                "SELECT 1 FROM grade WHERE course_id = ? LIMIT 1",
                (course_id,),
            ).fetchone()

            if row is not None:
                raise Conflict()

            con.execute(
                "DELETE FROM course_teacher WHERE course_id = ?",
                (course_id,),
            )

            con.execute(
                "DELETE FROM course_student WHERE course_id = ?",
                (course_id,),
            )

            con.execute(
                "DELETE FROM course WHERE id = ?",
                (course_id,),
            )

    def _target_role(self, con, user_id, expected):
        self._user(con, user_id)

        try:
            role = self._role(con, user_id)
        except Forbidden:
            raise Conflict() from None

        if role != expected:
            raise Conflict()

    def assign_teacher(self, actor_id, course_id, user_id):
        with self._transaction(write=True) as con:
            self._authorize(con, actor_id, Action.TEACHER_ASSIGN)
            self._course(con, course_id)
            self._target_role(con, user_id, Role.TEACHER)

            con.execute(
                """
                INSERT INTO course_teacher(course_id, teacher_id)
                VALUES (?, ?)
                ON CONFLICT(course_id, teacher_id) DO NOTHING
                """,
                (course_id, user_id),
            )

            return EnrollmentPublic(
                course_id=course_id,
                user_id=user_id,
                role="teacher",
            )

    def remove_teacher(self, actor_id, course_id, user_id):
        with self._transaction(write=True) as con:
            self._authorize(con, actor_id, Action.TEACHER_ASSIGN)
            self._course(con, course_id)

            con.execute(
                """
                DELETE FROM course_teacher
                WHERE course_id = ? AND teacher_id = ?
                """,
                (course_id, user_id),
            )

    def enroll_student(self, actor_id, course_id, user_id):
        with self._transaction(write=True) as con:
            actor = self._authorize(
                con, actor_id, Action.STUDENT_ENROLL
            )

            self._visible_course(con, actor, course_id)
            self._target_role(con, user_id, Role.STUDENT)

            con.execute(
                """
                INSERT INTO course_student(course_id, student_id)
                VALUES (?, ?)
                ON CONFLICT(course_id, student_id) DO NOTHING
                """,
                (course_id, user_id),
            )

            return EnrollmentPublic(
                course_id=course_id,
                user_id=user_id,
                role="student",
            )

    def withdraw_student(self, actor_id, course_id, user_id):
        with self._transaction(write=True) as con:
            self._authorize(
                con, actor_id, Action.STUDENT_WITHDRAW
            )

            self._course(con, course_id)

            con.execute(
                """
                DELETE FROM course_student
                WHERE course_id = ? AND student_id = ?
                """,
                (course_id, user_id),
            )

    def list_grades(self, actor_id, course_id, limit, offset):
        with self._transaction() as con:
            actor = self._authorize(
                con, actor_id, Action.GRADE_READ
            )

            self._visible_course(con, actor, course_id)

            if actor.role == Role.MANAGER:
                rows = con.execute(
                    f"""
                    SELECT {GRADE_FIELDS} FROM grade
                    WHERE course_id = ?
                    ORDER BY student_id LIMIT ? OFFSET ?
                    """,
                    (course_id, limit, offset),
                ).fetchall()

            else:
                rows = con.execute(
                    f"""
                    SELECT {GRADE_FIELDS} FROM grade
                    WHERE course_id = ? AND teacher_id = ?
                    ORDER BY student_id LIMIT ? OFFSET ?
                    """,
                    (course_id, actor_id, limit, offset),
                ).fetchall()

            return [GradePublic(**dict(row)) for row in rows]

    def create_grade(self, actor_id, course_id, data):
        with self._transaction(write=True, actor_id=actor_id) as con:
            actor = self._authorize(
                con, actor_id, Action.GRADE_WRITE
            )

            self._visible_course(con, actor, course_id)
            self._target_role(con, data.student_id, Role.STUDENT)

            if not self._enrolled(con, course_id, data.student_id):
                raise Conflict()

            existing = con.execute(
                """
                SELECT 1 FROM grade
                WHERE course_id = ? AND student_id = ?
                """,
                (course_id, data.student_id),
            ).fetchone()

            if existing is not None:
                raise Conflict()

            con.execute(
                """
                INSERT INTO grade
                (student_id, teacher_id, course_id, grade)
                VALUES (?, ?, ?, ?)
                """,
                (data.student_id, actor_id, course_id, data.grade),
            )

            result = GradePublic(
                student_id=data.student_id,
                teacher_id=actor_id,
                course_id=course_id,
                grade=data.grade,
            )
        if CURRENT.get() is not None:
            emit_domain("grade.created", "success", action="grade.create", course_id=course_id, student_id=data.student_id, committed=True)
        return result

    def update_grade(self, actor_id, course_id, student_id, data):
        with self._transaction(write=True, actor_id=actor_id) as con:
            actor = self._authorize(
                con, actor_id, Action.GRADE_WRITE
            )

            self._visible_course(con, actor, course_id)

            row = con.execute(
                """
                SELECT grade FROM grade
                WHERE course_id = ?
                  AND student_id = ?
                  AND teacher_id = ?
                """,
                (course_id, student_id, actor_id),
            ).fetchone()

            if row is None:
                raise NotFound()

            self._target_role(con, student_id, Role.STUDENT)

            if not self._enrolled(con, course_id, student_id):
                raise Conflict()

            changed = row["grade"] != data.grade
            con.execute(
                """
                UPDATE grade SET grade = ?
                WHERE course_id = ?
                  AND student_id = ?
                  AND teacher_id = ?
                """,
                (data.grade, course_id, student_id, actor_id),
            )

            result = GradePublic(
                student_id=student_id,
                teacher_id=actor_id,
                course_id=course_id,
                grade=data.grade,
            )
        if CURRENT.get() is not None:
            emit_domain("grade.updated" if changed else "grade.unchanged", "success" if changed else "unchanged", action="grade.update", course_id=course_id, student_id=student_id, committed=True)
        return result

    def own_grades(self, actor_id, limit, offset):
        with self._transaction() as con:
            self._authorize(con, actor_id, Action.OWN_GRADES)

            rows = con.execute(
                f"""
                SELECT {GRADE_FIELDS} FROM grade
                WHERE student_id = ?
                ORDER BY course_id LIMIT ? OFFSET ?
                """,
                (actor_id, limit, offset),
            ).fetchall()

            return [GradePublic(**dict(row)) for row in rows]
