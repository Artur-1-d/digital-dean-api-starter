"""Trusted local provisioning for Practice 06."""

import argparse
from getpass import getpass
from pathlib import Path

from app.db.connection import (
    DB_PATH,
    open_database,
    write_transaction,
)
from app.schemas.user_account import UserCreate, UserPublic
from app.security.passwords import make_password_record
from .models import Role


def get_role_id(con, role: Role) -> int:
    role = Role(role)

    row = con.execute(
        "SELECT id FROM role WHERE name = ?",
        (role.value,),
    ).fetchone()

    if row is None:
        raise ValueError("Unknown role")

    return row["id"]


def create_local_account(
    path: Path,
    data: UserCreate,
    role: Role,
) -> UserPublic:

    if data.status_id != 1:
        raise ValueError("Local account must be active")

    role = Role(role)

    record, salt = make_password_record(
        data.password.get_secret_value()
    )

    with open_database(path) as con:
        with write_transaction(con):

            role_id = get_role_id(con, role)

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

            user_id = cursor.lastrowid

            con.execute(
                """
                INSERT INTO user_role (user_id, role_id)
                VALUES (?, ?)
                """,
                (user_id, role_id),
            )

            return UserPublic(
                id=user_id,
                name=data.name,
                email=str(data.email),
                login=data.login,
                status_id=data.status_id,
            )


def assign_local_role(
    path: Path,
    user_id: int,
    role: Role,
) -> None:

    if type(user_id) is not int or user_id <= 0:
        raise ValueError("Invalid user id")

    role = Role(role)

    with open_database(path) as con:
        with write_transaction(con):

            user = con.execute(
                'SELECT id FROM "user" WHERE id = ?',
                (user_id,),
            ).fetchone()

            if user is None:
                raise ValueError("User not found")

            role_id = get_role_id(con, role)

            con.execute(
                """
                INSERT INTO user_role (user_id, role_id)
                VALUES (?, ?)
                ON CONFLICT(user_id)
                DO UPDATE SET role_id = excluded.role_id
                """,
                (user_id, role_id),
            )


def main():
    parser = argparse.ArgumentParser(
        description="LOCAL synthetic-account provisioning"
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    create = commands.add_parser("create")
    create.add_argument("--login", required=True)
    create.add_argument("--name", required=True)
    create.add_argument("--email", required=True)
    create.add_argument(
        "--role",
        required=True,
        choices=[r.value for r in Role],
    )

    assign = commands.add_parser("assign-role")
    assign.add_argument(
        "--user-id",
        type=int,
        required=True,
    )
    assign.add_argument(
        "--role",
        required=True,
        choices=[r.value for r in Role],
    )

    args = parser.parse_args()

    if args.command == "create":
        password = getpass("Synthetic account password: ")

        if password != getpass("Repeat password: "):
            parser.error("password confirmation mismatch")

        data = UserCreate(
            name=args.name,
            email=args.email,
            login=args.login,
            password=password,
            status_id=1,
        )

        result = create_local_account(
            DB_PATH,
            data,
            Role(args.role),
        )

        print(f"Created synthetic account id={result.id}")

    else:
        if args.user_id <= 0:
            parser.error("user id must be positive")

        assign_local_role(
            DB_PATH,
            args.user_id,
            Role(args.role),
        )

        print("Local role assignment completed")


if __name__ == "__main__":
    main()