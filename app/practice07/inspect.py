"""Read-only inspection of transactional grade audit history."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from app.db.connection import DB_PATH
from .events import canonical_request_id


def read_history(
    path: Path,
    *,
    request_id: str | None = None,
    limit: int = 100,
) -> list[dict]:

    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("limit must be an integer from 1 to 100")

    if request_id is not None:
        if not isinstance(request_id, str):
            raise ValueError("Invalid request id")

        if not canonical_request_id(request_id):
            raise ValueError("Invalid request id")

    path = Path(path).resolve()

    if not path.is_file():
        raise FileNotFoundError("Audit database not found")

    uri = path.as_uri() + "?mode=ro"

    query = """
        SELECT
            id,
            actor_id,
            occurred_at,
            operation,
            request_id,
            old_values,
            new_values
        FROM grade_audit
    """

    if request_id is None:
        query += " ORDER BY id LIMIT ?"
        parameters = (limit,)
    else:
        query += " WHERE request_id = ? ORDER BY id LIMIT ?"
        parameters = (request_id, limit)

    result = []

    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.row_factory = sqlite3.Row

        for row in connection.execute(query, parameters):
            item = dict(row)

            for field in ("old_values", "new_values"):
                if item[field] is not None:
                    item[field] = json.loads(item[field])

                    if not isinstance(item[field], dict):
                        raise ValueError("Invalid audit snapshot")

            result.append(item)

    return result


def main():
    parser = argparse.ArgumentParser(
        description="Read-only grade audit inspection"
    )

    parser.add_argument(
        "--db",
        type=Path,
        default=DB_PATH,
    )

    parser.add_argument("--request-id", default=None)
    parser.add_argument("--limit", type=int, default=100)

    args = parser.parse_args()

    try:
        history = read_history(
            args.db,
            request_id=args.request_id,
            limit=args.limit,
        )
    except (sqlite3.Error, OSError, ValueError, TypeError):
        parser.exit(1, "Audit inspection failed\n")

    print(json.dumps(
        history,
        ensure_ascii=False,
        indent=2,
    ))


if __name__ == "__main__":
    main()