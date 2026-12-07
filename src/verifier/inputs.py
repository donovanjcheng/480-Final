"""Read configuration CSVs without silently accepting missing or shifted cells."""

import csv


def records(path, required):
    with path.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream, strict=True)
        headers = reader.fieldnames or []
        missing = set(required) - set(headers)
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(sorted(missing))}")
        if len(set(headers)) != len(headers):
            raise ValueError(f"{path}: duplicate column names")
        for row in reader:
            if None in row or any(not (row[key] or "").strip() for key in required):
                raise ValueError(f"{path}:{reader.line_num}: missing or extra field")
            yield row
