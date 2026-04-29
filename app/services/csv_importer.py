import csv
import json
from pathlib import Path

from sqlalchemy.orm import Session

from app.database.crud import create_log, create_traffic_event


def import_csv_to_traffic_events(
    db: Session,
    file_path: str,
    user_id: int | None = None,
) -> tuple[int, str]:
    path = Path(file_path)

    if not path.exists():
        return 0, "Файл не найден"

    imported_count = 0

    with path.open("r", encoding="utf-8-sig", newline="") as csvfile:
        reader = csv.DictReader(csvfile)

        if not reader.fieldnames:
            return 0, "CSV-файл пустой или не содержит заголовков"

        for row in reader:
            source_name = (
                row.get("source_name")
                or row.get("src_ip")
                or row.get("source")
                or row.get("ip")
                or "csv_import"
            )

            action_type = (
                row.get("action_type")
                or row.get("label")
                or row.get("Label")
                or row.get("class")
                or row.get("Class")
                or "csv_event"
            )

            destination = (
                row.get("destination")
                or row.get("dst_ip")
                or row.get("target")
                or ""
            )

            create_traffic_event(
                db=db,
                source_type="local",
                source_name=str(source_name),
                action_type=str(action_type),
                destination=str(destination),
                raw_payload=json.dumps(row, ensure_ascii=False),
                status="new",
                user_id=user_id,
            )

            imported_count += 1

    create_log(
        db=db,
        action="CSV_IMPORT",
        details=f"Импортировано {imported_count} строк из файла {path.name}",
        user_id=user_id,
    )

    return imported_count, f"Импортировано {imported_count} событий"
