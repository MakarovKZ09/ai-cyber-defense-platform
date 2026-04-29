import os
from datetime import datetime

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.database.crud import create_log
from app.services.csv_importer import import_csv_to_traffic_events
from app.services.auto_processor import process_all_new_events
from app.utils.roles import require_role, safe_user_id

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")

UPLOAD_DIR = "data/imported_csv"
os.makedirs(UPLOAD_DIR, exist_ok=True)


def get_uploaded_files():
    files = []

    if not os.path.exists(UPLOAD_DIR):
        return files

    for name in os.listdir(UPLOAD_DIR):
        path = os.path.join(UPLOAD_DIR, name)

        if os.path.isfile(path):
            stat = os.stat(path)
            files.append(
                {
                    "name": name,
                    "size": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime),
                }
            )

    files.sort(key=lambda x: x["modified"], reverse=True)
    return files


@router.get("/import", response_class=HTMLResponse)
def import_page(request: Request):
    redirect = require_role(request, ["admin", "analyst", "guest"])
    if redirect:
        return redirect

    return templates.TemplateResponse(
        request,
        "data/import_data.html",
        {
            "request": request,
            "error": None,
            "success": None,
            "files": get_uploaded_files(),
            "role": request.cookies.get("role"),
        },
    )


@router.post("/import", response_class=HTMLResponse)
async def import_csv(
    request: Request,
    file: UploadFile = File(...),
    delete_after_import: str = Form("false"),
    db: Session = Depends(get_db),
):
    redirect = require_role(request, ["admin", "analyst", "guest"])
    if redirect:
        return redirect

    role = request.cookies.get("role")
    user_id = safe_user_id(request)

    if not file.filename or not file.filename.lower().endswith(".csv"):
        return templates.TemplateResponse(
            request,
            "data/import_data.html",
            {
                "request": request,
                "error": "Разрешены только CSV-файлы",
                "success": None,
                "files": get_uploaded_files(),
                "role": role,
            },
        )

    safe_filename = os.path.basename(file.filename)
    save_path = os.path.join(UPLOAD_DIR, safe_filename)

    try:
        content = await file.read()

        if not content:
            raise ValueError("Файл пустой")

        with open(save_path, "wb") as buffer:
            buffer.write(content)

        imported_count, message = import_csv_to_traffic_events(
            db=db,
            file_path=save_path,
            user_id=user_id,
        )

        processed_count = process_all_new_events(db, user_id=user_id)

        create_log(
            db=db,
            action="CSV_IMPORT_AUTO_ANALYSIS",
            details=f"Автоматически проанализировано событий после импорта: {processed_count}",
            user_id=user_id,
        )

        if delete_after_import == "true" and os.path.exists(save_path):
            os.remove(save_path)

            create_log(
                db=db,
                action="CSV_AUTO_DELETE",
                details=f"Файл автоматически удален после импорта: {safe_filename}",
                user_id=user_id,
            )

        return templates.TemplateResponse(
            request,
            "data/import_data.html",
            {
                "request": request,
                "error": None,
                "success": f"{message}. Проанализировано событий: {processed_count}",
                "files": get_uploaded_files(),
                "role": role,
            },
        )

    except Exception as e:
        create_log(
            db=db,
            action="CSV_IMPORT_ERROR",
            details=f"Ошибка импорта файла {safe_filename}: {str(e)}",
            user_id=user_id,
        )

        return templates.TemplateResponse(
            request,
            "data/import_data.html",
            {
                "request": request,
                "error": f"Ошибка импорта: {str(e)}",
                "success": None,
                "files": get_uploaded_files(),
                "role": role,
            },
        )


@router.post("/files/delete/{filename}")
def delete_uploaded_file(
    filename: str,
    request: Request,
    db: Session = Depends(get_db),
):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    user_id = safe_user_id(request)

    safe_name = os.path.basename(filename)
    file_path = os.path.join(UPLOAD_DIR, safe_name)

    if os.path.exists(file_path) and os.path.isfile(file_path):
        os.remove(file_path)

        create_log(
            db=db,
            action="CSV_MANUAL_DELETE",
            details=f"Администратор удалил файл: {safe_name}",
            user_id=user_id,
        )

    return RedirectResponse(url="/import", status_code=302)


@router.post("/files/delete-all")
def delete_all_uploaded_files(
    request: Request,
    db: Session = Depends(get_db),
):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    user_id = safe_user_id(request)
    deleted_count = 0

    if os.path.exists(UPLOAD_DIR):
        for name in os.listdir(UPLOAD_DIR):
            path = os.path.join(UPLOAD_DIR, name)

            if os.path.isfile(path):
                os.remove(path)
                deleted_count += 1

    create_log(
        db=db,
        action="CSV_DELETE_ALL",
        details=f"Администратор удалил все CSV-файлы | количество: {deleted_count}",
        user_id=user_id,
    )

    return RedirectResponse(url="/import", status_code=302)
