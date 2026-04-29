from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.auth.email_service import send_reset_email
from app.auth.service import authenticate_user, create_reset_request, register_user, reset_user_password
from app.database.connection import get_db

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


@router.get("/", response_class=HTMLResponse)
def root(request: Request):
    if not request.cookies.get("user_id"):
        return RedirectResponse(url="/login", status_code=302)

    return templates.TemplateResponse(
        request,
        "home.html",
        {"request": request},
    )


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if request.cookies.get("user_id"):
        return RedirectResponse(url="/", status_code=302)

    return templates.TemplateResponse(
        request,
        "auth/login.html",
        {"request": request, "error": None},
    )


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    login_value: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    user = authenticate_user(db, login_value, password)
    if not user:
        return templates.TemplateResponse(
            request,
            "auth/login.html",
            {
                "request": request,
                "error": "Неверный логин/email или пароль",
            },
        )

    response = RedirectResponse(url="/dashboard", status_code=302)
    response.set_cookie(key="user_id", value=str(user.id), httponly=True)
    response.set_cookie(key="username", value=user.username, httponly=True)
    response.set_cookie(key="role", value=user.role, httponly=True)
    return response


@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse(
        request,
        "auth/register.html",
        {"request": request, "error": None, "success": None},
    )


@router.post("/register", response_class=HTMLResponse)
def register_submit(
    request: Request,
    full_name: str = Form(...),
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    db: Session = Depends(get_db),
):
    if password != confirm_password:
        return templates.TemplateResponse(
            request,
            "auth/register.html",
            {"request": request, "error": "Пароли не совпадают", "success": None},
        )

    ok, message = register_user(
        db=db,
        full_name=full_name,
        username=username,
        email=email,
        password=password,
        role="guest",
    )

    if not ok:
        return templates.TemplateResponse(
            request,
            "auth/register.html",
            {"request": request, "error": message, "success": None},
        )

    return templates.TemplateResponse(
        request,
        "auth/register.html",
        {"request": request, "error": None, "success": message},
    )


@router.get("/forgot-password", response_class=HTMLResponse)
def forgot_password_page(request: Request):
    return templates.TemplateResponse(
        request,
        "auth/forgot_password.html",
        {"request": request, "error": None, "success": None},
    )


@router.post("/forgot-password", response_class=HTMLResponse)
def forgot_password_submit(
    request: Request,
    email: str = Form(...),
    db: Session = Depends(get_db),
):
    base_url = str(request.base_url).rstrip("/")
    ok, message, reset_link = create_reset_request(db, email, base_url)
    if not ok:
        return templates.TemplateResponse(
            request,
            "auth/forgot_password.html",
            {"request": request, "error": message, "success": None},
        )

    send_reset_email(email, reset_link)
    return templates.TemplateResponse(
        request,
        "auth/forgot_password.html",
        {
            "request": request,
            "error": None,
            "success": "Ссылка для сброса пароля сформирована. Проверьте вывод в терминале.",
        },
    )


@router.get("/reset-password", response_class=HTMLResponse)
def reset_password_page(request: Request, token: str = ""):
    return templates.TemplateResponse(
        request,
        "auth/reset_password.html",
        {"request": request, "error": None, "success": None, "token": token},
    )


@router.post("/reset-password", response_class=HTMLResponse)
def reset_password_submit(
    request: Request,
    token: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    db: Session = Depends(get_db),
):
    if new_password != confirm_password:
        return templates.TemplateResponse(
            request,
            "auth/reset_password.html",
            {
                "request": request,
                "error": "Пароли не совпадают",
                "success": None,
                "token": token,
            },
        )

    ok, message = reset_user_password(db, token, new_password)
    if not ok:
        return templates.TemplateResponse(
            request,
            "auth/reset_password.html",
            {
                "request": request,
                "error": message,
                "success": None,
                "token": token,
            },
        )

    return templates.TemplateResponse(
        request,
        "auth/reset_password.html",
        {
            "request": request,
            "error": None,
            "success": message,
            "token": token,
        },
    )


@router.get("/logout")
def logout():
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie("user_id")
    response.delete_cookie("username")
    response.delete_cookie("role")
    return response
