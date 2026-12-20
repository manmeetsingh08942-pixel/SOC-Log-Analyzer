
from pathlib import Path
from tempfile import NamedTemporaryFile

from fastapi import (
    FastAPI,
    UploadFile,
    File,
    HTTPException,
    Header,
    Depends
)
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from src.log_reader import read_log_file
from src.analyzers.log_analyzer import analyze_logs
from src.core import auth


app = FastAPI(
    title="SOC Log Analyzer",
    description="A security operations log analysis platform",
    version="1.1.0"
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# Authentication request models

class AuthRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=12, max_length=128)


# Authentication helper

def get_current_user(
    authorization: str | None = Header(default=None)
):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    token = authorization[7:].strip()

    user = auth.get_user_from_token(token)

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    return user


# Home

@app.get("/")
def home():
    return {
        "message": "SOC Log Analyzer is running!",
        "status": "online",
        "version": "1.1.0"
    }


# Health

@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "SOC Log Analyzer"
    }


# Register

@app.post("/api/auth/register")
def register(data: AuthRequest):
    try:
        user = auth.register_user(
            data.username,
            data.password
        )

    except ValueError as error:
        message = str(error)

        raise HTTPException(
            status_code=409 if "already registered" in message else 400,
            detail=message
        )

    session = auth.create_session(user["id"])

    return {
        "message": "Account created successfully.",
        "user": user,
        **session
    }


# Login

@app.post("/api/auth/login")
def login(data: AuthRequest):
    user = auth.authenticate_user(
        data.username,
        data.password
    )

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password."
        )

    session = auth.create_session(user["id"])

    return {
        "message": "Login successful.",
        "user": user,
        **session
    }


# Current user

@app.get("/api/auth/me")
def current_user(user=Depends(get_current_user)):
    return {
        "user": user
    }


# Logout

@app.post("/api/auth/logout")
def logout(
    authorization: str | None = Header(default=None),
    user=Depends(get_current_user)
):
    token = authorization[7:].strip()

    auth.revoke_session(token)

    return {
        "message": "Logout successful."
    }


# Protected Log Analysis

@app.post("/api/analyze")
async def analyze_log_file(
    file: UploadFile = File(...),
    user=Depends(get_current_user)
):
    if not file.filename or Path(file.filename).suffix.lower() != ".log":
        raise HTTPException(
            status_code=400,
            detail="Only .log files are supported."
        )

    content = await file.read(10 * 1024 * 1024 + 1)

    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(
            status_code=413,
            detail="File exceeds the 10 MB limit."
        )

    if not content:
        raise HTTPException(
            status_code=400,
            detail="Uploaded log file is empty."
        )

    temp_path = None

    try:
        with NamedTemporaryFile(
            mode="wb",
            suffix=".log",
            delete=False
        ) as temp_file:
            temp_file.write(content)
            temp_path = Path(temp_file.name)

        logs = read_log_file(temp_path)
        results = analyze_logs(logs)

        return {
            "filename": Path(file.filename).name,
            "analysis": results
        }

    except (OSError, ValueError) as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    finally:
        await file.close()

        if temp_path and temp_path.exists():
            temp_path.unlink()
