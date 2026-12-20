# SOC Log Analyzer

A Python-based Security Operations Center (SOC) log analysis platform with a React dashboard, user authentication, and security event analysis.

## Overview

SOC Log Analyzer is a cybersecurity project designed to help analyze log files and identify potentially suspicious security activity through a web-based dashboard.

## Features

- User registration and login
- Password hashing
- Session-based authentication with expiration
- Protected log analysis API
- `.log` file upload
- Security event analysis
- React-based dashboard
- Backend API built with FastAPI

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Frontend | React, Vite |
| Authentication | Python scrypt, SQLite |
| Testing | Pytest |
| Styling | CSS |

## Project Structure

```text
SOC-Log-Analyzer/
├── client/
│   └── src/
│       ├── App.jsx
│       ├── Auth.jsx
│       └── App.css
├── src/
│   ├── analyzers/
│   ├── core/
│   ├── main.py
│   └── log_reader.py
├── tests/
├── requirements.txt
└── .gitignore
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/manmeetsingh08942-pixel/SOC-Log-Analyzer.git
cd SOC-Log-Analyzer
```

### 2. Setup Python environment

```powershell
python -m venv .venv
& ".\.venv\Scripts\python.exe" -m pip install -r requirements.txt
```

### 3. Start the backend

```powershell
& ".\.venv\Scripts\python.exe" -m uvicorn src.main:app --reload
```

Backend: http://127.0.0.1:8000

API documentation: http://127.0.0.1:8000/docs

### 4. Start the frontend

Open another terminal:

```powershell
cd client
npm.cmd install
npm.cmd run dev
```

Frontend: http://localhost:5173

## Run Tests

From the project root:

```powershell
& ".\.venv\Scripts\python.exe" -m pytest -v
```

## Project Status

Active development. Authentication and the initial dashboard integration are implemented. Further testing and improvements are ongoing.

## Security Notice

This project is intended for educational and authorized defensive cybersecurity use. It is not yet presented as a production-ready security platform.

## Author

**Manmeet Singh**

GitHub: [@manmeetsingh08942-pixel](https://github.com/manmeetsingh08942-pixel)

---

If you find this project useful, feel free to explore the repository.