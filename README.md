# SecureOps

A defensive IT asset and vulnerability management MVP built with FastAPI and SQL Server.

## Included
- JWT login and registration
- Password hashing
- Role field (analyst by default; role assignment is not exposed at registration)
- Asset CRUD
- Vulnerability CRUD
- Audit event records for core actions
- SQL Server via Docker Compose
- Interactive OpenAPI documentation

> This is a development starter, not a production-hardened security product. Before production, add migrations, rate limiting, refresh-token rotation, stronger authorization policies, backups, monitoring, HTTPS, secrets management, and security testing.

## Requirements
- Windows 11
- Python 3.11+
- Docker Desktop with WSL2
- Microsoft ODBC Driver 18 for SQL Server installed on Windows

## Setup (PowerShell)
1. Copy `.env.example` to `.env` and set unique strong values for `MSSQL_SA_PASSWORD` and `SECRET_KEY`.
2. Create and activate a virtual environment from the project root:
   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that terminal, then activate again.
3. Install backend packages:
   ```powershell
   cd backend
   python -m pip install -r requirements.txt
   ```
4. Start SQL Server from the project root in another terminal:
   ```powershell
   docker compose up -d
   docker ps
   ```
5. Create the database once SQL Server is ready. In a SQL client connected as `sa`, run:
   ```sql
   IF DB_ID('SecureOps') IS NULL CREATE DATABASE SecureOps;
   ```
6. Start the API from `backend`:
   ```powershell
   uvicorn app.main:app --reload
   ```
7. Open http://127.0.0.1:8000/docs

## First use
- Register at `POST /api/v1/auth/register`.
- Log in at `POST /api/v1/auth/login` using form fields `username` and `password`.
- Click **Authorize** in Swagger and enter the returned token as `Bearer <token>`.
- Create assets, then vulnerabilities linked to those assets.

## Notes
- The API creates tables automatically at startup for this learning MVP. Use Alembic migrations before real deployment.
- The `.env` file is ignored by Git. Never commit real credentials.
- Database port is bound to localhost only.
