import os

class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "devops-variant-19-secret")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        "postgresql://clouduser:cloudpass@db:5432/cloudsaas",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # Сервис безопасности от DoS (УБИ 140)
    DOS_RATE_LIMIT = int(os.environ.get("DOS_RATE_LIMIT", "30"))
    DOS_WINDOW_SECONDS = int(os.environ.get("DOS_WINDOW_SECONDS", "60"))
    DOS_BLOCK_DURATION = int(os.environ.get("DOS_BLOCK_DURATION", "60"))
    DOS_MAX_BODY_BYTES = int(os.environ.get("DOS_MAX_BODY_BYTES", "4096"))
    DOS_WHITELIST_LOCAL = os.environ.get("DOS_WHITELIST_LOCAL", "true").lower() == "true"
    DOS_DEV_MODE = os.environ.get("DOS_DEV_MODE", "true").lower() == "true"
