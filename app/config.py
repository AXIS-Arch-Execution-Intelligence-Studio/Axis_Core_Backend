"""All settings come from environment variables (see .env.example)."""
import os
from functools import lru_cache
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parents[1] / ".env"


def load_env_file(path: Path = ENV_FILE) -> None:
    """Copy KEY=VALUE lines from .env into os.environ. Real environment variables win; AXIS_NO_DOTENV=1 skips it (tests)."""
    if os.environ.get("AXIS_NO_DOTENV") or not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        val = val.split("  #")[0].strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        os.environ.setdefault(key.strip(), val)


load_env_file()


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


class Settings:
    def __init__(self) -> None:
        self.supabase_url = _env("SUPABASE_URL").rstrip("/")
        self.supabase_secret_key = _env("SUPABASE_SECRET_KEY")
        self.supabase_anon_key = _env("SUPABASE_ANON_KEY")
        self.database_url = _env("DATABASE_URL")
        self.cors_origins = [o.strip() for o in _env("CORS_ORIGINS", "http://localhost:5173").split(",") if o.strip()]
        self.public_base_url = _env("PUBLIC_BASE_URL", "http://localhost:8000").rstrip("/")
        self.token_vault_key = _env("TOKEN_VAULT_KEY")
        self.gemini_api_key = _env("GEMINI_API_KEY")
        self.gemini_model = _env("GEMINI_MODEL", "gemini-2.5-flash")
        self.gemini_base_url = _env("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com")
        self.embedder = _env("EMBEDDER", "fastembed")
        # RAG back-end: document upload, parsing, extraction and embeddings run there; Core only forwards the file.
        self.rag_url = _env("RAG_URL", "http://localhost:8100").rstrip("/")
        self.rag_service_token = _env("RAG_SERVICE_TOKEN")      # the RAG service's SERVICE_TOKEN
        self.rag_timeout_s = float(_env("RAG_TIMEOUT_S", "30"))
        self.slack_client_id = _env("SLACK_CLIENT_ID")
        self.slack_client_secret = _env("SLACK_CLIENT_SECRET")
        self.slack_scopes = _env("SLACK_USER_SCOPES", "channels:read,groups:read,channels:history,groups:history,users:read")
        self.github_scopes = _env("GITHUB_SCOPES", "repo")
        self.slack_authorize_url = _env("SLACK_AUTHORIZE_URL", "https://slack.com/oauth/v2/authorize")
        self.slack_token_url = _env("SLACK_TOKEN_URL", "https://slack.com/api/oauth.v2.access")
        self.slack_revoke_url = _env("SLACK_REVOKE_URL", "https://slack.com/api/auth.revoke")
        self.github_authorize_url = _env("GITHUB_AUTHORIZE_URL", "https://github.com/login/oauth/authorize")
        self.github_token_url = _env("GITHUB_TOKEN_URL", "https://github.com/login/oauth/access_token")
        self.github_api_url = _env("GITHUB_API_URL", "https://api.github.com")
        self.github_client_id = _env("GITHUB_CLIENT_ID")
        self.github_client_secret = _env("GITHUB_CLIENT_SECRET")
        # limits that mirror the mock API / report
        self.max_upload_bytes = 50 * 1024 * 1024
        self.max_active_keys = 10
        self.dup_threshold = 0.92        # >= : same rule, skip
        self.related_threshold = 0.60    # 0.60-0.92 : ask the LLM "does the new one replace the old one?"
        self.check_timeout_s = 3.5       # the linter must answer fast (report: 5 s for 95% of checks)

    @property
    def slack_redirect(self) -> str:
        return f"{self.public_base_url}/oauth/callback/slack"

    @property
    def github_redirect(self) -> str:
        return f"{self.public_base_url}/oauth/callback/github"


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings() -> None:  # used by tests
    get_settings.cache_clear()
