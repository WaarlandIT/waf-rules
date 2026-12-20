#!/usr/bin/env python3
"""Environment configuration for the WAF rule agent.

Every value comes from the environment (or a mapping, for tests). Validation
happens at load time so a bad setting is a refusal at start, not a half-finished
run (P13). Secrets never reach repr (P17).

Variables (see .env.example):
  NVD_API_KEY            optional; without one NVD throttles hard
  LLM_URL                base URL of an OpenAI-compatible endpoint (required for a real run)
  LLM_MODEL              model name (required with LLM_URL)
  LLM_API_KEY            optional
  LLM_TIMEOUT            seconds, default 120
  REPO_PATH              work tree of the rules repo, default .
  REPO_URL               clone URL, default empty (use REPO_PATH as-is)
  REPO_TOKEN             https token, never in the URL
  REPO_COMMIT_NAME       default rule-agent
  REPO_COMMIT_EMAIL      default rule-agent@example.com
  INTERVAL_HOURS         default 6
  WINDOW_HOURS           default 6
  MAX_RULES              default 25
  VALIDATE_WITH_MODSEC   "1" -> run the modsec-nginx syntax check if docker is around
  MODSEC_IMAGE           default owasp/modsecurity-crs:nginx
  DOCKER                 binary name, default docker
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

DEFAULT_INTERVAL_HOURS = 6.0
DEFAULT_WINDOW_HOURS = 6.0
DEFAULT_MAX_RULES = 25
DEFAULT_LLM_TIMEOUT = 120.0
DEFAULT_COMMIT_NAME = "rule-agent"
DEFAULT_COMMIT_EMAIL = "rule-agent@example.com"
DEFAULT_MODSEC_IMAGE = "owasp/modsecurity-crs:nginx"


class ConfigError(RuntimeError):
    """The environment cannot produce a usable configuration. Always fatal."""


@dataclass
class Config:
    nvd_api_key: str = field(default="", repr=False)
    llm_url: str = ""
    llm_model: str = ""
    llm_api_key: str = field(default="", repr=False)
    llm_timeout: float = DEFAULT_LLM_TIMEOUT
    repo_path: str = "."
    repo_url: str = ""
    repo_token: str = field(default="", repr=False)
    repo_commit_name: str = DEFAULT_COMMIT_NAME
    repo_commit_email: str = DEFAULT_COMMIT_EMAIL
    interval_hours: float = DEFAULT_INTERVAL_HOURS
    window_hours: float = DEFAULT_WINDOW_HOURS
    max_rules: int = DEFAULT_MAX_RULES
    validate_with_modsec: bool = False
    modsec_image: str = DEFAULT_MODSEC_IMAGE
    docker: str = "docker"

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_url and self.llm_model)


def _float(env: dict[str, str], key: str, default: float) -> float:
    raw = env.get(key, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{key}: value {raw!r} is not a number")
    if value <= 0:
        raise ConfigError(f"{key}: value {raw!r} must be a positive number")
    return value


def _int(env: dict[str, str], key: str, default: int) -> int:
    raw = env.get(key, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{key}: value {raw!r} is not a whole number")
    if value <= 0:
        raise ConfigError(f"{key}: value {raw!r} must be a positive whole number")
    return value


def _bool(env: dict[str, str], key: str) -> bool:
    raw = env.get(key, "").strip().lower()
    if raw in ("", "0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    raise ConfigError(f"{key}: value {raw!r} is not a boolean (use 1 or 0)")


def load(env: dict[str, str] | None = None) -> Config:
    """Build a Config from *env* (defaults to os.environ). Raises ConfigError."""
    if env is None:
        env = dict(os.environ)
    cfg = Config(
        nvd_api_key=env.get("NVD_API_KEY", "").strip(),
        llm_url=env.get("LLM_URL", "").strip(),
        llm_model=env.get("LLM_MODEL", "").strip(),
        llm_api_key=env.get("LLM_API_KEY", "").strip(),
        llm_timeout=_float(env, "LLM_TIMEOUT", DEFAULT_LLM_TIMEOUT),
        repo_path=env.get("REPO_PATH", ".").strip() or ".",
        repo_url=env.get("REPO_URL", "").strip(),
        repo_token=env.get("REPO_TOKEN", "").strip(),
        repo_commit_name=env.get("REPO_COMMIT_NAME", DEFAULT_COMMIT_NAME).strip() or DEFAULT_COMMIT_NAME,
        repo_commit_email=env.get("REPO_COMMIT_EMAIL", DEFAULT_COMMIT_EMAIL).strip() or DEFAULT_COMMIT_EMAIL,
        interval_hours=_float(env, "INTERVAL_HOURS", DEFAULT_INTERVAL_HOURS),
        window_hours=_float(env, "WINDOW_HOURS", DEFAULT_WINDOW_HOURS),
        max_rules=_int(env, "MAX_RULES", DEFAULT_MAX_RULES),
        validate_with_modsec=_bool(env, "VALIDATE_WITH_MODSEC"),
        modsec_image=env.get("MODSEC_IMAGE", DEFAULT_MODSEC_IMAGE).strip() or DEFAULT_MODSEC_IMAGE,
        docker=env.get("DOCKER", "docker").strip() or "docker",
    )
    if cfg.llm_url and not cfg.llm_model:
        raise ConfigError("LLM_URL is set but LLM_MODEL is empty: name the model the endpoint serves")
    if cfg.repo_url and "://" in cfg.repo_url and "@" in cfg.repo_url.split("://", 1)[1].split("/", 1)[0]:
        raise ConfigError("REPO_URL contains credentials; put the token in REPO_TOKEN instead")
    return cfg
