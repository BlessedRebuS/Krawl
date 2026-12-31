#!/usr/bin/env python3

"""
Generative AI module for dynamic honeypot page generation.
Supports the OpenRouter, TrustedRouter and OpenAI APIs for generating HTML responses.
Caches generated pages in the database to avoid redundant API calls.
"""

import base64
import logging
import os
import re
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

import aiohttp

logger = logging.getLogger("krawl")

# Used when ai.model is unset: the built-in default is an OpenRouter ":free" model.
TRUSTEDROUTER_DEFAULT_MODEL = "deepseek/deepseek-v4-flash"

# Cache robots.txt disallowed paths
_robots_disallowed_cache: list[str] | None = None

# Shared aiohttp session to avoid creating a new connection pool per request
_aiohttp_session: aiohttp.ClientSession | None = None


def normalize_path(path: str) -> str:
    # Normalize a path to avoid duplicates
    if not path:
        return "/"

    while "//" in path:
        path = path.replace("//", "/")

    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")

    return path


async def _get_aiohttp_session() -> aiohttp.ClientSession:
    """Get or create a shared aiohttp ClientSession for API calls."""
    global _aiohttp_session
    if _aiohttp_session is None or _aiohttp_session.closed:
        _aiohttp_session = aiohttp.ClientSession()
    return _aiohttp_session


async def close_aiohttp_session() -> None:
    """Close the shared aiohttp session. Call on app shutdown."""
    global _aiohttp_session
    if _aiohttp_session is not None and not _aiohttp_session.closed:
        await _aiohttp_session.close()
        _aiohttp_session = None


class StoredPage(NamedTuple):
    """A page from the generated_pages table."""

    content: str
    allow_scripts: bool
    custom_js: str


class GeneratedReply(NamedTuple):
    """What generate_html_for_path answers with."""

    content: str
    content_type: str
    status_code: int
    was_cached: bool  # served from the database rather than freshly generated
    allow_scripts: bool = False
    custom_js: str = ""


def import_deception_pages_from_directory() -> int:
    """Import HTML pages from src/templates/deception directory into the database.

    Files are mapped to paths by replacing double underscores with slashes:
    - admin__panel__login.html → /admin/panel/login
    - test__blabla.html → /test/blabla
    - wordpress__wp__admin__users.html → /wordpress/wp/admin/users

    Only imports if deception.import_pages is enabled in config.
    Skips files that already exist in the database (lightweight check).

    Returns:
        Number of pages successfully imported
    """
    from config import get_config

    config = get_config()

    # Check if import is enabled
    if not config.deception_import_pages:
        return 0

    deception_dir = Path(__file__).parent / "templates" / "deception"

    if not deception_dir.exists():
        return 0

    imported_count = 0

    try:
        # Find all HTML files directly in the directory (not recursive - flat structure only)
        html_files = sorted(f for f in deception_dir.iterdir() if f.is_file())
        total_files = len(html_files)
        logger.debug(f"Found {total_files} HTML files in deception folder")

        for html_file in html_files:
            try:
                # Get filename - strip .html extension but keep others
                if html_file.suffix.lower() == ".html":
                    filename = html_file.stem  # e.g., "admin__panel__login"
                else:
                    filename = html_file.name  # e.g., "config.php"

                # Convert double underscores to slashes for URL path
                # admin__panel__login → admin/panel/login
                url_path = "/" + filename.replace("__", "/")

                # Normalize path to avoid duplicates
                url_path = normalize_path(url_path)

                if not url_path or url_path == "/":
                    logger.debug(
                        f"Could not generate valid URL path for {html_file.name}, skipping"
                    )
                    continue

                # Read the HTML file
                try:
                    with open(html_file, encoding="utf-8") as f:
                        html_content = f.read()
                except UnicodeDecodeError:
                    # Try with different encoding
                    try:
                        with open(html_file, encoding="latin-1") as f:
                            html_content = f.read()
                    except Exception as err:
                        logger.debug(f"Could not read {html_file}: {err}")
                        continue

                # Skip if path already exists in database (don't override)
                if has_generated_page_in_db(url_path):
                    logger.debug(
                        f"Skipping {html_file.name} — path {url_path} already in DB"
                    )
                    continue

                if save_generated_page_to_db(
                    url_path, html_content, allow_scripts=True
                ):
                    imported_count += 1
                    logger.debug(f"Imported deception page: {url_path}")

            except Exception as err:
                logger.debug(f"Error processing deception page {html_file}: {err}")

        logger.info(f"Imported {imported_count}/{total_files} deception pages")
        return imported_count

    except Exception as err:
        logger.error(f"Unexpected error during deception page import: {err}")
        return 0


def is_ai_enabled() -> bool:
    """Check if AI generation is enabled in config."""
    from config import get_config

    return get_config().ai_enabled


def _api_key_env_var() -> str:
    """Env var with the API key, so a key never goes to the other router."""
    if get_provider() == "trustedrouter":
        return "TRUSTEDROUTER_API_KEY"
    return "OPENROUTER_API_KEY"


def get_api_key() -> str | None:
    """API key from the provider's env var, falling back to config."""
    from config import get_config

    return os.getenv(_api_key_env_var()) or get_config().ai_api_key


def get_model() -> str:
    """Model from the provider's env var, falling back to config."""
    from config import Config, get_config

    model = get_config().ai_model
    if get_provider() == "trustedrouter":
        if not model or model == Config.ai_model:
            model = TRUSTEDROUTER_DEFAULT_MODEL
        return os.getenv("TRUSTEDROUTER_MODEL") or model
    return os.getenv("OPENROUTER_MODEL") or model


def get_provider() -> str:
    """AI provider ('openrouter', 'trustedrouter' or 'openai'), validated."""
    from config import get_config

    provider = get_config().ai_provider.lower()
    if provider not in ("openrouter", "trustedrouter", "openai"):
        logger.warning(f"Invalid provider '{provider}', defaulting to openrouter")
        return "openrouter"
    return provider


def can_generate_today() -> bool:
    """Check if we can still generate more pages today based on daily limit."""
    from config import get_config
    from dependencies import get_db

    max_requests = get_config().ai_max_daily_requests
    if max_requests <= 0:  # No limit if set to 0 or negative
        return True

    db = get_db()

    # Count generated pages created today
    generated_today = db.generated_pages.count_created_today()

    if generated_today >= max_requests:
        logger.warning(
            f"Daily AI generation limit reached: {generated_today}/{max_requests} pages already generated today"
        )
        return False

    return True


def load_robots_disallowed() -> list[str]:
    """Disallowed paths from the bundled robots.txt page (trailing slash removed)."""
    global _robots_disallowed_cache

    if _robots_disallowed_cache is None:
        from detection import get_response_catalog

        _robots_disallowed_cache = list(get_response_catalog().robots_disallows)
    return _robots_disallowed_cache


def has_generated_page_in_db(path: str) -> bool:
    """Check if a generated page exists in the database without loading content.

    Args:
        path: Request path

    Returns:
        True if a cached page exists for this path
    """
    path = normalize_path(path)
    try:
        from database import DatabaseManager
        from models import GeneratedPage

        db = DatabaseManager()
        session = db.session
        try:
            exists = (
                session.query(GeneratedPage.path)
                .filter(GeneratedPage.path == path)
                .first()
                is not None
            )
            return exists
        finally:
            db.close_session()
    except Exception as err:
        logger.warning(f"Failed to check generated page in DB for {path}: {err}")
        return False


def get_generated_page_from_db(path: str) -> StoredPage | None:
    """Retrieve a cached generated page from database.

    Args:
        path: Request path

    Returns:
        The page (content decoded from base64), or None if missing or empty
    """
    path = normalize_path(path)
    try:
        from database import DatabaseManager
        from models import GeneratedPage

        db = DatabaseManager()
        session = db.session

        try:
            page = (
                session.query(GeneratedPage).filter(GeneratedPage.path == path).first()
            )

            if page:
                # Update last_accessed and increment access count
                page.last_accessed = datetime.now()
                page.access_count = (page.access_count or 0) + 1
                session.commit()

                # Decode base64 HTML content
                html_content = base64.b64decode(page.html_content_b64).decode("utf-8")
                logger.debug(
                    f"Retrieved generated page from DB for path: {path} (accesses: {page.access_count})"
                )
                if html_content:
                    return StoredPage(
                        html_content, bool(page.allow_scripts), page.custom_js or ""
                    )

            return None
        finally:
            db.close_session()
    except Exception as err:
        logger.warning(f"Failed to retrieve generated page from DB for {path}: {err}")
        return None


def save_generated_page_to_db(
    path: str, html_content: str, allow_scripts: bool = False
) -> bool:
    """Save a generated page to database with base64 encoding.

    Args:
        path: Request path
        html_content: HTML content to store
        allow_scripts: Let the page's own scripts run; never for AI output

    Returns:
        True if saved successfully, False otherwise
    """
    path = normalize_path(path)
    try:
        from database import DatabaseManager
        from models import GeneratedPage

        db = DatabaseManager()
        session = db.session

        try:
            # Encode HTML content to base64
            html_b64 = base64.b64encode(html_content.encode("utf-8")).decode("utf-8")

            # Check if path already exists (upsert)
            existing_page = (
                session.query(GeneratedPage).filter(GeneratedPage.path == path).first()
            )

            if existing_page:
                # Update existing entry
                existing_page.html_content_b64 = html_b64
                existing_page.allow_scripts = allow_scripts
                existing_page.last_accessed = datetime.now()
                logger.debug(f"Updated generated page in DB for path: {path}")
            else:
                # Create new entry
                new_page = GeneratedPage(
                    path=path,
                    html_content_b64=html_b64,
                    created_at=datetime.now(),
                    last_accessed=datetime.now(),
                    access_count=0,
                    allow_scripts=allow_scripts,
                )
                session.add(new_page)
                logger.debug(f"Saved new generated page to DB for path: {path}")

            session.commit()
            return True
        finally:
            db.close_session()
    except Exception as err:
        logger.error(f"Failed to save generated page to DB for {path}: {err}")
        return False


async def call_openrouter(
    api_key: str,
    model: str,
    prompt: str,
    timeout: int = 30,
    reasoning_enabled: bool = False,
) -> str:
    """Call OpenRouter API asynchronously and return the response.

    Args:
        api_key: OpenRouter API key
        model: Model name to use
        prompt: Prompt to send to the API
        timeout: Request timeout in seconds
        reasoning_enabled: Enable reasoning for OpenRouter models

    Returns:
        Response content from the API

    Raises:
        RuntimeError: If API call fails
    """
    return await _call_api(
        url="https://openrouter.ai/api/v1/chat/completions",
        api_key=api_key,
        model=model,
        prompt=prompt,
        timeout=timeout,
        provider="OpenRouter",
        reasoning_enabled=reasoning_enabled,
    )


async def call_trustedrouter(
    api_key: str,
    model: str,
    prompt: str,
    timeout: int = 30,
    reasoning_enabled: bool = False,
) -> str:
    """Call TrustedRouter API asynchronously and return the response.

    Args:
        api_key: TrustedRouter API key
        model: Model name to use
        prompt: Prompt to send to the API
        timeout: Request timeout in seconds
        reasoning_enabled: Enable reasoning for models that support it

    Returns:
        Response content from the API

    Raises:
        RuntimeError: If API call fails
    """
    return await _call_api(
        url="https://api.trustedrouter.com/v1/chat/completions",
        api_key=api_key,
        model=model,
        prompt=prompt,
        timeout=timeout,
        provider="TrustedRouter",
        reasoning_enabled=reasoning_enabled,
    )


async def call_openai(
    api_key: str,
    openai_base_url: str,
    model: str,
    prompt: str,
    timeout: int = 30,
) -> str:
    """Call OpenAI API asynchronously and return the response.

    Args:
        api_key: OpenAI API key
        openai_base_url: Base URL for OpenAI API (e.g., "https://api.openai.com/v1")
        model: Model name to use (e.g., "gpt-4", "gpt-3.5-turbo")
        prompt: Prompt to send to the API
        timeout: Request timeout in seconds

    Returns:
        Response content from the API

    Raises:
        RuntimeError: If API call fails
    """
    return await _call_api(
        url=f"{openai_base_url}/chat/completions",
        api_key=api_key,
        model=model,
        prompt=prompt,
        timeout=timeout,
        provider="OpenAI",
    )


async def _call_api(
    url: str,
    api_key: str,
    model: str,
    prompt: str,
    timeout: int,
    provider: str,
    reasoning_enabled: bool = False,
) -> str:
    """Generic API call handler for OpenRouter, TrustedRouter and OpenAI.

    Args:
        url: API endpoint URL
        api_key: API key
        model: Model name
        prompt: Prompt text
        timeout: Request timeout
        provider: Provider name for logging
        reasoning_enabled: Enable reasoning (not for OpenAI)

    Returns:
        Response content

    Raises:
        RuntimeError: If API call fails
    """
    payload = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": "You are a realistic honeypot server that generates plausible but fake HTML pages. Generate only HTML content, no markdown or explanation.",
            },
            {"role": "user", "content": prompt},
        ],
    }

    # Add reasoning for OpenRouter and TrustedRouter only
    if reasoning_enabled and provider.lower() in ("openrouter", "trustedrouter"):
        payload["reasoning"] = {"enabled": True}

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    site_url = os.getenv("OPENROUTER_SITE_URL") or os.getenv("OPENAI_SITE_URL")
    app_name = (
        os.getenv("OPENROUTER_APP_NAME")
        or os.getenv("OPENAI_APP_NAME")
        or "Krawl Honeypot"
    )
    if provider == "TrustedRouter":
        # The settings above belong to the other providers.
        site_url, app_name = None, "Krawl Honeypot"
    if site_url:
        headers["HTTP-Referer"] = site_url
    if app_name:
        headers["X-Title"] = app_name

    timeout_obj = aiohttp.ClientTimeout(total=timeout)

    try:
        session = await _get_aiohttp_session()
        async with session.post(
            url,
            json=payload,
            headers=headers,
            timeout=timeout_obj,
        ) as response:
            if response.status != 200:
                error_body = await response.text()
                raise RuntimeError(f"{provider} HTTP {response.status}: {error_body}")
            body = await response.json()
    except aiohttp.ClientError as err:
        raise RuntimeError(f"{provider} network error: {err}") from err
    except TimeoutError as err:
        raise RuntimeError(f"{provider} request timeout: {err}") from err
    except Exception as err:
        raise RuntimeError(f"{provider} request failed: {err}") from err

    try:
        return body["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as err:
        raise RuntimeError(f"{provider} unexpected response: {body}") from err


# What a request for this path should come back as. Derived from the
# extension rather than sniffed from the body, so a cached response is served
# with the same type as the generation that produced it.
_CONTENT_TYPES = {
    "json": "application/json",
    "map": "application/json",
    "xml": "application/xml",
    "rss": "application/xml",
    "js": "application/javascript",
    "css": "text/css",
    "csv": "text/csv",
    "txt": "text/plain",
    "log": "text/plain",
    "md": "text/plain",
    "ini": "text/plain",
    "conf": "text/plain",
    "cfg": "text/plain",
    "yml": "text/plain",
    "yaml": "text/plain",
    "env": "text/plain",
    "sql": "text/plain",
    "sh": "text/plain",
    "py": "text/plain",
    "php": "text/plain",
    "bak": "text/plain",
    "pem": "text/plain",
    "key": "text/plain",
}


def content_type_for_path(path: str) -> str:
    """The Content-Type a real server would answer this path with.

    A scanner asking for /app.js.map and getting text/html back has learned it
    is not talking to a real server, which is the one thing a honeypot cannot
    afford. Dotfiles with no extension (.env, .npmrc) are text too.
    """
    name = path.rsplit("/", 1)[-1].lower()
    if "." not in name:
        return "text/html"
    ext = name.rsplit(".", 1)[-1]
    if not ext and name.startswith("."):
        # e.g. "/.env" splits to ext "env" already; this covers a bare dot.
        return "text/plain"
    return _CONTENT_TYPES.get(ext, "text/html")


async def generate_html_for_path(path: str, query: str = "") -> GeneratedReply:
    """Generate HTML response for a given path using AI asynchronously.

    Checks the database cache first. If found, returns cached page regardless of AI enabled status.
    If not found and AI is enabled, calls AI to generate and stores the result.
    If not found and AI is disabled, raises RuntimeError to trigger fallback.

    Args:
        path: Request path (e.g., "/some/page")
        query: Query string (e.g., "param=value")

    Returns:
        A GeneratedReply
    """
    path = normalize_path(path)
    # ALWAYS check database cache first - serve cached pages even if AI is disabled
    # Case variants (/.ENV vs /.env) reuse the existing page instead of
    # generating a second, contradictory one.
    cached = get_generated_page_from_db(path) or (
        path != path.lower() and get_generated_page_from_db(path.lower())
    )
    if cached:
        logger.debug(
            f"[DB CACHE HIT] Retrieved cached AI-generated page for path: {path}"
        )
        return GeneratedReply(
            cached.content,
            content_type_for_path(path),
            200,
            True,
            cached.allow_scripts,
            cached.custom_js,
        )

    # No cached page - check if we can generate new ones
    if not is_ai_enabled():
        logger.debug(f"AI generation is disabled and no cached page for {path}")
        raise RuntimeError("AI generation is disabled and no cached page found")

    # Check daily generation limit
    if not can_generate_today():
        logger.warning(
            f"Daily AI generation limit reached, falling back to default honeypot behavior for path: {path}"
        )
        raise RuntimeError("Daily AI generation limit reached")

    api_key = get_api_key()
    if not api_key:
        logger.warning(
            f"AI API key not set in config or {_api_key_env_var()} env var, AI generation disabled"
        )
        return GeneratedReply(
            "<html><body><h1>404 Not Found</h1></body></html>",
            "text/html",
            404,
            False,
        )

    from config import get_config

    config = get_config()
    model = get_model()
    provider = get_provider()
    openai_base_url = config.ai_openai_base_url

    # Build prompt for AI. The prompt lives only in config.yaml, so an empty
    # one means the key is missing — fall back to the static honeypot rather
    # than paying for a request that asks the model nothing.
    if not config.ai_prompt.strip():
        logger.error(
            "ai.prompt is empty in config.yaml; skipping AI generation for "
            f"{path}. Set ai.prompt to enable generated pages."
        )
        raise RuntimeError("ai.prompt is not configured")

    query_part = f"?{query}" if query else ""
    template = config.ai_prompt
    # A prompt without {path} (e.g. an old Helm override) would ask the model
    # for a page without saying which, so every path got the same generic one.
    if "{path}" not in template:
        template += "\n\nPath: {path}{query_part}"
    try:
        prompt = template.format(path=path, query_part=query_part)
    except (KeyError, IndexError) as err:
        # Only {path} and {query_part} exist; any other brace in the configured
        # prompt lands here instead of taking the request down.
        logger.error(
            f"ai.prompt has an unknown placeholder {err}; only 'path' and "
            "'query_part' are substituted. Escape literal braces by doubling them."
        )
        raise RuntimeError("ai.prompt has an invalid placeholder") from err
    reasoning_enabled = config.ai_reasoning_enabled
    timeout = config.ai_timeout

    try:
        logger.info(
            f"[AI GENERATION] Generating response for path: {path} with {provider} (timeout: {timeout}s)"
        )
        logger.debug(f"Using model: {model}")
        logger.debug(f"Using prompt: {prompt[:100]}...")
        logger.debug(f"Using openai_base_url: {openai_base_url}")

        if provider == "openai":
            html_content = await call_openai(
                api_key=api_key,
                openai_base_url=openai_base_url,
                model=model,
                prompt=prompt,
                timeout=timeout,
            )
        elif provider == "trustedrouter":
            html_content = await call_trustedrouter(
                api_key=api_key,
                model=model,
                prompt=prompt,
                timeout=timeout,
                reasoning_enabled=reasoning_enabled,
            )
        else:  # openrouter
            html_content = await call_openrouter(
                api_key=api_key,
                model=model,
                prompt=prompt,
                timeout=timeout,
                reasoning_enabled=reasoning_enabled,
            )

        # Strip markdown code blocks if present (common LLM behavior)
        html_content = html_content.strip()
        if html_content.startswith("```"):
            # Remove opening code block (e.g., ```html or ```)
            lines = html_content.split("\n")
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            html_content = "\n".join(lines).strip()

        logger.debug(f"Cleaned HTML response (first 200 chars): {html_content[:200]}")

        # Wrap only what is meant to be a page. This used to wrap everything,
        # which silently defeated the prompt's instruction to return raw file
        # contents: a correct JSON sourcemap came back as HTML.
        content_type = content_type_for_path(path)
        if content_type == "text/html" and not html_content.startswith("<"):
            logger.warning(
                f"AI response not HTML-formatted for path {path}, wrapping content"
            )
            html_content = f"<html><body>{html_content}</body></html>"

        logger.debug(f"Final HTML length: {len(html_content)}")

        # Save generated page to database cache
        if save_generated_page_to_db(path, html_content):
            logger.debug(f"[DB CACHE SAVE] Saved generated page for path: {path}")

        return GeneratedReply(html_content, content_type, 200, False)

    except RuntimeError as err:
        logger.error(f"AI generation failed for path {path}: {err}")
        raise
    except Exception as err:
        logger.error(f"Unexpected error in AI generation for path {path}: {err}")
        raise RuntimeError(f"AI generation failed: {err}") from err


def should_use_ai_for_path(path: str) -> bool:
    """Determine if AI generation should be used for a path.

    This returns True if:
    - AI is enabled AND path meets criteria (not root, not dashboard, not in robots.txt, etc.)
    - OR there's a cached AI-generated page for this path (even if AI is currently disabled)

    Args:
        path: Request path

    Returns:
        True if path should try to use AI (for generation or cached retrieval)
    """
    path = normalize_path(path)
    # Check if there's a cached page even if AI is disabled (lightweight check, no content load)
    if has_generated_page_in_db(path) or has_generated_page_in_db(path.lower()):
        logger.debug(f"Found cached AI page for {path}, will serve it")
        return True

    if not is_ai_enabled():
        return False

    # Exclude root path
    if path == "/" or path == "":
        return False

    # Exclude dashboard paths
    try:
        from config import get_config

        config = get_config()
        dashboard_path = "/" + config.dashboard_secret_path.lstrip("/")
        if path.startswith(dashboard_path):
            return False
    except Exception as err:
        # If config fails, continue with other checks
        logger.debug(f"Dashboard-path check skipped (config unavailable): {err}")

    # Exclude randomly generated links from homepage
    if _is_random_link(path):
        return False

    # Scanners request nonsense paths to detect catch-all servers; generating
    # a page for them wastes a request and confirms the catch-all.
    if _is_scanner_probe(path):
        return False

    # Load robots.txt disallowed paths
    robots_disallowed_paths = load_robots_disallowed()

    # Check if path exactly matches a robots.txt disallowed path
    # Only exclude exact matches, not sub-paths (e.g., /wp-admin is excluded,
    # but /wp-admin/test.php queries AI since the hit is not precise)
    bare = path.rstrip("/") or "/"
    for disallowed in robots_disallowed_paths:
        if bare == disallowed:
            return False

    return True


_PROBE_KEYWORDS = re.compile(
    r"canary|non_?existent|should-?404|404-probe|nmaplowercheck|rw-probe"
    r"|debug-trigger|nexkit-missing|^/zz-",
    re.IGNORECASE,
)
# Single segment, 16+ lowercase alphanumerics mixing letters and digits,
# e.g. /96om2ovp4yvcykxos7y0. Real slugs have separators or dictionary words.
_RANDOM_SLUG = re.compile(r"^/(?=[a-z0-9]*[0-9])(?=[a-z0-9]*[a-z])[a-z0-9]{16,}$")
# Mixed-case token as a fake repo dir or admin child, e.g. /0blQnPgX/.git/config
# or /admin/OsFDKjoK. Real names here are lowercase words.
_RANDOM_TOKEN = re.compile(
    r"^/((?=[A-Za-z0-9]*[A-Z])(?=[A-Za-z0-9]*[a-z])[A-Za-z0-9]{4,16}/\.git/config"
    r"|(admin|administrator|cgi-bin)/(?=[A-Za-z0-9]*[A-Z])[A-Za-z0-9]{6,16})$"
)


def _is_scanner_probe(path: str) -> bool:
    """Check if path is a scanner's catch-all probe (random slug or canary)."""
    return bool(
        _RANDOM_SLUG.match(path)
        or _RANDOM_TOKEN.match(path)
        or _PROBE_KEYWORDS.search(path)
    )


def _is_random_link(path: str) -> bool:
    """Check if path is a randomly generated link from the homepage.

    Random links are single-segment paths with characters from char_space
    and length within the configured range.

    Args:
        path: Request path

    Returns:
        True if path matches random link pattern
    """
    from config import get_config

    config = get_config()
    char_space = config.char_space
    min_len, max_len = config.links_length_range

    # Remove leading slash
    link_name = path.lstrip("/")

    # Check if it's a single segment (no slashes)
    if "/" in link_name or not link_name:
        return False

    # Check length is within range
    if not (min_len <= len(link_name) <= max_len):
        return False

    # Check all characters are in char_space
    if all(c in char_space for c in link_name):
        return True

    return False


def _is_trap_link(path: str) -> bool:
    """Krawl homepage link (generative_ai._is_random_link) that also looks random:
    a digit, or an uppercase letter after the first character. The extra rule
    keeps /login, /admin, /Jenkinsfile literal; a few all-lowercase links slip
    through and simply stay interesting."""
    segment = path.lstrip("/")
    return _is_random_link(path) and (
        any(c.isdigit() for c in segment) or any(c.isupper() for c in segment[1:])
    )


def is_uninteresting_request(
    path: str,
    method: str,
    is_suspicious: bool,
    is_honeypot_trigger: bool,
    attack_types: list | None,
    file_payloads: list | None,
    request_assets: list | None,
) -> bool:
    """A random-path crawler GET with no evidence, safe to prune early."""
    if method != "GET" or is_suspicious or is_honeypot_trigger:
        return False
    if attack_types or file_payloads or request_assets or not _is_trap_link(path):
        return False
    disallows = [d.rstrip("/") for d in load_robots_disallowed() if d.rstrip("/")]
    return not any(path.rstrip("/").startswith(d) for d in disallows)
