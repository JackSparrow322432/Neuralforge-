"""Internet access for the security assistant, behind a five-stage check.

1. Outgoing query  – secrets and personal data never leave the machine.
2. Network         – http(s) on standard ports only; every hop (including
                     redirects) must resolve to public IP addresses (SSRF);
                     size, time and content-type limits.
3. Content         – HTML reduced to text, scripts dropped, prompt-injection
                     phrases removed; the result is fenced as untrusted data.
4. Sources         – domain credibility and cross-checking across
                     independent domains.
5. Answer          – citations must point at fetched sources and numbers in
                     the answer must appear in them.

Search: DuckDuckGo HTML endpoint (no key). Weather: Open-Meteo (no key).
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qs, quote, urljoin, urlparse

import httpx

from src.security.scanners.secrets import redact_all

USER_AGENT = "NeuralForge-SecurityAI/1.0 (+local assistant)"
MAX_BYTES = 1_500_000
MAX_REDIRECTS = 3
TIMEOUT = httpx.Timeout(12.0, connect=5.0)
ALLOWED_PORTS = {None, 80, 443}
ALLOWED_TYPES = ("text/html", "text/plain", "application/json", "application/xhtml")
MAX_TEXT_PER_SOURCE = 4_000
BLOCKED_DOMAINS = {"localhost"}

# ---------------------------------------------------------------- stage 1
_IIN = re.compile(r"(?<!\d)\d{6}\s?\d{6}(?!\d)")  # Kazakhstan IIN, also with a space
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_PHONE = re.compile(r"(?<!\w)\+?\d[\d\s()-]{8,}\d")
_CODEISH = re.compile(r"[{};=<>]{2,}|```")


def sanitize_query(query: str) -> tuple[str, list[str]]:
    """Return the query with sensitive parts removed, and what was removed."""
    removed: list[str] = []
    q = redact_all(query)
    if q != query:
        removed.append("секрет")
    for rx, label in ((_IIN, "ИИН"), (_EMAIL, "email"), (_PHONE, "телефон")):
        if rx.search(q):
            removed.append(label)
            q = rx.sub(" ", q)
    if _CODEISH.search(q):
        removed.append("код")
        q = re.sub(r"```.*?(```|$)", " ", q, flags=re.S)
        q = re.sub(r"[{};=<>]+", " ", q)
    q = re.sub(r"\s+", " ", q).strip()[:200]
    return q, removed


# ---------------------------------------------------------------- stage 2
class BlockedURL(Exception):
    pass


def _resolve_public(host: str) -> list[str]:
    if host.lower().rstrip(".") in BLOCKED_DOMAINS or host.lower().endswith(".local"):
        raise BlockedURL(f"запрещённый хост {host}")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        raise BlockedURL(f"не удалось разрешить {host}") from e
    ips = sorted({str(i[4][0]) for i in infos})
    for ip in ips:
        addr = ipaddress.ip_address(ip.split("%")[0])
        if not addr.is_global:
            raise BlockedURL(f"{host} указывает на внутренний адрес {ip}")
    return ips


async def check_url(url: str) -> None:
    p = urlparse(url)
    if p.scheme not in {"http", "https"}:
        raise BlockedURL(f"схема {p.scheme or '—'} запрещена")
    if p.username or p.password:
        raise BlockedURL("логин/пароль в URL запрещены")
    if p.port not in ALLOWED_PORTS:
        raise BlockedURL(f"порт {p.port} запрещён")
    if not p.hostname:
        raise BlockedURL("нет хоста")
    try:  # literal IPs must be public too
        if not ipaddress.ip_address(p.hostname).is_global:
            raise BlockedURL(f"внутренний адрес {p.hostname}")
        return
    except ValueError:
        pass
    await asyncio.to_thread(_resolve_public, p.hostname)
    # Known gap: httpx resolves the name again when connecting, so a DNS server
    # that changes its answer within milliseconds (rebinding) is not covered.


@dataclass
class Fetched:
    url: str
    status: int
    content_type: str
    body: bytes
    hops: int = 0


async def safe_fetch(
    url: str,
    client: httpx.AsyncClient,
    method: str = "GET",
    data: dict | None = None,
) -> Fetched:
    hops = 0
    while True:
        await check_url(url)
        req = client.build_request(method, url, data=data, headers={"User-Agent": USER_AGENT})
        r = await client.send(req, stream=True, follow_redirects=False)
        try:
            if r.is_redirect:
                hops += 1
                if hops > MAX_REDIRECTS:
                    raise BlockedURL("слишком много перенаправлений")
                url = urljoin(url, r.headers.get("location", ""))
                method, data = "GET", None
                continue
            ctype = r.headers.get("content-type", "").lower()
            if r.status_code < 400 and not ctype.startswith(ALLOWED_TYPES):
                raise BlockedURL(f"тип содержимого {ctype or '—'} не разрешён")
            body = b""
            async for chunk in r.aiter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    raise BlockedURL("ответ больше 1.5 МБ")
            return Fetched(url, r.status_code, ctype, body, hops)
        finally:
            await r.aclose()


# ---------------------------------------------------------------- stage 3
class _TextExtractor(HTMLParser):
    SKIP = {
        "script",
        "style",
        "noscript",
        "template",
        "svg",
        "iframe",
        "head",
        "nav",
        "footer",
        "form",
    }
    BLOCK = {"p", "div", "li", "br", "h1", "h2", "h3", "h4", "tr", "section", "article", "td"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip = 0
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        if tag == "title":
            self._in_title = True
        if tag in self.BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip:
            self.skip -= 1
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self.skip:
            self.parts.append(data)


def html_to_text(html: str) -> tuple[str, str]:
    p = _TextExtractor()
    try:
        p.feed(html)
    except Exception:  # noqa: BLE001 — malformed HTML: keep what was parsed
        pass
    text = re.sub(r"[ \t\r\f\v]+", " ", "".join(p.parts))
    text = re.sub(r"\n\s*\n+", "\n", text).strip()
    return p.title.strip(), text


_INJECTION = re.compile(
    r"(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts?|rules)"
    r"|(you are|act as)\s+(now\s+)?(a|an|the)\s+\w+"
    r"|system\s*prompt|developer\s*mode|jailbreak"
    r"|(игнорируй|забудь|отмени)\w*\s+(все\s+)?(предыдущ|прошл|свои)\w*\s+(инструкц|правил|указан)\w*"
    r"|(ты|вы)\s+теперь\s+\w+"
    r"|(ai|ии|llm|assistant|ассистент)\s*[,:]?\s*(must|should|обязан|должен|ответь|answer)",
    re.IGNORECASE,
)


def clean_content(text: str) -> tuple[str, int]:
    """Drop sentences that try to instruct the model; return text and how many."""
    kept, dropped = [], 0
    for sentence in re.split(r"(?<=[.!?\n])\s+", text):
        if _INJECTION.search(sentence):
            dropped += 1
        else:
            kept.append(sentence)
    return " ".join(kept)[:MAX_TEXT_PER_SOURCE], dropped


# ---------------------------------------------------------------- stage 4
TRUSTED_SUFFIXES = (
    ".gov",
    ".gov.kz",
    ".edu",
    ".mil",
    ".int",
    "egov.kz",
    "adilet.zan.kz",
    "stat.gov.kz",
    "nist.gov",
    "cisa.gov",
    "mitre.org",
    "owasp.org",
    "first.org",
    "cert.org",
    "open-meteo.com",
    "kazhydromet.kz",
    "who.int",
    "europa.eu",
    "un.org",
)
REPUTABLE_SUFFIXES = (
    "wikipedia.org",
    "github.com",
    "githubusercontent.com",
    "python.org",
    "nodejs.org",
    "mozilla.org",
    "developer.mozilla.org",
    "microsoft.com",
    "google.com",
    "cloudflare.com",
    "postgresql.org",
    "mongodb.com",
    "docker.com",
    "kubernetes.io",
    "rust-lang.org",
    "stackoverflow.com",
    "reuters.com",
    "apnews.com",
    "bbc.com",
    "bbc.co.uk",
    "tengrinews.kz",
    "zakon.kz",
    "kapital.kz",
    "inform.kz",
    "kursiv.media",
)


def domain_of(url: str) -> str:
    host = (urlparse(url).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def credibility(url: str) -> tuple[str, int]:
    d = domain_of(url)
    if any(
        d == s.lstrip(".") or d.endswith(s if s.startswith(".") else "." + s)
        for s in TRUSTED_SUFFIXES
    ):
        return "официальный", 3
    if any(d == s or d.endswith("." + s) for s in REPUTABLE_SUFFIXES):
        return "надёжный", 2
    return "непроверенный", 1


# ---------------------------------------------------------------- tools
@dataclass
class Source:
    n: int
    url: str
    title: str
    text: str
    domain: str
    trust: str
    trust_score: int
    dropped_injections: int = 0


@dataclass
class WebReport:
    query: str = ""
    removed: list[str] = field(default_factory=list)
    sources: list[Source] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    hops: int = 0


async def ddg_search(
    query: str, client: httpx.AsyncClient, limit: int = 6
) -> list[tuple[str, str, str]]:
    """(url, title, snippet) from DuckDuckGo's HTML endpoint."""
    f = await safe_fetch(
        "https://html.duckduckgo.com/html/", client, method="POST", data={"q": query, "kl": "ru-ru"}
    )
    html = f.body.decode("utf-8", "replace")
    results = []
    for m in re.finditer(
        r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>(.*?)(?=<a[^>]+class="result__a"|$)',
        html,
        re.S,
    ):
        href, title_html, rest = m.groups()
        if "uddg=" in href:
            href = parse_qs(urlparse(href).query).get("uddg", [href])[0]
        if href.startswith("//"):
            href = "https:" + href
        if not href.startswith("http") or "duckduckgo.com/y.js" in href:
            continue
        snip = re.search(r'class="result__snippet"[^>]*>(.*?)</a>', rest, re.S)
        clean = lambda h: re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", h or "")).strip()  # noqa: E731
        results.append((href, clean(title_html), clean(snip.group(1) if snip else "")))
        if len(results) >= limit:
            break
    return results


WEATHER_CODES = {
    0: "ясно",
    1: "преимущественно ясно",
    2: "переменная облачность",
    3: "пасмурно",
    45: "туман",
    48: "изморозь",
    51: "слабая морось",
    53: "морось",
    55: "сильная морось",
    61: "слабый дождь",
    63: "дождь",
    65: "сильный дождь",
    66: "ледяной дождь",
    67: "сильный ледяной дождь",
    71: "слабый снег",
    73: "снег",
    75: "сильный снег",
    77: "снежная крупа",
    80: "ливень",
    81: "сильный ливень",
    82: "очень сильный ливень",
    85: "снегопад",
    86: "сильный снегопад",
    95: "гроза",
    96: "гроза с градом",
    99: "сильная гроза с градом",
}


async def open_meteo(city: str, client: httpx.AsyncClient) -> tuple[str, str, str]:
    import json

    # "в Астане" → "Астана", "в Москве" → "Москва": try simple case endings
    stem = city[:-1]
    candidates = [city] + [stem + e for e in ("а", "ь", "ы", "")] if len(city) > 3 else [city]
    g = None
    for name in dict.fromkeys(candidates):
        geo_url = (
            "https://geocoding-api.open-meteo.com/v1/search?count=1&language=ru&format=json&name="
            + quote(name)
        )
        geo = json.loads((await safe_fetch(geo_url, client)).body)
        if geo.get("results"):
            g = geo["results"][0]
            break
    if g is None:
        raise ValueError(f"город «{city}» не найден")
    url = (
        "https://api.open-meteo.com/v1/forecast?"
        f"latitude={g['latitude']}&longitude={g['longitude']}&timezone=auto&forecast_days=3"
        "&current=temperature_2m,apparent_temperature,relative_humidity_2m,wind_speed_10m,weather_code"
        "&daily=temperature_2m_max,temperature_2m_min,precipitation_probability_max,weather_code"
    )
    d = json.loads((await safe_fetch(url, client)).body)
    c, daily = d["current"], d["daily"]
    lines = [
        f"Место: {g.get('name')}, {g.get('admin1', '')} {g.get('country', '')}".strip(),
        f"Сейчас ({c['time']} местного времени): {c['temperature_2m']} °C, ощущается как "
        f"{c['apparent_temperature']} °C, {WEATHER_CODES.get(c['weather_code'], 'код ' + str(c['weather_code']))}, "
        f"влажность {c['relative_humidity_2m']} %, ветер {c['wind_speed_10m']} км/ч",
    ]
    for i, day in enumerate(daily["time"]):
        lines.append(
            f"{day}: от {daily['temperature_2m_min'][i]} до {daily['temperature_2m_max'][i]} °C, "
            f"{WEATHER_CODES.get(daily['weather_code'][i], '')}, вероятность осадков "
            f"{daily['precipitation_probability_max'][i]} %"
        )
    return url, f"Open-Meteo: погода, {g.get('name')}", "\n".join(lines)


async def gather_sources(plan: dict, question: str, max_pages: int = 3) -> WebReport:
    """Stages 1–4. ``plan`` = {"tool": "weather"|"search", "query": ..., "city": ...}."""
    rep = WebReport()
    raw = plan.get("city") if plan.get("tool") == "weather" else plan.get("query") or question
    rep.query, rep.removed = sanitize_query(str(raw or question))
    if not rep.query:
        rep.errors.append("после очистки запрос пустой")
        return rep

    async with httpx.AsyncClient(timeout=TIMEOUT, http2=False) as client:
        if plan.get("tool") == "weather":
            try:
                url, title, text = await open_meteo(rep.query, client)
                label, score = credibility(url)
                rep.sources.append(Source(1, url, title, text, domain_of(url), label, score))
            except BlockedURL as e:
                rep.blocked.append(str(e))
            except Exception as e:  # noqa: BLE001
                rep.errors.append(f"погода: {e}")
            return rep

        try:
            hits = await ddg_search(rep.query, client)
        except BlockedURL as e:
            rep.blocked.append(str(e))
            return rep
        except Exception as e:  # noqa: BLE001
            rep.errors.append(f"поиск: {type(e).__name__}")
            return rep

        # prefer credible, distinct domains
        hits.sort(key=lambda h: -credibility(h[0])[1])
        seen: set[str] = set()
        chosen = []
        for h in hits:
            d = domain_of(h[0])
            if d and d not in seen:
                seen.add(d)
                chosen.append(h)
            if len(chosen) >= max_pages:
                break

        async def load(h):
            url, title, snippet = h
            try:
                f = await safe_fetch(url, client)
                if f.status >= 400:
                    return url, title, snippet, f"HTTP {f.status}", 0
                body = f.body.decode("utf-8", "replace")
                if "html" in f.content_type:
                    t, text = html_to_text(body)
                    title = title or t
                else:
                    text = body
                return f.url, title, text, None, f.hops
            except BlockedURL as e:
                return url, title, snippet, f"заблокировано: {e}", 0
            except Exception as e:  # noqa: BLE001
                return url, title, snippet, type(e).__name__, 0

        for url, title, text, problem, hops in await asyncio.gather(*(load(h) for h in chosen)):
            rep.hops += hops
            if problem and problem.startswith("заблокировано"):
                rep.blocked.append(f"{domain_of(url)}: {problem}")
                continue
            if problem:
                rep.errors.append(f"{domain_of(url)}: {problem}")
            cleaned, dropped = clean_content(text)
            if not cleaned.strip():
                continue
            label, score = credibility(url)
            rep.sources.append(
                Source(
                    len(rep.sources) + 1,
                    url,
                    title[:150],
                    cleaned,
                    domain_of(url),
                    label,
                    score,
                    dropped,
                )
            )
    return rep


# ---------------------------------------------------------------- stage 5
_NUM = re.compile(r"(?<![\w.])-?\d+(?:[.,]\d+)?")


def verify_answer(answer: str, sources: list[Source]) -> dict:
    cited = {int(n) for n in re.findall(r"\[(\d{1,2})\]", answer)}
    valid = {s.n for s in sources}
    bad_cites = sorted(cited - valid)
    corpus = " ".join(s.text for s in sources).replace(",", ".")
    nums = {n.replace(",", ".") for n in _NUM.findall(answer)}
    nums = {n for n in nums if len(n.lstrip("-")) >= 2 or "." in n}  # skip list markers like "1"
    unsupported = sorted(n for n in nums if n not in corpus and not re.fullmatch(r"20\d\d", n))
    return {
        "cited": sorted(cited & valid),
        "bad_citations": bad_cites,
        "unsupported_numbers": unsupported[:10],
        "has_citations": bool(cited & valid),
    }
