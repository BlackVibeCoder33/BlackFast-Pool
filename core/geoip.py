import asyncio
import bisect
import ipaddress
import json
import socket
import time
from typing import Any

import aiohttp
from loguru import logger

from core.paths import base_dir

_CACHE_PATH = base_dir() / "out" / "geoip_cache.json"
_RU_PATH = base_dir() / "out" / "ru_cidrs.txt"
_CACHE_TTL = 7 * 86400
_RU_TTL = 30 * 86400

# API нужен только для имён стран у прошедших сервис. Всё остальное
# определяется офлайн по RU-подсетям. Бюджет жёсткий: сеть может быть
# заблокирована, и мы не имеем права висеть часами.
API_MAX_IPS = 200
API_BUDGET_SEC = 60
RESOLVE_BUDGET_SEC = 90

_RU_URLS = [
    "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ru/ipv4-aggregated.txt",
    "https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone",
]

_ru_starts: list[int] = []
_ru_ends: list[int] = []


def _svc_ok(p: dict[str, Any]) -> bool:
    return any(v.get("ok") for v in (p.get("_services") or {}).values())


def _load_cache() -> dict[str, Any]:
    if not _CACHE_PATH.exists():
        return {}
    try:
        d = json.loads(_CACHE_PATH.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _save_cache(c: dict[str, Any]) -> None:
    try:
        _CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        _CACHE_PATH.write_text(json.dumps(c, ensure_ascii=False), encoding="utf-8")
    except Exception as e:
        logger.warning(f"[geoip] кэш не записан: {e!r}")


def _build_ru_ranges(text: str) -> None:
    global _ru_starts, _ru_ends
    pairs: list[tuple[int, int]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        if net.version != 4:
            continue
        pairs.append((int(net.network_address), int(net.broadcast_address)))
    pairs.sort()
    _ru_starts = [a for a, _ in pairs]
    _ru_ends = [b for _, b in pairs]


async def _ensure_ru_ranges() -> bool:
    if _ru_starts:
        return True
    fresh = (
        _RU_PATH.exists()
        and time.time() - _RU_PATH.stat().st_mtime < _RU_TTL
    )
    if fresh:
        try:
            _build_ru_ranges(_RU_PATH.read_text(encoding="utf-8"))
            if _ru_starts:
                logger.info(f"[geoip] RU-подсети из кэша: {len(_ru_starts)}")
                return True
        except Exception as e:
            logger.warning(f"[geoip] RU-кэш не читается: {e!r}")
    conn = aiohttp.TCPConnector(limit=4, family=socket.AF_INET)
    async with aiohttp.ClientSession(connector=conn) as s:
        for url in _RU_URLS:
            try:
                async with s.get(
                    url, timeout=aiohttp.ClientTimeout(total=40)
                ) as r:
                    if r.status != 200:
                        continue
                    text = await r.text()
                _build_ru_ranges(text)
                if _ru_starts:
                    _RU_PATH.parent.mkdir(parents=True, exist_ok=True)
                    _RU_PATH.write_text(text, encoding="utf-8")
                    logger.info(
                        f"[geoip] RU-подсети скачаны: {len(_ru_starts)} ({url})"
                    )
                    return True
            except Exception as e:
                logger.warning(f"[geoip] RU-список {url} не скачан: {e!r}")
    logger.warning("[geoip] RU-список недоступен — RU определяется только по API")
    return False


def _is_ru_ip(ip: str) -> bool:
    if not _ru_starts:
        return False
    try:
        v = int(ipaddress.ip_address(ip))
    except ValueError:
        return False
    i = bisect.bisect_right(_ru_starts, v) - 1
    return i >= 0 and v <= _ru_ends[i]


async def _resolve_all(hosts: list[str], cached_ip: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    need: list[str] = []
    for h in hosts:
        try:
            ipaddress.ip_address(h)
            out[h] = h
            continue
        except ValueError:
            pass
        if h in cached_ip:
            out[h] = cached_ip[h]
        else:
            need.append(h)
    if not need:
        return out

    sem = asyncio.Semaphore(24)
    loop = asyncio.get_event_loop()

    async def one(h: str) -> None:
        async with sem:
            try:
                infos = await asyncio.wait_for(
                    loop.getaddrinfo(
                        h, 443, family=socket.AF_INET, proto=socket.IPPROTO_TCP
                    ),
                    timeout=3,
                )
                if infos:
                    out[h] = infos[0][4][0]
            except Exception:
                pass

    try:
        await asyncio.wait_for(
            asyncio.gather(*(one(h) for h in need)),
            timeout=RESOLVE_BUDGET_SEC,
        )
    except asyncio.TimeoutError:
        logger.warning(
            f"[geoip] резолв не успел за {RESOLVE_BUDGET_SEC}s, "
            f"берём что успели: {len(out)}/{len(hosts)}"
        )
    return out


async def _query_ip_api(ips: list[str]) -> dict[str, str]:
    """Fail-fast: первая ошибка связи — выходим, не мучаем остальные батчи."""
    out: dict[str, str] = {}
    conn = aiohttp.TCPConnector(limit=2, family=socket.AF_INET)
    async with aiohttp.ClientSession(connector=conn) as s:
        for i in range(0, len(ips), 100):
            batch = ips[i:i + 100]
            try:
                async with s.post(
                    "http://ip-api.com/batch",
                    json=[{"query": x, "fields": "query,countryCode"} for x in batch],
                    timeout=aiohttp.ClientTimeout(total=12),
                ) as r:
                    if r.status != 200:
                        logger.warning(f"[geoip] ip-api HTTP {r.status} — стоп")
                        break
                    for it in await r.json():
                        if it.get("countryCode"):
                            out[it["query"]] = it["countryCode"]
            except Exception as e:
                logger.warning(f"[geoip] ip-api недоступен ({e!r}) — пропускаем API")
                break
    return out


async def _query_ipwho(ips: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    sem = asyncio.Semaphore(4)
    conn = aiohttp.TCPConnector(limit=4, family=socket.AF_INET)
    async with aiohttp.ClientSession(connector=conn) as s:
        async def one(ip: str):
            async with sem:
                try:
                    async with s.get(
                        f"https://ipwho.is/{ip}",
                        timeout=aiohttp.ClientTimeout(total=8),
                    ) as r:
                        if r.status == 200:
                            d = await r.json()
                            if d.get("country_code"):
                                return ip, d["country_code"]
                except Exception:
                    pass
                return None
        for r in await asyncio.gather(*(one(x) for x in ips)):
            if r:
                out[r[0]] = r[1]
    return out


async def _api_stage(ips: list[str]) -> dict[str, str]:
    cc = await _query_ip_api(ips)
    left = [x for x in ips if x not in cc]
    if not left:
        return cc
    # Проба из 3 адресов: если ipwho тоже не отвечает — не тратим время.
    probe = await _query_ipwho(left[:3])
    if not probe:
        logger.warning("[geoip] ipwho.is тоже недоступен — страны будут XX")
        return cc
    cc.update(probe)
    rest = [x for x in left[3:] if x not in cc]
    if rest:
        cc.update(await _query_ipwho(rest))
    return cc


async def lookup_countries(proxies: list[dict[str, Any]]) -> None:
    hosts = list({str(p.get("server") or "") for p in proxies if p.get("server")})
    if not hosts:
        return

    have_ru = await _ensure_ru_ranges()
    cache = _load_cache()
    now = time.time()

    host_cc: dict[str, str] = {}
    cached_ip: dict[str, str] = {}
    for h in hosts:
        e = cache.get(h)
        if not isinstance(e, dict):
            continue
        if e.get("ip"):
            cached_ip[h] = e["ip"]
        if e.get("cc") and now - float(e.get("ts", 0)) < _CACHE_TTL:
            host_cc[h] = e["cc"]

    from_cache = len(host_cc)
    host_ip = await _resolve_all(hosts, cached_ip)

    # Офлайн: RU по подсетям. Без сети, без таймаутов — работает всегда.
    ru_offline = 0
    for h, ip in host_ip.items():
        if h in host_cc:
            continue
        if have_ru and _is_ru_ip(ip):
            host_cc[h] = "RU"
            ru_offline += 1

    # API — только для тех, кто прошёл сервис (им нужны имена стран),
    # не RU, страна ещё не известна. Жёсткий лимит и бюджет.
    svc_hosts = {
        str(p.get("server") or "") for p in proxies if _svc_ok(p)
    }
    api_ips: list[str] = []
    seen_ips: set[str] = set()
    for h in hosts:
        if h in host_cc or h not in svc_hosts:
            continue
        ip = host_ip.get(h)
        if not ip or ip in seen_ips:
            continue
        seen_ips.add(ip)
        api_ips.append(ip)
        if len(api_ips) >= API_MAX_IPS:
            break

    api_cc: dict[str, str] = {}
    if api_ips:
        logger.info(f"[geoip] API для {len(api_ips)} адресов (бюджет {API_BUDGET_SEC}s)")
        try:
            api_cc = await asyncio.wait_for(
                _api_stage(api_ips), timeout=API_BUDGET_SEC
            )
        except asyncio.TimeoutError:
            logger.warning(
                f"[geoip] API не успел за {API_BUDGET_SEC}s — идём дальше без него"
            )
        except Exception as e:
            logger.warning(f"[geoip] API упал: {e!r}")

    foreign_unknown = 0
    for h, ip in host_ip.items():
        if h in host_cc:
            continue
        if ip in api_cc:
            host_cc[h] = api_cc[ip]
        elif have_ru:
            # Не в RU-подсетях → зарубежный. Точная страна неизвестна,
            # но для отбора выходов («не RU») этого достаточно.
            host_cc[h] = "XX"
            foreign_unknown += 1

    for h, cc in host_cc.items():
        cache[h] = {"cc": cc, "ip": host_ip.get(h, ""), "ts": now}
    for h, ip in host_ip.items():
        if h not in cache:
            cache[h] = {"ip": ip, "ts": now}
    _save_cache(cache)

    for p in proxies:
        h = str(p.get("server") or "")
        if h in host_cc:
            p["_country_code"] = host_cc[h]

    filled = sum(1 for p in proxies if p.get("_country_code"))
    logger.info(
        f"[geoip] страны определены для {filled}/{len(proxies)} прокси "
        f"(кэш={from_cache}, RU-офлайн={ru_offline}, "
        f"API={len(api_cc)}, зарубежный-без-страны={foreign_unknown})"
    )
    
async def lookup_exit_ips(ips: list[str]) -> dict[str, str]:
    """Страны для IP-эхо выходов. Кэш + офлайн RU + API с бюджетом."""
    uniq = list({str(i).strip() for i in ips if str(i).strip()})
    if not uniq:
        return {}

    have_ru = await _ensure_ru_ranges()
    cache = _load_cache()
    now = time.time()
    out: dict[str, str] = {}
    need: list[str] = []

    for ip in uniq:
        e = cache.get(ip)
        if isinstance(e, dict) and e.get("cc") and now - float(e.get("ts", 0)) < _CACHE_TTL:
            out[ip] = str(e["cc"]).upper()
        elif have_ru and _is_ru_ip(ip):
            out[ip] = "RU"
        else:
            need.append(ip)

    api_cc: dict[str, str] = {}
    if need:
        try:
            api_cc = await asyncio.wait_for(
                _api_stage(need[:API_MAX_IPS]), timeout=API_BUDGET_SEC
            )
        except asyncio.TimeoutError:
            logger.warning("[geoip] exit API не успел — страны будут XX")
        except Exception as e:
            logger.warning(f"[geoip] exit API упал: {e!r}")

    for ip in need:
        cc = str(api_cc.get(ip) or "").upper()
        if not cc and have_ru:
            cc = "XX"
        if cc:
            out[ip] = cc

    for ip, cc in out.items():
        cache[ip] = {"cc": cc, "ip": ip, "ts": now}
    _save_cache(cache)
    return out    