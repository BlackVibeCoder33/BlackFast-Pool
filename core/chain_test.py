"""Каскад RU-вход → зарубежный выход: отбор, тесты, сборка подписок.

Цепь описывается обычным прокси-словарём (выход) с полем _chain_entry.
Поэтому service_check_all / speed_test_all / hold_test_all работают с цепями
без изменений — вся сборка конфига живёт в singbox.build_single_config.

В подписку попадают ТОЛЬКО цепи. Входы кладутся в proxies как служебные
цели для dialer-proxy и в авто-группы не входят.
"""
import asyncio
from typing import Any

import yaml
from loguru import logger

from core.builder import BASE_RULES, DNS_CONFIG, SNIFFER_CONFIG, _clean_proxy
from core.filter_rank import _brand_country, _code_to_flag
from core.geoip import lookup_exit_ips
from core.service_check import service_check_all
from core.speed_test import speed_test_all


# Домены видеосервисов: уходят в отдельную группу с приоритетом
# самых быстрых выходов (видео требует полосы).
VIDEO_DOMAINS: list[str] = [
    "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
    "ggpht.com", "youtube-nocookie.com", "youtubei.googleapis.com",
]

# Telegram: отдельная группа со сдвигом по списку выходов — другой
# выходной IP, чтобы не складывать весь трафик в один паттерн.
TELEGRAM_DOMAINS: list[str] = [
    "telegram.org", "t.me", "telegram.me", "telegra.ph",
    "tdesktop.com", "telesco.pe",
]
TELEGRAM_CIDR: list[str] = [
    "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22",
    "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22",
    "149.154.160.0/20", "185.76.151.0/24",
]


def _speed(p: dict[str, Any]) -> float:
    return float(p.get("_speed_mbps", 0) or 0)


def _ping(p: dict[str, Any]) -> float:
    return float(p.get("_tcp_ping_ms", 0) or 0)


def _country(p: dict[str, Any]) -> str:
    return str(p.get("_country_code") or "").upper()


def _svc_ok(p: dict[str, Any]) -> bool:
    return any(v.get("ok") for v in (p.get("_services") or {}).values())


def _reality(p: dict[str, Any]) -> bool:
    return bool((p.get("reality-opts") or {}).get("public-key"))


def _key(p: dict[str, Any]) -> tuple:
    return (
        str(p.get("server") or ""),
        str(p.get("port") or ""),
        str(p.get("type") or ""),
    )


def _chain_services(config: dict[str, Any], timeout_sec: float) -> dict[str, Any]:
    """Копия services с увеличенным таймаутом: у цепи два хопа."""
    out: dict[str, Any] = {}
    for name, svc in (config.get("services") or {}).items():
        s = dict(svc)
        s["timeout_seconds"] = float(timeout_sec)
        out[name] = s
    return out


async def _detect_exit_countries(
    proxies: list[dict[str, Any]],
    cfg: dict[str, Any],
    conc: int,
) -> None:
    """Один запрос через прокси на IP-эхо: узнаём РЕАЛЬНУЮ страну выхода.

    Нужно, чтобы отличить готовый RU-релей (RU-IP → зарубежный выход)
    от зарубежного кандидата, которого надо цеплять к RU-входу.
    """
    import json

    import aiohttp

    from core.singbox import run_batch_test

    targets = list({_key(p): p for p in proxies if p.get("server")}.values())
    if not targets:
        return

    primary = str(cfg.get("exit_probe_url", "https://cloudflare.com/cdn-cgi/trace"))
    fallback = str(cfg.get("exit_probe_fallback_url", "https://api.ipify.org?format=json"))
    timeout = float(cfg.get("exit_probe_timeout_sec", 6))

    async def _tester(
        p: dict[str, Any], port: int, session: Any
    ) -> dict[str, Any]:
        for url in (primary, fallback):
            try:
                t = aiohttp.ClientTimeout(total=timeout)
                async with session.get(
                    url, proxy=f"http://127.0.0.1:{port}", timeout=t
                ) as r:
                    text = await r.text()
                ip = ""
                cc = ""
                for line in text.splitlines():
                    if line.startswith("ip="):
                        ip = line[3:].strip()
                    elif line.startswith("loc="):
                        cc = line[4:].strip().upper()
                if not ip:
                    try:
                        ip = str(json.loads(text).get("ip") or "")
                    except Exception:
                        pass
                if ip:
                    p["_exit_ip"] = ip
                if cc and len(cc) == 2 and cc.isalpha():
                    p["_exit_country"] = cc
                if ip or cc:
                    break
            except Exception:
                continue
        return p

    await run_batch_test(targets, _tester, batch_size=max(1, conc))

    need = [
        p["_exit_ip"]
        for p in targets
        if p.get("_exit_ip") and not p.get("_exit_country")
    ]
    if need:
        cc_map = await lookup_exit_ips(need)
        for p in targets:
            if p.get("_exit_ip") and not p.get("_exit_country"):
                p["_exit_country"] = cc_map.get(p["_exit_ip"], "XX")

    known = sum(1 for p in targets if p.get("_exit_country"))
    logger.info(f"[chain] exit-проба: {known}/{len(targets)} узнали страну выхода")
    
    
async def _entry_probe_ok(
    entry: dict[str, Any],
    url: str,
    timeout_sec: float,
) -> bool:
    """Лёгкая проба: один запрос ЧЕРЕЗ сам вход.

    Вход не обязан ходить на YouTube — ему нужно лишь принять наше
    подключение и передать байты. Поэтому проверяем одну лёгкую цель,
    а не пять сервисов. Проваливших не выбрасываем: journal14 не ходил
    соло, но как хоп дал 41 Mbps.
    """
    from core.singbox import run_batch_test

    probe = dict(entry)
    probe.pop("_chain_entry", None)
    probe["_services"] = {}

    async def _tester(
        p: dict[str, Any], port: int, session: Any
    ) -> dict[str, Any]:
        import aiohttp
        try:
            t = aiohttp.ClientTimeout(total=timeout_sec)
            async with session.get(
                url, proxy=f"http://127.0.0.1:{port}", timeout=t
            ) as resp:
                await resp.read()
                p["_entry_probe_ok"] = resp.status < 400
        except Exception:
            p["_entry_probe_ok"] = False
        return p

    await run_batch_test([probe], _tester, batch_size=1)
    return bool(probe.get("_entry_probe_ok"))


async def select_entries(
    checked: list[dict[str, Any]],
    alive: list[dict[str, Any]],
    cfg: dict[str, Any],
) -> list[dict[str, Any]]:
    """Входы = RU-релеи. Сервисы и скорость входа НЕ критерий.

    Нужно от входа: TCP доступён с нашего ПК, IP в РФ, низкий пинг.
    Умение форвардить проверяется только тестом пары.
    """
    countries = {
        str(c).strip().upper()
        for c in (cfg.get("entry_countries") or ["RU"]) if c
    }
    limit = int(cfg.get("max_entries", 20))
    max_ping = float(cfg.get("entry_max_ping_ms", 250))

    pool: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    for p in list(alive) + list(checked):
        if _country(p) not in countries:
            continue
        ping = _ping(p)
        if not (0 < ping <= max_ping):
            continue
        k = _key(p)
        if k in seen:
            continue
        seen.add(k)
        pool.append(p)

    # Сначала входы, которые уже доказали скорость напрямую (готовые релеи),
    # внутри групп — по возрастанию пинга. Пинг сам по себе плохой предиктор:
    # 185.86.147.204 с 33 Mbps форвардил 3/3, а «быстрые по пингу» — 0/3.
    pool.sort(key=lambda p: (0 if _speed(p) > 0 else 1, _ping(p)))
    entries = pool[:limit]

    if not entries:
        logger.info("[chain] входы: RU-кандидатов нет")
        return entries

    with_speed = sum(1 for p in entries if _speed(p) > 0)

    if bool(cfg.get("entry_probe_enabled", True)):
        url = str(cfg.get("entry_probe_url", "http://www.gstatic.com/generate_204"))
        tmo = float(cfg.get("entry_probe_timeout_sec", 4))
        logger.info(f"[chain] проба входов: {len(entries)} шт, timeout={tmo:g}s")
        ok = 0
        for e in entries:
            if await _entry_probe_ok(e, url, tmo):
                e["_entry_probed"] = True
                ok += 1
            else:
                e["_entry_probed"] = False
        entries.sort(
            key=lambda p: (
                0 if p.get("_entry_probed") else 1,
                0 if _speed(p) > 0 else 1,
                _ping(p),
            )
        )
        logger.info(
            f"[chain] входы: пул={len(pool)} взято={len(entries)} "
            f"(с прямой скоростью {with_speed}, пробу прошли {ok})"
        )
    else:
        logger.info(
            f"[chain] входы: пул={len(pool)} взято={len(entries)} "
            f"(с прямой скоростью {with_speed}, без пробы)"
        )
    return entries


def select_exits(
    checked: list[dict[str, Any]],
    cfg: dict[str, Any],
    entry_countries: set[str],
) -> list[dict[str, Any]]:
    limit = int(cfg.get("max_exits", 20))
    allow_zero = bool(cfg.get("exits_allow_zero_speed", True))

    foreign = [
        p for p in checked
        if _country(p) and _country(p) not in entry_countries
    ]
    proven = [p for p in foreign if _speed(p) > 0]
    zero = [p for p in foreign if _speed(p) <= 0 and _svc_ok(p)]

    # Reality-выходы в приоритете: в ручном тесте единственный рабочий
    # выход был Reality. Сначала Reality, потом скорость.
    proven.sort(key=lambda p: (_reality(p), _speed(p)), reverse=True)
    zero.sort(key=lambda p: (_reality(p), _speed(p)), reverse=True)
    exits = proven[:limit]
    if allow_zero and len(exits) < limit:
        exits += zero[: limit - len(exits)]

    logger.info(
        f"[chain] выходы: proven={len(proven)} zero={len(zero)} "
        f"→ взято {len(exits)}"
    )
    return exits


def build_pairs(
    entries: list[dict[str, Any]],
    exits: list[dict[str, Any]],
    cfg: dict[str, Any],
) -> list[dict[str, Any]]:
    max_pairs = int(cfg.get("max_pairs", 400))
    pairs: list[dict[str, Any]] = []
    for e in entries:
        for x in exits:
            if _key(e) == _key(x):
                continue
            c = dict(x)
            c["_chain_entry"] = e
            c["_services"] = {}
            c["_speed_mbps"] = 0.0
            c["_speed_error"] = None
            c["_downloaded_bytes"] = 0
            c["_hold_ok"] = False
            c.pop("_batch_error", None)
            c.pop("_alt_fp_of", None)
            c["_source"] = f"chain:{x.get('_source') or '?'}"
            c["name"] = f"{e.get('server')}→{x.get('server')}:{x.get('port')}"
            pairs.append(c)
            if len(pairs) >= max_pairs:
                break
        if len(pairs) >= max_pairs:
            break
    return pairs


async def _probe_entries_with_exits(
    entries: list[dict[str, Any]],
    exits: list[dict[str, Any]],
    cfg: dict[str, Any],
    services: dict[str, Any],
    conc: int,
) -> list[dict[str, Any]]:
    """Проба входов ПОЛНОЙ цепью: вход → выход → один лёгкий URL.

    Диагностика: отличаем «через цепь вообще ничего не проходит»
    от «проходит, но статус не тот». Без этого нельзя понять,
    мертва цепь или слишком строгий критерий успеха.
    """
    import aiohttp

    from core.singbox import run_batch_test

    n_probe = max(1, int(cfg.get("probe_exits", 6)))
    probe_exits = exits[:n_probe]

    yt = (services or {}).get("youtube") or {}
    probe_url = str(
        cfg.get("probe_url", yt.get("url", "https://www.youtube.com/generate_204"))
    )
    expect_status = int(
        cfg.get("probe_expect_status", yt.get("expect_status", 204))
    )
    timeout = float(cfg.get("probe_timeout_sec", 8))

    probes: list[dict[str, Any]] = []
    for e in entries:
        for x in probe_exits:
            if _key(e) == _key(x):
                continue
            c = dict(x)
            c["_chain_entry"] = e
            c["_services"] = {}
            c["_speed_mbps"] = 0.0
            c["_speed_error"] = None
            c["_downloaded_bytes"] = 0
            c["_hold_ok"] = False
            c.pop("_batch_error", None)
            c.pop("_alt_fp_of", None)
            c["_source"] = f"chain-probe:{x.get('_source') or '?'}"
            c["name"] = f"{e.get('server')}→{x.get('server')}:{x.get('port')}"
            c["_probe_entry_key"] = _key(e)
            c["_probe_exit_key"] = _key(x)
            probes.append(c)

    if not probes:
        return []

    logger.info(
        f"[chain] проба входов полной цепью: {len(entries)} входов × "
        f"{len(probe_exits)} выходов = {len(probes)} проб, url={probe_url}"
    )

    async def _tester(
        p: dict[str, Any], port: int, session: Any
    ) -> dict[str, Any]:
        p["_forward_ok"] = False
        p["_probe_status"] = 0
        try:
            t = aiohttp.ClientTimeout(total=timeout)
            async with session.get(
                probe_url,
                proxy=f"http://127.0.0.1:{port}",
                timeout=t,
                ssl=False,
                allow_redirects=False,
            ) as resp:
                await resp.read()
                p["_probe_status"] = int(resp.status)
                p["_forward_ok"] = resp.status == expect_status
        except Exception as e:
            p["_probe_err"] = type(e).__name__
        return p

    tested = await run_batch_test(probes, _tester, batch_size=max(1, conc))

    ok_by_entry: dict[tuple, set[tuple]] = {}
    any_resp = 0
    status_counts: dict[int, int] = {}
    err_counts: dict[str, int] = {}

    for p in tested:
        st = int(p.get("_probe_status") or 0)
        if st:
            any_resp += 1
            status_counts[st] = status_counts.get(st, 0) + 1
        else:
            en = str(p.get("_probe_err") or "no_response")
            err_counts[en] = err_counts.get(en, 0) + 1
        if p.get("_forward_ok"):
            ok_by_entry.setdefault(p["_probe_entry_key"], set()).add(
                p["_probe_exit_key"]
            )

    kept: list[dict[str, Any]] = []
    for e in entries:
        ok_exits = ok_by_entry.get(_key(e), set())
        if ok_exits:
            kept.append(e)
            logger.info(
                f"[chain] entry {e.get('server')}:{e.get('port')} "
                f"ping={_ping(e):.0f}ms full_chain=Y "
                f"exits={len(ok_exits)}/{len(probe_exits)}"
            )

    total_ok = sum(len(v) for v in ok_by_entry.values())
    logger.info(
        f"[chain] full-probe успехов: {total_ok}/{len(tested)}; "
        f"форвардят: {len(kept)}/{len(entries)} входов (полная цепь)"
    )
    logger.info(
        f"[chain] ДИАГНОСТИКА: любой HTTP-ответ {any_resp}/{len(tested)} проб; "
        f"статусы={status_counts}; ошибки={err_counts}"
    )
    return kept


def _entry_name(p: dict[str, Any], prefix: str, idx: int) -> str:
    code = _brand_country(_country(p))
    flag = _code_to_flag(_country(p))
    label = f"{flag} {code}".strip() if flag else code
    spd = _speed(p)
    return f"{prefix} | ENTRY {label} {idx:02d} | {spd:.2f} Mb/s"


def _chain_name(p: dict[str, Any], prefix: str, num: int) -> str:
    e = p.get("_chain_entry") or {}
    entry_cc = _country(e) if e else _country(p)
    exit_cc = str(p.get("_exit_country") or _country(p) or "").upper()
    fe = _code_to_flag(entry_cc) or _brand_country(entry_cc)
    fx = _code_to_flag(exit_cc) or _brand_country(exit_cc)
    code = _brand_country(exit_cc)
    spd = _speed(p)
    return f"{prefix} | {fe}→{fx} {code} {num:03d} | {spd:.2f} Mb/s"


def _build_chain_yaml(
    chains: list[dict[str, Any]],
    name_prefix: str,
    group_prefix: str,
    service_split: bool = True,
) -> str:
    """Подписка только из цепей.

    Одна группа на всё + (если цепей >= 2 и service_split) отдельные
    группы для видео и Telegram. Разделение не режет резервирование:
    обе группы содержат ВСЕ цепи, но стартуют с разных выходов —
    видео с самого быстрого, Telegram со сдвигом на половину списка.
    Так трафик не складывается в один выходной IP-паттерн.

    Готовые RU-релеи идут без dialer-proxy. Собранные цепи — с
    dialer-proxy на вход. Входы лежат в proxies как служебные цели
    и в группы не входят.
    """
    entries: dict[tuple, dict[str, Any]] = {}
    for c in chains:
        e = c.get("_chain_entry")
        if e is not None:
            entries.setdefault(_key(e), e)

    entry_names: dict[tuple, str] = {}
    proxies: list[dict[str, Any]] = []
    for i, (k, e) in enumerate(entries.items(), 1):
        name = _entry_name(e, name_prefix, i)
        entry_names[k] = name
        ce = _clean_proxy(e)
        ce["name"] = name
        ce["udp"] = True
        proxies.append(ce)

    chain_names: list[str] = []
    counters: dict[str, int] = {}
    for c in chains:
        exit_cc = str(c.get("_exit_country") or _country(c) or "").upper()
        counters[exit_cc] = counters.get(exit_cc, 0) + 1
        name = _chain_name(c, name_prefix, counters[exit_cc])
        cleaned = _clean_proxy(c)
        cleaned["name"] = name
        cleaned["udp"] = True
        e = c.get("_chain_entry")
        if e is not None:
            cleaned["dialer-proxy"] = entry_names[_key(e)]
        proxies.append(cleaned)
        chain_names.append(name)

    def _fallback(gname: str, members: list[str]) -> dict[str, Any]:
        return {
            "name": gname,
            "type": "fallback",
            "proxies": list(members),
            "url": "https://www.youtube.com/generate_204",
            "interval": 180,
            "lazy": True,
            "timeout": 5000,
            "max-failed-times": 3,
            "expected-status": 204,
        }

    groups: list[dict[str, Any]] = [_fallback(group_prefix, chain_names)]
    rules = list(BASE_RULES)

    split_on = bool(service_split) and len(chain_names) >= 2
    if split_on:
        video_group = f"{group_prefix} Video"
        tg_group = f"{group_prefix} TG"
        shift = max(1, len(chain_names) // 2)
        tg_order = chain_names[shift:] + chain_names[:shift]
        groups.append(_fallback(video_group, chain_names))
        groups.append(_fallback(tg_group, tg_order))
        for d in VIDEO_DOMAINS:
            rules.append(f"DOMAIN-SUFFIX,{d},{video_group}")
        for d in TELEGRAM_DOMAINS:
            rules.append(f"DOMAIN-SUFFIX,{d},{tg_group}")
        for cidr in TELEGRAM_CIDR:
            rules.append(f"IP-CIDR,{cidr},{tg_group},no-resolve")

    rules.append(f"MATCH,{group_prefix}")

    conf: dict[str, Any] = {
        "mode": "rule",
        "unified-delay": True,
        "tcp-concurrent": True,
        "keep-alive-idle": 60,
        "keep-alive-interval": 15,
        "disable-keep-alive": False,
        "profile": {"store-selected": True, "store-fake-ip": True},
        "dns": DNS_CONFIG,
        "sniffer": SNIFFER_CONFIG,
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": rules,
    }
    logger.info(
        f"[chain] '{group_prefix}': групп={len(groups)}, "
        f"правил={len(rules)}, разделение по сервисам="
        f"{'да' if split_on else 'нет'}"
    )
    return yaml.dump(
        conf,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
        width=4096,
    )


async def run_chain_stage(
    config: dict[str, Any],
    checked: list[dict[str, Any]],
    alive: list[dict[str, Any]],
    chain_profiles: list[dict[str, Any]],
    is_github: bool,
    brand_prefix: str,
    result: Any,
) -> None:
    cfg = config.get("chain", {}) or {}
    if not chain_profiles:
        logger.info("[chain] цепных профилей нет — пропуск")
        return

    conc = int(
        cfg.get("concurrent_github" if is_github else "concurrent_pc",
                12 if is_github else 6)
    )
    svc_timeout = float(cfg.get("service_timeout_sec", 8))
    services = _chain_services(config, svc_timeout)

    entries = await select_entries(checked, alive, cfg)
    if not entries:
        logger.warning("[chain] RU-входов нет — цепные подписки пропущены")
        return
    entry_countries = {
        str(c).strip().upper()
        for c in (cfg.get("entry_countries") or ["RU"]) if c
    }
    exits = select_exits(checked, cfg, entry_countries)
    if not exits:
        logger.warning("[chain] зарубежных выходов нет — цепные подписки пропущены")
        return

    from core.singbox import set_anti_dpi
    set_anti_dpi(config.get("anti_dpi", {}) or {})

    ready: list[dict[str, Any]] = []
    if bool(cfg.get("exit_probe_enabled", True)):
        await _detect_exit_countries(list(entries) + list(exits), cfg, conc)
        # Зарубежный вход, который сам выходит в RU, нам не нужен.
        exits = [
            x for x in exits
            if str(x.get("_exit_country") or "XX").upper() != "RU"
        ]
        if not exits:
            logger.warning("[chain] после exit-пробы выходов не осталось")
            return
        if bool(cfg.get("ready_chains_enabled", True)):
            ready = [
                e for e in entries
                if str(e.get("_exit_country") or "").upper() not in ("", "RU")
                and _svc_ok(e)
            ]
            if ready:
                logger.info(
                    f"[chain] готовые RU-релеи: {len(ready)} "
                    f"(RU-IP → зарубежный выход, берём напрямую)"
                )

    # Умные пары: сначала top-N выходов. Если 0 — не сдаёмся, а пробуем
    # top-входов × ВСЕ выходы. Иначе пустые подписки в пик, когда top-3
    # выхода случайно не пробиваются, а остальные могли бы.
    if bool(cfg.get("smart_pairs", True)) and len(exits) > 1:
        kept = await _probe_entries_with_exits(
            entries, exits, cfg, services, conc
        )
        if not kept:
            wider_n = int(cfg.get("probe_wider_entries", 25))
            wider_cfg = dict(cfg)
            wider_cfg["probe_exits"] = len(exits)
            logger.warning(
                f"[chain] top-проба дала 0 — расширяем: "
                f"{min(wider_n, len(entries))} входов × все {len(exits)} выходов"
            )
            kept = await _probe_entries_with_exits(
                entries[:wider_n], exits, wider_cfg, services, conc
            )
        if kept:
            entries = kept
        else:
            logger.warning(
                "[chain] и расширенная проба дала 0 — полный перебор пропускаем"
            )
            if not ready:
                for prof in chain_profiles:
                    logger.warning(f"[profiles] '{prof['path']}' пуст — пропуск")
                return
            entries = []

    pairs = build_pairs(entries, exits, cfg) if entries else []
    tested: list[dict[str, Any]] = []
    if pairs:
        logger.info(
            f"[chain] пар={len(pairs)}, воркеров={conc}, timeout={svc_timeout:g}s"
        )
        tested = await service_check_all(
            pairs, services, concurrent=conc,
            scfg={"retry_on_connect_error": True},
        )
    pair_good = [c for c in tested if _svc_ok(c)]
    good = pair_good + ready
    logger.info(
        f"[chain] пары прошли ≥1 сервис: {len(pair_good)}/{len(tested)}; "
        f"готовые RU-релеи: {len(ready)}"
    )
    if not good:
        for prof in chain_profiles:
            logger.warning(f"[profiles] '{prof['path']}' пуст — пропуск")
        return

    if bool(cfg.get("measure_speed", True)):
        st = config.get("speed_test", {}) or {}
        cap = int(cfg.get("speed_max_chains", 200))
        target = good[:cap]
        logger.info(f"[chain] speed-test: {len(target)} цепей")
        await speed_test_all(
            target,
            test_urls=cfg.get("test_urls") or st.get("test_urls") or [],
            timeout=float(cfg.get("speed_timeout_sec", 60)),
            concurrent=conc,
            retest_count=int(cfg.get("speed_retest_count", 2)),
            retest_pause_seconds=float(cfg.get("speed_retest_pause_seconds", 2)),
            min_bytes=int(
                cfg.get("min_measure_bytes", st.get("min_measure_bytes", 300000))
            ),
            peak_window_sec=float(
                cfg.get("peak_window_seconds", st.get("peak_window_seconds", 0.3))
            ),
            warmup_bytes=int(cfg.get("warmup_bytes", 1_000_000)),
            warmup_sec=float(cfg.get("warmup_sec", 0.0)),
            skip_slow_start_check=True,  # 2 хопа: slow-start объективно медленнее
        )
        logger.info(
            f"[chain] скорость дали: {sum(1 for c in good if _speed(c) > 0)}"
            f"/{len(good)}"
        )

    if bool(cfg.get("hold_enabled", True)):
        hcfg = dict(config.get("hold_test", {}) or {})
        hcfg["probe_timeout_sec"] = float(cfg.get("hold_probe_timeout_sec", 12))
        hcfg["min_ok_ratio"] = float(cfg.get("hold_min_ok_ratio", 0.6))
        hcfg["max_gap_sec"] = float(cfg.get("hold_max_gap_sec", 90))
        cap = int(cfg.get("hold_max_chains", 150))
        target = sorted(good, key=_speed, reverse=True)[:cap]
        logger.info(f"[chain] hold-test: {len(target)} цепей")
        try:
            from core.hold_test import hold_test_all
            await hold_test_all(target, services, hcfg=hcfg)
            logger.info(
                f"[chain] hold прошли: "
                f"{sum(1 for c in target if c.get('_hold_ok'))}/{len(target)}"
            )
        except Exception as e:
            logger.warning(f"[chain] hold-test не удался: {e}")

    max_lat = config.get("thresholds", {}).get("max_service_latency_ms")
    for prof in chain_profiles:
        path = prof["path"]
        gprefix = prof.get("group_prefix", prof.get("name", path))
        required = prof.get("required_services") or []
        min_spd = float(prof.get("min_speed_mbps", 0))
        sel: list[dict[str, Any]] = []
        excluded_by_speed = 0
        for c in good:
            svc = c.get("_services") or {}
            if not all(svc.get(r, {}).get("ok") for r in required):
                continue
            if max_lat is not None and any(
                (svc.get(r, {}).get("ms", 0) or 0) > max_lat for r in required
            ):
                continue
            if prof.get("require_hold") and not c.get("_hold_ok"):
                continue
            if _speed(c) < min_spd:
                excluded_by_speed += 1
                continue
            sel.append(c)
        sel.sort(key=_speed, reverse=True)
        logger.info(
            f"Профиль '{path}' ({'+'.join(required)}) min_speed={min_spd:g}: "
            f"{len(sel)} серверов [chains]"
            + (
                f", отсеяно по скорости: {excluded_by_speed}"
                if excluded_by_speed else ""
            )
        )
        if not sel:
            logger.warning(f"[profiles] '{path}' пуст — пропуск")
            continue
        result.yaml_subscriptions[path] = _build_chain_yaml(
            sel, name_prefix=brand_prefix, group_prefix=gprefix,
            service_split=bool(cfg.get("service_split", True)),
        )
        result.counts[path] = len(sel)
        logger.info(
            f"[profiles] '{path}': {len(sel)} записей (уникальных {len(sel)})"
        )
        logger.info(f"[hiddify] '{path}': пропущено (karing_only)")