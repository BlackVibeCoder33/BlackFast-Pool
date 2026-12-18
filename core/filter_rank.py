import re
from typing import Any

from loguru import logger


_JUNK_NAME_WORDS = {
    "channel", "free", "all", "server", "vpn", "node",
    "config", "unlimited", "join", "telegram", "proxy",
    "keys", "net", "network", "direct", "fast", "new",
    "premium", "upgrade", "best", "top", "super", "our",
}


def _code_to_flag(code: str) -> str:
    """ISO-код страны → эмодзи-флаг."""
    if not code or len(code) != 2 or not code.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code.upper())


def _is_junk_name(name: str) -> bool:
    n = name.strip()
    if not n:
        return True
    # Совсем короткое без букв (?, !, →)
    if len(n) < 4 and not any(c.isalpha() for c in n):
        return True
    # Нет ни латинских/кириллических букв, ни цифр — только эмодзи/спецсимволы
    if not re.search(r"[a-zA-Zа-яА-ЯёЁ0-9]", n):
        return True
    # Телеграм-хендлы, ссылки, каналы
    if "@" in n or "t.me" in n.lower() or "telegram" in n.lower():
        return True
    # Все значимые слова имени — мусорные ("Channel", "All", "OurChannel")
    words = re.findall(r"[a-zA-Zа-яА-ЯёЁ]+", n.lower())
    if words and all(w in _JUNK_NAME_WORDS for w in words):
        return True
    # Одно латинское/кириллическое слово без разделителей — бренд канала,
    # а не адрес сервера: "EPODONIOS", "surfboardv2ray", "OurChannel"
    if (
        len(words) == 1
        and not re.search(r"[.:/_\- ]", n)
        and len(words[0]) >= 5
    ):
        return True
    # Бренд с подчёркиванием и мусорным словом: "Alfred_Config", "Capital_NET"
    if "_" in n and any(w in _JUNK_NAME_WORDS for w in words):
        return True
    return False


def filter_and_rank(
    proxies: list[dict[str, Any]],
    required_services: list[str],
    min_speed_mbps: float,
) -> list[dict[str, Any]]:
    passed: list[dict[str, Any]] = []
    for p in proxies:
        svc = p.get("_services", {})
        if not all(svc.get(req, {}).get("ok") for req in required_services):
            continue
        if p.get("_speed_mbps", 0) < min_speed_mbps:
            continue
        passed.append(p)
    logger.info(
        f"Фильтр ({'+'.join(required_services)}): {len(passed)} из {len(proxies)}"
    )
    return passed


def build_profiles(
    proxies: list[dict[str, Any]],
    profiles: list[dict[str, Any]],
    min_speed_mbps: float,
    max_service_latency_ms: float | None = None,
    thresholds_by_type: dict[str, dict[str, Any]] | None = None,
    verbose: bool = True,
    ignore_hold: bool = False,
    max_servers: int = 0,
    default_require_hold: bool = False,
) -> dict[str, list[dict[str, Any]]]:
    thresholds_by_type = thresholds_by_type or {}
    result: dict[str, list[dict[str, Any]]] = {}
    for profile in profiles:
        path = profile["path"]
        required = profile["required_services"]
        profile_min_speed = float(profile.get("min_speed_mbps", min_speed_mbps))
        # РФ-имя больше не повод выбрасывать: RU-вход с зарубежным выходом —
        # это и есть обход. Кто не ходит наружу, отсеется service-check'ом.
        allow_russian = bool(profile.get("allow_russian", True))
        require_hold = bool(profile.get("require_hold", default_require_hold))
        exclude_patterns = [
            str(x).lower()
            for x in profile.get("exclude_name_contains", [])
            if x
        ]
        exclude_geo = [str(x).lower() for x in profile.get("exclude_geo", [])]
        exclude_geo_iso = {
            g.upper() for g in exclude_geo if len(g) == 2 and g.isalpha()
        }
        # Фильтрация по типу протокола на уровне профиля.
        # Если include_types не задан — фильтр не применяется.
        include_types = {
            str(t).strip().lower()
            for t in (profile.get("include_types") or [])
            if t
        }
        selected: list[dict[str, Any]] = []
        excluded_by_pattern = 0
        excluded_russian = 0
        excluded_by_latency = 0
        excluded_by_geo = 0
        excluded_by_type = 0
        excluded_by_hold = 0
        for p in proxies:
            if p.get("_is_russian") and not allow_russian:
                excluded_russian += 1
                continue
            # В профилях с include_types пропускаем все остальные протоколы.
            if include_types:
                ptype = str(p.get("type") or "").strip().lower()
                if ptype not in include_types:
                    excluded_by_type += 1
                    continue
            if exclude_geo:
                # Собираем все имена дублей (их сохраняет _dedupe в _all_names),
                # чтобы гео-подсказка из «мёртвого» дубля не терялась.
                all_names = p.get("_all_names") or []
                if not all_names:
                    all_names = [p.get("name") or ""]
                all_names = [str(n).lower() for n in all_names if n]

                # Ищем целые слова/флаги, а не подстроки.
                # Иначе "US" совпадает с "Australia", "Belarus", "Cyprus" и т.д.
                # Для флагов emoji оставляем прямое вхождение.
                def _has_geo_match(name: str) -> bool:
                    for geo in exclude_geo:
                        if len(geo) <= 4:
                            # Короткие коды ищем как отдельные слова
                            import re as _re
                            if _re.search(rf"\b{_re.escape(geo)}\b", name):
                                return True
                            # Для флагов emoji - прямое вхождение
                            if not geo.isalnum() and geo in name:
                                return True
                        else:
                            if geo in name:
                                return True
                    return False

                if any(_has_geo_match(n) for n in all_names):
                    excluded_by_geo += 1
                    continue
                # Гео-детект по IP: если _country_code известен и совпадает
                # с ISO-кодом из exclude_geo — исключаем. Закрывает
                # «скрытых американцев» с нейтральными именами.
                country = (p.get("_country_code") or "").upper()
                if country and country in exclude_geo_iso:
                    excluded_by_geo += 1
                    continue
            svc = p.get("_services", {})
            if not all(svc.get(req, {}).get("ok") for req in required):
                continue
            if p.get("_speed_mbps", 0) < profile_min_speed:
                continue
            # Порог задержки до сервиса: свой для каждого типа прокси,
            # если задан в thresholds_by_type, иначе — глобальный.
            ptype = p.get("type") or ""
            type_overrides = thresholds_by_type.get(ptype) or {}
            effective_max_lat = type_overrides.get(
                "max_service_latency_ms", max_service_latency_ms
            )
            if effective_max_lat is not None:
                too_slow = False
                for req in required:
                    ms = svc.get(req, {}).get("ms", 0) or 0
                    if ms > effective_max_lat:
                        too_slow = True
                        break
                if too_slow:
                    excluded_by_latency += 1
                    continue
            if exclude_patterns:
                haystack = f"{p.get('name') or ''} {p.get('server') or ''}".lower()
                if any(pat in haystack for pat in exclude_patterns):
                    excluded_by_pattern += 1
                    continue
            # Hold-фильтр: сервер прошёл всё, но не удержал соединение.
            if require_hold and not ignore_hold and not p.get("_hold_ok"):
                excluded_by_hold += 1
                continue
            selected.append(p)

        if max_servers and len(selected) > max_servers:
            selected = sort_by_speed(selected)[:max_servers]

        result[path] = selected
        if not verbose:
            continue
        sources: dict[str, int] = {}
        for p in selected:
            s = p.get("_source") or "unknown"
            sources[s] = sources.get(s, 0) + 1
        source_str = ", ".join(f"{k}={v}" for k, v in sources.items())
        # Восстанавливаем строку с исключениями
        excluded_str = ""
        if excluded_by_pattern:
            excluded_str += f", исключено по фильтру: {excluded_by_pattern}"
        if excluded_russian:
            excluded_str += f", исключено РФ: {excluded_russian}"
        if excluded_by_latency:
            excluded_str += f", исключено по задержке: {excluded_by_latency}"
        if excluded_by_geo:
            excluded_str += f", исключено по гео: {excluded_by_geo}"
        if excluded_by_type:
            excluded_str += f", исключено по типу (include_types={sorted(include_types)}): {excluded_by_type}"
        logger.info(
            f"Профиль '{path}' ({'+'.join(required)}) "
            f"min_speed={profile_min_speed:g}"
            f"{' +РФ' if allow_russian else ''}: "
            f"{len(selected)} серверов [{source_str}]{excluded_str}"
        )
    if not verbose:
        return result
    # Источники, не давшие ни одного сервера ни в один профиль.
    all_sources: set[str] = set()
    for p in proxies:
        s = p.get("_source")
        if s:
            all_sources.add(s)
    used_sources: set[str] = set()
    for selected in result.values():
        for p in selected:
            s = p.get("_source")
            if s:
                used_sources.add(s)
    dead_sources = sorted(all_sources - used_sources)
    if dead_sources:
        logger.warning(
            f"[sources] мертвые источники (0 серверов ни в один профиль): "
            f"{', '.join(dead_sources)}"
        )
    return result


def ensure_unique_names(proxies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[str, int] = {}
    for p in proxies:
        base = (p.get("name") or "").strip()

        # Мусорные имена («Channel», «Free», «?», «✨») заменяем на
        # «{флаг} {код} {server}:{port}» — так в Karing сразу видно,
        # что это за сервер. Гео берём из _country_code (geoip.py).
        if _is_junk_name(base):
            code = str(p.get("_country_code") or "").upper()
            flag = _code_to_flag(code) if code else ""
            server = str(p.get("server") or "?")
            port = p.get("port") or "?"
            prefix = f"{flag} {code}".strip() if code else "Server"
            base = f"{prefix} {server}:{port}"

        if not base:
            base = "Server"

        if base not in seen:
            seen[base] = 0
            p["name"] = base
            continue

        # Коллизия: сначала пробуем [server:port]. Если это тоже
        # коллизия (тот же сервер с разными client-fingerprint) —
        # добавляем fp в суффикс, чтобы имена гарантированно различались.
        seen[base] += 1
        candidate = f"{base} [{p.get('server')}:{p.get('port')}]"
        if candidate not in seen:
            seen[candidate] = 0
            p["name"] = candidate
            continue
        seen[candidate] += 1
        fp = str(p.get("client-fingerprint") or "default")
        p["name"] = f"{candidate} [{fp}]"
    return proxies


def sort_alphabetically(proxies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(proxies, key=lambda p: (p.get("name") or "").lower())

def sort_by_speed(proxies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Сортирует прокси по убыванию скорости с бонусами за стабильность,
    протокол и пинг.
    
    Приоритеты для РФ под ТСПУ:
    - Trojan: ×1.8 (хорошо маскируется под обычный HTTPS)
    - Reality-VLESS: ×2.0 (лучший обход)
    - Обычный VLESS: ×1.5
    - VMess/SS: ×0.5 (штраф — часто блокируются в пик)
    
    Бонус за низкий пинг (европейские серверы ближе к РФ):
    - <100ms: ×1.5
    - 100-200ms: ×1.2
    - >300ms: ×0.8 (штраф для US/Asia)
    """
    def _key(p: dict[str, Any]) -> float:
        speed = float(p.get("_speed_mbps", 0) or 0)
        streak = int(p.get("_success_streak", 0) or 0)
        stability_bonus = 1.0 + 0.03 * min(streak, 10)
        
        # Приоритет протоколов для РФ (Reality > Trojan > VLESS > VMess/SS)
        ptype = str(p.get("type") or "").lower()
        is_reality = bool(p.get("reality-opts") or {})
        
        if ptype == "vless" and is_reality:
            protocol_bonus = 2.0  # Reality-vless — лучший для ТСПУ
        elif ptype == "trojan":
            protocol_bonus = 1.8  # Trojan хорошо маскируется
        elif ptype == "vless":
            protocol_bonus = 1.5  # Обычный vless
        elif ptype in ("vmess", "ss"):
            protocol_bonus = 0.5  # Штраф для vmess/ss
        else:
            protocol_bonus = 1.0
        
        # Бонус за низкий пинг (европейские серверы)
        ping = float(p.get("_tcp_ping_ms", 1000) or 1000)
        if ping < 100:
            ping_bonus = 1.5  # <100ms — отлично (Европа)
        elif ping < 200:
            ping_bonus = 1.2  # 100-200ms — хорошо
        elif ping < 300:
            ping_bonus = 1.0  # 200-300ms — нормально
        else:
            ping_bonus = 0.8  # >300ms — штраф (US/Asia)
        
        return speed * stability_bonus * protocol_bonus * ping_bonus
    return sorted(proxies, key=_key, reverse=True)

_SPORTS_CODES: dict[str, str] = {
    "NL": "NED", "DE": "GER", "US": "USA", "GB": "GBR", "RU": "RUS",
    "HK": "HKG", "FR": "FRA", "ES": "ESP", "IT": "ITA", "PL": "POL",
    "SE": "SWE", "CH": "SUI", "AT": "AUT", "BE": "BEL", "BR": "BRA",
    "CA": "CAN", "FI": "FIN", "NO": "NOR", "DK": "DEN", "IE": "IRL",
    "PT": "POR", "CZ": "CZE", "TR": "TUR", "UA": "UKR", "KZ": "KAZ",
    "JP": "JPN", "KR": "KOR", "SG": "SGP", "AU": "AUS", "NZ": "NZL",
    "IN": "IND", "CN": "CHN", "TW": "TWN", "AE": "UAE", "IL": "ISR",
    "ZA": "RSA", "EE": "EST", "LV": "LAT", "LT": "LTU", "RO": "ROU",
    "BG": "BUL", "HU": "HUN", "GR": "GRE", "HR": "CRO", "RS": "SRB",
    "SK": "SVK", "SI": "SLO", "MD": "MDA", "BY": "BLR", "GE": "GEO",
    "AM": "ARM", "AZ": "AZE", "UZ": "UZB", "KG": "KGZ", "TH": "THA",
    "VN": "VIE", "MY": "MAS", "ID": "INA", "PH": "PHI", "AR": "ARG",
    "CL": "CHI", "MX": "MEX", "CO": "COL", "PE": "PER", "EG": "EGY",
    "NG": "NGR", "KE": "KEN", "IS": "ISL", "LU": "LUX", "MT": "MLT",
    "CY": "CYP", "AL": "ALB", "MK": "MKD", "BA": "BIH", "ME": "MNE",
    "XK": "KOS", "LI": "LIE", "MC": "MON", "AD": "AND", "SM": "SMR",
    "SA": "KSA", "QA": "QAT", "KW": "KUW", "OM": "OMA", "BH": "BHR",
    "JO": "JOR", "LB": "LBN", "IQ": "IRQ", "IR": "IRI", "PK": "PAK",
    "BD": "BAN", "LK": "SRI", "NP": "NEP", "MM": "MYA", "KH": "CAM",
    "LA": "LAO", "MN": "MGL", "MO": "MAC", "PA": "PAN", "CR": "CRC",
    "EC": "ECU", "UY": "URU", "PY": "PAR", "BO": "BOL", "VE": "VEN",
    "DO": "DOM", "GT": "GUA", "CU": "CUB", "JM": "JAM", "TT": "TRI",
    "BS": "BAH", "PR": "PUR", "MA": "MAR", "TN": "TUN", "DZ": "ALG",
}


def _brand_country(code: str) -> str:
    """ISO-2 → спортивный код (NED/GER). Нет в таблице — оставляем ISO-2."""
    c = (code or "").strip().upper()
    if not c or len(c) != 2 or not c.isalpha():
        return "UNK"
    return _SPORTS_CODES.get(c, c)


def apply_brand_names(
    proxies: list[dict[str, Any]],
    prefix: str = "BVC33",
) -> list[dict[str, Any]]:
    """Имена вида 'BVC33 | 🇳🇱 NED 001 | 28.52 Mb/s'.

    Номер = ранг сервера внутри страны в ТЕКУЩЕМ прогоне.
    Список должен быть уже отсортирован по скорости (sort_by_speed),
    тогда USA 001 — самый быстрый сервер США в этой подписке.
    Реестр между прогонами не используется: номера не растут за историю.
    Страна берётся из GeoIP (_country_code); если не определена — UNK.
    Модифицирует список in-place.
    """
    counters: dict[str, int] = {}
    for p in proxies:
        code = _brand_country(str(p.get("_country_code") or ""))
        num = counters.get(code, 0) + 1
        counters[code] = num
        speed = float(p.get("_speed_mbps", 0) or 0)
        flag = _code_to_flag(str(p.get("_country_code") or ""))
        label = f"{flag} {code}" if flag else code
        name = f"{prefix} | {label} {num:03d} | {speed:.2f} Mb/s"
        if p.get("_alt_fp_of"):
            fp = str(p.get("client-fingerprint") or "default")
            name = f"{name} [{fp}]"
        p["name"] = name
    return proxies