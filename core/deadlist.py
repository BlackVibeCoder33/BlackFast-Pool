"""Статический список мёртвых узлов и накопление статистики проверок.

Список формируется разовой калибровочной серией прогонов и хранится
в репозитории..Regularные прогоны только читают его и отсекают узлы,
которые ни разу не показали реальную скорость.
"""
import ipaddress
import json
import time
from pathlib import Path
from typing import Any

from loguru import logger


def _key(proxy: dict[str, Any]) -> str:
    return f"{proxy.get('server')}:{proxy.get('port')}"


def _subnet(server: Any) -> str | None:
    """Возвращает /24 для IPv4, иначе None (домены не трогаем)."""
    try:
        ip = ipaddress.ip_address(str(server))
    except ValueError:
        return None
    if ip.version != 4:
        return None
    return ".".join(str(ip).split(".")[:3]) + ".0/24"


def load_deadlist(path: Path) -> dict[str, Any]:
    empty = {"servers": [], "subnets": []}
    if not path.exists():
        logger.info(f"[deadlist] файл не найден: {path} — фильтр пропущен")
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        logger.warning(f"[deadlist] не прочитать {path}: {e}")
        return empty
    if not isinstance(data, dict):
        return empty
    ts = float(data.get("generated_at", 0) or 0)
    age_days = int((time.time() - ts) / 86400) if ts else -1
    logger.info(
        f"[deadlist] загружен: {len(data.get('servers') or [])} узлов, "
        f"{len(data.get('subnets') or [])} подсетей, возраст {age_days} дн."
    )
    return {
        "servers": list(data.get("servers") or []),
        "subnets": list(data.get("subnets") or []),
    }


def filter_dead(
    proxies: list[dict[str, Any]],
    deadlist: dict[str, Any],
) -> list[dict[str, Any]]:
    servers = set(deadlist.get("servers") or [])
    subnets = set(deadlist.get("subnets") or [])
    if not servers and not subnets:
        return proxies
    result: list[dict[str, Any]] = []
    for p in proxies:
        if _key(p) in servers:
            continue
        sn = _subnet(p.get("server"))
        if sn and sn in subnets:
            continue
        result.append(p)
    removed = len(proxies) - len(result)
    if removed:
        logger.info(
            f"[deadlist] отсеяно {removed} мёртвых узлов "
            f"(осталось {len(result)})"
        )
    return result


def record_results(
    checked: list[dict[str, Any]],
    history_path: Path,
) -> None:
    """Накапливает по каждому узлу: tests / svc / speed / best.

    Вызывается только в локальном режиме во время калибровки.
    """
    try:
        if history_path.exists():
            data = json.loads(history_path.read_text(encoding="utf-8"))
        else:
            data = {}
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    servers = data.setdefault("servers", {})
    now = time.time()
    for p in checked:
        k = _key(p)
        e = servers.get(k) or {"tests": 0, "svc": 0, "speed": 0, "best": 0.0}
        e["tests"] = int(e.get("tests", 0)) + 1
        if any(v.get("ok") for v in (p.get("_services") or {}).values()):
            e["svc"] = int(e.get("svc", 0)) + 1
        sp = float(p.get("_speed_mbps", 0) or 0)
        if sp > 0:
            e["speed"] = int(e.get("speed", 0)) + 1
            e["best"] = round(max(float(e.get("best", 0) or 0), sp), 2)
        e["last"] = now
        e["type"] = str(p.get("type") or "?")
        servers[k] = e
    data["updated_at"] = now
    history_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        history_path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        logger.info(f"[deadlist] история обновлена: {len(servers)} узлов")
    except Exception as e:
        logger.warning(f"[deadlist] не записать историю {history_path}: {e}")


def build_deadlist(
    history_path: Path,
    out_path: Path,
    min_tests: int = 4,
    subnet_threshold: int = 5,
) -> dict[str, int]:
    """Собирает узлы, которые ни разу не дали скорость при >= min_tests проверках."""
    if not history_path.exists():
        logger.error(f"[deadlist] история не найдена: {history_path}")
        return {"servers": 0, "subnets": 0}
    try:
        data = json.loads(history_path.read_text(encoding="utf-8"))
    except Exception as e:
        logger.error(f"[deadlist] история битая: {e}")
        return {"servers": 0, "subnets": 0}
    servers = data.get("servers") or {}
    dead: list[str] = []
    alive_subnets: set[str] = set()
    dead_subnet_count: dict[str, int] = {}
    for k, e in servers.items():
        tests = int(e.get("tests", 0))
        speed = int(e.get("speed", 0))
        sn = _subnet(k.rsplit(":", 1)[0])
        if speed > 0:
            if sn:
                alive_subnets.add(sn)
            continue
        if tests < min_tests:
            continue
        dead.append(k)
        if sn:
            dead_subnet_count[sn] = dead_subnet_count.get(sn, 0) + 1
    subnets = [
        sn
        for sn, cnt in dead_subnet_count.items()
        if cnt >= subnet_threshold and sn not in alive_subnets
    ]
    payload = {
        "generated_at": time.time(),
        "min_tests": min_tests,
        "subnet_threshold": subnet_threshold,
        "servers": sorted(dead),
        "subnets": sorted(subnets),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    logger.info(
        f"[deadlist] записано {len(dead)} узлов, {len(subnets)} подсетей → {out_path}"
    )
    return {"servers": len(dead), "subnets": len(subnets)}