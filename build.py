#!/usr/bin/env python3
"""Сборка списка k45-ips-v2.

Всё считается только стандартной библиотекой Python 3 (3.10+).
При любой ошибке уже опубликованные k45ip.txt / k45ip.dat не трогаются.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
COUNTRY_CODE = "K45"
MAX_CHANGE_PERCENT = 20.0
MAX_SOURCE_BYTES = 32 * 1024 * 1024
FETCH_ATTEMPTS = 3
FETCH_TIMEOUT = 60
USER_AGENT = "k45-ips-v2-builder/1.0 (+https://github.com/guardedkas/k45-ips-v2)"
RIPE_RU_URL = "https://stat.ripe.net/data/country-resource-list/data.json?resource=RU&v4_format=prefix"

# Официальные публичные диапазоны GitHub из https://api.github.com/meta.
# Категории actions/actions_macos намеренно не берём: это пул машин
# GitHub Actions (около 29 млн адресов), не нужный для работы сайта.
GITHUB_META_CATEGORIES = (
    "hooks",
    "web",
    "shared_ingress",
    "api",
    "git",
    "github_enterprise_importer",
    "packages",
    "pages",
    "importer",
    "codespaces",
    "copilot",
)

# IANA special-purpose / непубличные диапазоны. Вычитаются и из IPv4, и из IPv6.
BOGONS = [
    # IPv4
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
    # IPv6
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:2::/48",
    "2001:10::/28",
    "2001:20::/28",
    "2001:db8::/32",
    "3fff::/20",
    "5f00::/16",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
]

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Interval = tuple[int, int]


class BuildError(RuntimeError):
    """Ошибка сборки, при которой рабочие файлы не должны меняться."""


def log(message: str) -> None:
    print(message, flush=True)


# ---------------------------------------------------------------------------
# Интервальная арифметика (одна семья адресов = IPv4 или IPv6)
# ---------------------------------------------------------------------------


def to_intervals(networks: list[Network], version: int) -> list[Interval]:
    spans = [
        (int(net.network_address), int(net.broadcast_address))
        for net in networks
        if net.version == version
    ]
    return merge_intervals(spans)


def merge_intervals(spans: list[Interval]) -> list[Interval]:
    """Объединяет пересекающиеся И соседние интервалы."""
    if not spans:
        return []
    merged: list[Interval] = []
    for lo, hi in sorted(spans):
        if merged and lo <= merged[-1][1] + 1:
            if hi > merged[-1][1]:
                merged[-1] = (merged[-1][0], hi)
        else:
            merged.append((lo, hi))
    return merged


def subtract_intervals(include: list[Interval], exclude: list[Interval]) -> list[Interval]:
    """Возвращает include минус exclude; пересечения режутся на части."""
    result: list[Interval] = []
    j = 0
    for lo, hi in include:
        cur = lo
        while j < len(exclude) and exclude[j][1] < cur:
            j += 1
        k = j
        while k < len(exclude) and exclude[k][0] <= hi:
            ex_lo, ex_hi = exclude[k]
            if ex_lo > cur:
                result.append((cur, min(hi, ex_lo - 1)))
            if ex_hi + 1 > cur:
                cur = ex_hi + 1
            if cur > hi:
                break
            k += 1
        if cur <= hi:
            result.append((cur, hi))
    return result


def intersect_size(a: list[Interval], b: list[Interval]) -> int:
    i = j = 0
    total = 0
    while i < len(a) and j < len(b):
        lo = max(a[i][0], b[j][0])
        hi = min(a[i][1], b[j][1])
        if lo <= hi:
            total += hi - lo + 1
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return total


def intervals_to_networks(spans: list[Interval], version: int) -> list[Network]:
    cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    out: list[Network] = []
    for lo, hi in spans:
        out.extend(ipaddress.summarize_address_range(cls(lo), cls(hi)))
    return out


def any_intersection(networks: list[Network], spans: list[Interval]) -> bool:
    for net in networks:
        a = int(net.network_address)
        b = int(net.broadcast_address)
        for lo, hi in spans:
            if hi < a:
                continue
            if lo > b:
                break
            return True
    return False


# ---------------------------------------------------------------------------
# Разбор и загрузка списков
# ---------------------------------------------------------------------------


def parse_cidr_text(text: str, *, strict: bool = False) -> tuple[list[Network], list[str]]:
    """Строки-CIDR; пустые и строки-комментарии (#, //) пропускаются.

    Возвращает (сети, первые несколько нераспознанных строк). Для источников
    мусорные строки просто игнорируются, но их количество попадает в manifest;
    если не распознано ни одной сети — источник считается пустым.
    """
    networks: list[Network] = []
    ignored: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        try:
            net = ipaddress.ip_network(line, strict=strict)
        except ValueError:
            if len(ignored) < 5:
                ignored.append(line[:120])
            continue
        networks.append(net)
    return networks, ignored


def parse_github_meta(text: str) -> tuple[list[Network], list[str]]:
    """Разбирает ответ https://api.github.com/meta.

    Берутся только перечисленные выше IP-категории; actions/actions_macos
    и не-CIDR списки вроде domains/ssh_keys игнорируются. Изменение формата
    или пропажа ожидаемой категории останавливает сборку, чтобы старые
    файлы не остались без обновления незаметно.
    """
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BuildError(f"GitHub meta: не удалось разобрать JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise BuildError("GitHub meta: ожидался JSON-объект")
    networks: list[Network] = []
    for key in GITHUB_META_CATEGORIES:
        values = payload.get(key)
        if not isinstance(values, list) or not values:
            raise BuildError(
                f"GitHub meta: категория «{key}» отсутствует, пуста или не является списком"
            )
        for raw in values:
            if not isinstance(raw, str):
                raise BuildError(f"GitHub meta: в категории «{key}» не строка: {raw!r}")
            try:
                networks.append(ipaddress.ip_network(raw, strict=True))
            except ValueError as exc:
                raise BuildError(
                    f"GitHub meta: в категории «{key}» неверный CIDR «{raw}»: {exc}"
                ) from exc
    return networks, []


def load_extra_file(path: Path) -> list[Network]:
    """Ручной файл: любая ошибка в строке останавливает сборку."""
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8-sig")
    networks: list[Network] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        try:
            networks.append(ipaddress.ip_network(line, strict=True))
        except ValueError as exc:
            raise BuildError(f"{path.name}:{lineno}: неверный CIDR «{line}»: {exc}") from exc
    return networks


def load_network_file(path: Path) -> list[Network]:
    """Чтение уже опубликованного k45ip.txt (для сравнения с прошлым запуском)."""
    networks, ignored = parse_cidr_text(
        path.read_text(encoding="utf-8-sig"), strict=True
    )
    if ignored:
        raise BuildError(
            f"{path.name}: найдены неверные строки (например, «{ignored[0]}»); "
            "нужна ручная проверка"
        )
    return networks


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch_bytes(url: str, *, label: str) -> bytes:
    last_error: Exception | None = None
    for attempt in range(1, FETCH_ATTEMPTS + 1):
        try:
            headers = {"User-Agent": USER_AGENT}
            token = os.environ.get("GITHUB_TOKEN", "").strip()
            if token and urllib.parse.urlsplit(url).hostname == "api.github.com":
                headers["Authorization"] = f"Bearer {token}"
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as response:
                status = getattr(response, "status", 200)
                if status != 200:
                    raise BuildError(f"HTTP {status}")
                data = response.read(MAX_SOURCE_BYTES + 1)
            if len(data) > MAX_SOURCE_BYTES:
                raise BuildError(f"ответ больше {MAX_SOURCE_BYTES} байт")
            if not data:
                raise BuildError("пустой ответ")
            return data
        except Exception as exc:  # сеть, HTTP, таймаут
            last_error = exc
            if attempt < FETCH_ATTEMPTS:
                log(f"  {label}: попытка {attempt} не удалась ({exc}); повтор...")
                time.sleep(2 ** (attempt - 1))
    raise BuildError(f"не удалось скачать {label} ({url}): {last_error}")


def load_sources() -> list[dict]:
    path = ROOT / "sources.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BuildError(f"не читается sources.json: {exc}") from exc
    if not isinstance(data, list) or not data:
        raise BuildError("sources.json должен быть непустым списком")
    seen: set[str] = set()
    for item in data:
        if not isinstance(item, dict):
            raise BuildError("sources.json: каждая запись должна быть объектом")
        for field in ("key", "name", "url"):
            if not isinstance(item.get(field), str) or not item[field].strip():
                raise BuildError(f"sources.json: отсутствует поле {field}")
        if not item["url"].startswith("https://"):
            raise BuildError(f"sources.json: URL должен начинаться с https:// ({item['name']})")
        if item["key"] in seen:
            raise BuildError(f"sources.json: повторяется ключ {item['key']}")
        seen.add(item["key"])
        if item.get("required") is not True:
            raise BuildError(
                f"sources.json: все источники обязательные (required: true) — {item['name']}"
            )
        source_format = item.get("format", "text")
        if source_format not in ("text", "github-meta"):
            raise BuildError(
                f"sources.json: неизвестный format {source_format!r} — {item['name']}"
            )
    return data


def collect_sources(sources: list[dict]) -> tuple[list[Network], list[dict]]:
    all_networks: list[Network] = []
    report: list[dict] = []
    for item in sources:
        log(f"Скачиваю {item['name']} ...")
        raw = fetch_bytes(item["url"], label=item["name"])
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise BuildError(f"{item['name']}: ответ не в UTF-8: {exc}") from exc
        if item.get("format", "text") == "github-meta":
            networks, ignored = parse_github_meta(text)
        else:
            networks, ignored = parse_cidr_text(text, strict=False)
        if not networks:
            raise BuildError(f"{item['name']}: не найдено ни одной сети (источник пуст)")
        too_wide = [
            n
            for n in networks
            if (n.version == 4 and n.prefixlen < 8)
            or (n.version == 6 and n.prefixlen < 16)
        ]
        if too_wide:
            raise BuildError(
                f"{item['name']}: подозрительно широкий префикс {too_wide[0]} — "
                "сборка остановлена"
            )
        v4 = sum(1 for n in networks if n.version == 4)
        v6 = len(networks) - v4
        log(f"  получено: {len(networks)} сетей (IPv4 {v4}, IPv6 {v6})")
        report.append(
            {
                "key": item["key"],
                "name": item["name"],
                "url": item["url"],
                "status": "ok",
                "entries": len(networks),
                "ipv4_entries": v4,
                "ipv6_entries": v6,
                "ignored_lines": len(ignored),
                "bytes": len(raw),
                "sha256": sha256_hex(raw),
            }
        )
        all_networks.extend(networks)
    return all_networks, report


def fetch_ru_networks() -> tuple[list[Network], dict]:
    log("Скачиваю российские диапазоны RIPE ...")
    raw = fetch_bytes(RIPE_RU_URL, label="RIPE RU")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BuildError(f"RIPE RU: не удалось разобрать JSON: {exc}") from exc
    if payload.get("status") != "ok":
        raise BuildError(f"RIPE RU: API вернул status={payload.get('status')!r}")
    resources = payload.get("data", {}).get("resources", {})
    v4_raw = resources.get("ipv4") or []
    v6_raw = resources.get("ipv6") or []
    if not v4_raw:
        raise BuildError("RIPE RU: пустой список российских IPv4-диапазонов")
    networks: list[Network] = []
    ignored = 0
    for prefix in list(v4_raw) + list(v6_raw):
        try:
            networks.append(ipaddress.ip_network(str(prefix), strict=False))
        except ValueError:
            ignored += 1
    if ignored:
        raise BuildError(f"RIPE RU: не удалось разобрать {ignored} префиксов")
    v4 = sum(1 for n in networks if n.version == 4)
    v6 = len(networks) - v4
    log(f"  получено: IPv4 {v4} префиксов, IPv6 {v6} префиксов")
    meta = {
        "url": RIPE_RU_URL,
        "ipv4_prefixes": v4,
        "ipv6_prefixes": v6,
        "bytes": len(raw),
    }
    return networks, meta


def bogon_networks() -> list[Network]:
    return [ipaddress.ip_network(p, strict=True) for p in BOGONS]


# ---------------------------------------------------------------------------
# Сборка итогового набора
# ---------------------------------------------------------------------------


def make_final_networks(
    source_networks: list[Network],
    extra_vpn: list[Network],
    extra_direct: list[Network],
    exclusion_networks: list[Network],
) -> tuple[list[Network], list[Network], dict[int, int]]:
    """Возвращает (итоговые сети, extra-vpn в исключениях, удалённые direct)."""
    final: list[Network] = []
    bad_extra: list[Network] = []
    direct_removed: dict[int, int] = {4: 0, 6: 0}
    for version in (4, 6):
        exclusions = to_intervals(exclusion_networks, version)
        extra_vpn_v = [n for n in extra_vpn if n.version == version]
        extra_direct_v = [n for n in extra_direct if n.version == version]
        if any_intersection(extra_vpn_v, exclusions):
            for net in extra_vpn_v:
                if any_intersection([net], exclusions):
                    bad_extra.append(net)
        base = subtract_intervals(to_intervals(source_networks, version), exclusions)
        combined = merge_intervals(base + to_intervals(extra_vpn_v, version))
        direct = to_intervals(extra_direct_v, version)
        direct_removed[version] = intersect_size(combined, direct)
        result = subtract_intervals(combined, direct)
        final.extend(intervals_to_networks(result, version))
    return final, bad_extra, direct_removed


def network_sort_key(net: Network) -> tuple[int, int, int]:
    return (net.version, int(net.network_address), net.prefixlen)


def stats_for(networks: list[Network]) -> dict:
    v4 = [n for n in networks if n.version == 4]
    v6 = [n for n in networks if n.version == 6]
    v6_addresses = sum(n.num_addresses for n in v6)
    return {
        "total_cidrs": len(networks),
        "ipv4_cidrs": len(v4),
        "ipv6_cidrs": len(v6),
        "ipv4_addresses": sum(n.num_addresses for n in v4),
        "ipv6_addresses": v6_addresses,
        "ipv6_64_equivalent": round(v6_addresses / (1 << 64), 3),
    }


# ---------------------------------------------------------------------------
# Форматы вывода: txt и v2ray dat (GeoIPList protobuf)
# ---------------------------------------------------------------------------


def networks_to_text(networks: list[Network]) -> bytes:
    ordered = sorted(networks, key=network_sort_key)
    return ("\n".join(str(n) for n in ordered) + "\n").encode("ascii")


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            byte |= 0x80
        out.append(byte)
        if not value:
            return bytes(out)


def _field_bytes(number: int, payload: bytes) -> bytes:
    return _varint((number << 3) | 2) + _varint(len(payload)) + payload


def _field_varint(number: int, value: int) -> bytes:
    return _varint((number << 3) | 0) + _varint(value)


def encode_geoip_dat(country_code: str, networks: list[Network]) -> bytes:
    """GeoIPList{GeoIP{country_code=1, cidr=2{CIDR{ip=1,prefix=2}}}}."""
    cidrs = bytearray()
    for net in sorted(networks, key=network_sort_key):
        payload = _field_bytes(1, net.network_address.packed) + _field_varint(2, net.prefixlen)
        cidrs += _field_bytes(2, payload)
    body = _field_bytes(1, country_code.encode("ascii")) + bytes(cidrs)
    return _field_bytes(1, body)


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise ValueError("обрыв varint")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7
        if shift > 63:
            raise ValueError("слишком длинный varint")


def _iter_fields(data: bytes):
    offset = 0
    while offset < len(data):
        tag, offset = _read_varint(data, offset)
        field_number = tag >> 3
        wire_type = tag & 7
        if wire_type == 0:
            value, offset = _read_varint(data, offset)
        elif wire_type == 2:
            length, offset = _read_varint(data, offset)
            value = data[offset : offset + length]
            if len(value) != length:
                raise ValueError("обрыв поля")
            offset += length
        else:
            raise ValueError(f"неожиданный wire type {wire_type}")
        yield field_number, wire_type, value


def parse_geoip_dat(data: bytes) -> tuple[str | None, list[Network]]:
    """Контрольный разбор нашего же dat: код страны и множество сетей."""
    code: str | None = None
    networks: list[Network] = []
    for field_number, wire_type, entry in _iter_fields(data):
        if field_number != 1 or wire_type != 2:
            raise ValueError("неожиданное поле GeoIPList")
        entry_code: str | None = None
        for fn, wt, value in _iter_fields(entry):
            if fn == 1 and wt == 2:
                entry_code = bytes(value).decode("ascii")
            elif fn == 2 and wt == 2:
                ip_bytes: bytes | None = None
                prefix: int | None = None
                for cfn, cwt, cvalue in _iter_fields(value):
                    if cfn == 1 and cwt == 2:
                        ip_bytes = bytes(cvalue)
                    elif cfn == 2 and cwt == 0:
                        prefix = cvalue
                if ip_bytes is None or prefix is None:
                    raise ValueError("неполный CIDR в dat")
                address = ipaddress.ip_address(ip_bytes)
                networks.append(ipaddress.ip_network((address, prefix), strict=False))
            else:
                raise ValueError("неожиданное поле GeoIP")
        if entry_code is None:
            raise ValueError("в GeoIP нет кода страны")
        if code is not None:
            raise ValueError("ожидалась одна запись GeoIP")
        code = entry_code
    return code, networks


# ---------------------------------------------------------------------------
# Основной сценарий
# ---------------------------------------------------------------------------


def env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def change_percent(old: int, new: int) -> float | None:
    if old == 0:
        return 0.0 if new == 0 else None
    return (new - old) / old * 100.0


def atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def main() -> int:
    allow_large_change = env_flag("ALLOW_LARGE_CHANGE")
    sources = load_sources()
    source_networks, source_report = collect_sources(sources)
    ru_networks, ru_report = fetch_ru_networks()
    exclusion_networks = ru_networks + bogon_networks()

    extra_vpn = load_extra_file(ROOT / "extra-vpn.txt")
    extra_direct = load_extra_file(ROOT / "extra-direct.txt")
    log(f"extra-vpn: {len(extra_vpn)} сетей; extra-direct: {len(extra_direct)} сетей")

    final_networks, bad_extra, direct_removed = make_final_networks(
        source_networks, extra_vpn, extra_direct, exclusion_networks
    )
    if bad_extra:
        sample = ", ".join(str(n) for n in bad_extra[:5])
        raise BuildError(
            "extra-vpn.txt содержит адреса из российских или служебных диапазонов: "
            f"{sample}{' ...' if len(bad_extra) > 5 else ''}. "
            "Уберите их — иначе сборка не продолжится."
        )

    # Контрольная проверка: после вычитания ничего запрещённого не осталось.
    for version in (4, 6):
        final_spans = to_intervals(final_networks, version)
        if intersect_size(final_spans, to_intervals(exclusion_networks, version)):
            raise BuildError("внутренняя ошибка: в итоговом списке остались RU/служебные адреса")
        if intersect_size(final_spans, to_intervals(extra_direct, version)):
            raise BuildError("внутренняя ошибка: в итоговый список попал extra-direct")
    dedup = {str(n) for n in final_networks}
    if len(dedup) != len(final_networks):
        raise BuildError("внутренняя ошибка: в итоговом списке есть дубликаты")
    if not final_networks:
        raise BuildError("итоговый список пуст — публикация остановлена")

    stats = stats_for(final_networks)
    text_bytes = networks_to_text(final_networks)
    dat_bytes = encode_geoip_dat(COUNTRY_CODE, final_networks)
    parsed_code, parsed_nets = parse_geoip_dat(dat_bytes)
    if parsed_code != COUNTRY_CODE or set(parsed_nets) != set(final_networks):
        raise BuildError("контрольный разбор dat не совпал с итоговым списком")
    if set(ipaddress.ip_network(line) for line in text_bytes.decode("ascii").splitlines()) != set(
        final_networks
    ):
        raise BuildError("контрольный разбор txt не совпал с итоговым списком")

    # Сравнение с предыдущей публикацией.
    previous_path = ROOT / "k45ip.txt"
    previous_stats: dict | None = None
    change: dict | None = None
    if previous_path.exists():
        previous = load_network_file(previous_path)
        previous_stats = stats_for(previous)
        v4_percent = change_percent(previous_stats["ipv4_addresses"], stats["ipv4_addresses"])
        v6_percent = change_percent(previous_stats["ipv6_addresses"], stats["ipv6_addresses"])
        large = False
        for value in (v4_percent, v6_percent):
            if value is None or abs(value) > MAX_CHANGE_PERCENT:
                large = True
        change = {
            "ipv4_percent": None if v4_percent is None else round(v4_percent, 2),
            "ipv6_percent": None if v6_percent is None else round(v6_percent, 2),
            "large": large,
            "allowed": allow_large_change,
        }
        if large and not allow_large_change:
            raise BuildError(
                "итоговый список изменился больше чем на "
                f"{MAX_CHANGE_PERCENT:.0f}% по числу адресов "
                f"(IPv4: {change['ipv4_percent']} %, IPv6: {change['ipv6_percent']} %). "
                "Файлы не изменены. Если это ожидаемо — запустите workflow вручную "
                "с галочкой allow_large_change."
            )

    manifest = {
        "name": "k45-ips-v2",
        "description": "Очищенный список IPv4/IPv6 для маршрутизации через VPN",
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "country_code": COUNTRY_CODE,
        "sha256": sha256_hex(text_bytes),
        "sha256_dat": sha256_hex(dat_bytes),
        "statistics": {
            "total_cidrs": stats["total_cidrs"],
            "ipv4_cidrs": stats["ipv4_cidrs"],
            "ipv6_cidrs": stats["ipv6_cidrs"],
            "ipv4_addresses": stats["ipv4_addresses"],
            "ipv6_addresses": str(stats["ipv6_addresses"]),
            "ipv6_64_equivalent": stats["ipv6_64_equivalent"],
        },
        "previous": None
        if previous_stats is None
        else {
            "ipv4_addresses": previous_stats["ipv4_addresses"],
            "ipv6_addresses": str(previous_stats["ipv6_addresses"]),
            "total_cidrs": previous_stats["total_cidrs"],
        },
        "change": change,
        "sources": source_report,
        "exclusions": {
            "ripe_ru": ru_report,
            "bogon_prefixes": len(BOGONS),
        },
        "extras": {
            "extra_vpn_prefixes": len(extra_vpn),
            "extra_direct_prefixes": len(extra_direct),
            "direct_removed_ipv4_addresses": direct_removed[4],
            "direct_removed_ipv6_addresses": str(direct_removed[6]),
        },
        "safety": {
            "max_change_percent": MAX_CHANGE_PERCENT,
            "large_change_override_used": bool(change and change["large"] and allow_large_change),
        },
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    atomic_write(ROOT / "k45ip.txt", text_bytes)
    atomic_write(ROOT / "k45ip.dat", dat_bytes)
    atomic_write(ROOT / "manifest.json", manifest_bytes)

    log("")
    log("Готово. Итог:")
    log(f"  CIDR всего: {stats['total_cidrs']} (IPv4 {stats['ipv4_cidrs']}, IPv6 {stats['ipv6_cidrs']})")
    log(f"  IPv4-адресов: {stats['ipv4_addresses']:,}".replace(",", " "))
    log(f"  IPv6-адресов: {stats['ipv6_addresses']} (~{stats['ipv6_64_equivalent']} /64)")
    log(f"  sha256(k45ip.txt): {sha256_hex(text_bytes)}")
    if change is not None:
        log(
            "  изменение к прошлой публикации: "
            f"IPv4 {change['ipv4_percent']} %, IPv6 {change['ipv6_percent']} %"
        )
    log("Записаны k45ip.txt, k45ip.dat, manifest.json")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BuildError as exc:
        print(f"ОШИБКА: {exc}", file=sys.stderr, flush=True)
        print("Рабочие файлы не изменены.", file=sys.stderr, flush=True)
        sys.exit(1)
