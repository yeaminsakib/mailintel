"""
core/maptiles.py
OpenStreetMap tiles for a small map around one point.

The map is drawn from the standard 256-pixel OSM tiles, so it needs no web page,
no JavaScript and no WebGL.  Only the tile numbers (which follow from the
coordinates) are sent to the tile server, never an IP or anything from a mail.
Tiles are kept in memory, so zooming back and forth does not fetch them again.
"""
from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass

import requests

TILE = 256
TILE_URL = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
USER_AGENT = "MailIntel/1.0 (desktop e-mail forensics tool)"   # the OSM tile policy asks for one
MIN_ZOOM, MAX_ZOOM = 2, 17
ATTRIBUTION = "© OpenStreetMap contributors"


def world_pixel(lat: float, lon: float, zoom: int) -> tuple[float, float]:
    """Web-Mercator pixel of a point on the whole-world map at ``zoom``."""
    lat = max(min(lat, 85.0511), -85.0511)
    n = TILE * 2 ** zoom
    x = (lon + 180.0) / 360.0 * n
    rad = math.radians(lat)
    y = (1.0 - math.log(math.tan(rad) + 1.0 / math.cos(rad)) / math.pi) / 2.0 * n
    return x, y


@dataclass(frozen=True)
class TilePlace:
    z: int
    x: int          # tile number (already wrapped around the date line)
    y: int
    left: int       # where the tile goes in the picture
    top: int


def tile_plan(lat: float, lon: float, zoom: int, width: int, height: int) -> list[TilePlace]:
    """The tiles that cover a ``width`` x ``height`` picture centred on the point."""
    cx, cy = world_pixel(lat, lon, zoom)
    x0, y0 = cx - width / 2, cy - height / 2
    count = 2 ** zoom
    places = []
    for ty in range(math.floor(y0 / TILE), math.floor((y0 + height - 1) / TILE) + 1):
        if not 0 <= ty < count:
            continue                                   # above the north or below the south edge
        for tx in range(math.floor(x0 / TILE), math.floor((x0 + width - 1) / TILE) + 1):
            places.append(TilePlace(zoom, tx % count, ty, round(tx * TILE - x0), round(ty * TILE - y0)))
    return places


class TileFetcher:
    """Downloads tiles (with the user's lookup time-out) and keeps them in memory."""

    def __init__(self, timeout: float | None = None) -> None:
        if timeout is None:
            from core import settings

            timeout = float(settings.get("lookup_timeout"))
        self._timeout = timeout
        self._session = requests.Session()
        self._session.headers["User-Agent"] = USER_AGENT
        self._cache: dict[tuple[int, int, int], bytes] = {}

    def __call__(self, z: int, x: int, y: int) -> bytes:
        key = (z, x, y)
        if key not in self._cache:
            resp = self._session.get(TILE_URL.format(z=z, x=x, y=y), timeout=self._timeout)
            resp.raise_for_status()
            if not resp.headers.get("Content-Type", "").startswith("image/"):
                raise ValueError("the tile server did not answer with a picture")
            self._cache[key] = resp.content
        return self._cache[key]


def fetch_tiles(places: list[TilePlace], fetch: Callable[[int, int, int], bytes]) -> list[tuple[TilePlace, bytes]]:
    """Every tile of the plan; raises the first error so the window can say why the map is missing."""
    return [(p, fetch(p.z, p.x, p.y)) for p in places]
