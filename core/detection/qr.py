"""
core/detection/qr.py
Read QR codes from pictures (offline, with Pillow and NumPy only).

Made for what mails contain: QR codes drawn by a computer, at any size, also
turned, coloured or placed inside a larger picture.  Photos of a QR code taken at
an angle are often not readable here.  Nothing is opened or downloaded: the
result is only the text that is written in the code.

Steps: black/white picture -> the three corner squares -> the grid of modules ->
undo the mask -> repair damaged bytes (Reed-Solomon) -> text.  (ISO/IEC 18004)
"""
from __future__ import annotations

import io
import itertools
import logging
from functools import lru_cache
from typing import Any

import numpy as np

logger = logging.getLogger(__name__)

MAX_PIXELS = 40_000_000      # larger pictures are not opened (memory)
_WORK_SIZE = 1400            # longest side while searching
_MIN_SIDE = 42               # smaller than two pixels per module of the smallest code
_MAX_FINDERS = 12

# number of error-correction bytes per block and of blocks, versions 1-40, for L, M, Q, H
_EC_PER_BLOCK = (
    (7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
     28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
     26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28),
    (13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30,
     28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28,
     30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
)
_BLOCKS = (
    (1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
     8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25),
    (1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
     17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49),
    (1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20,
     23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68),
    (1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25,
     25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81),
)
_LEVEL_OF_BITS = {1: 0, 0: 1, 3: 2, 2: 3}            # format bits -> row of the tables
_ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"


class _UnreadableError(Exception):
    """This place of the picture is not a readable QR code."""


# ---------------------------------------------------------------------------
# Public
# ---------------------------------------------------------------------------

def read_qr_codes(data: bytes) -> list[str]:
    """The texts of all QR codes in a picture file (empty list: none, or not readable)."""
    from PIL import Image

    try:
        with Image.open(io.BytesIO(data)) as picture:
            width, height = picture.size
            if width * height > MAX_PIXELS or min(width, height) < _MIN_SIDE:
                return []
            rgba = picture.convert("RGBA")
        paper = Image.new("RGBA", rgba.size, "white")
        grey = Image.alpha_composite(paper, rgba).convert("L")
        if max(grey.size) > _WORK_SIZE:
            grey.thumbnail((_WORK_SIZE, _WORK_SIZE))
        elif max(grey.size) < 400:                         # tiny codes: give every module more pixels
            grey = grey.resize((grey.width * 3, grey.height * 3), Image.Resampling.BICUBIC)
        return read_qr_array(np.asarray(grey))
    except Exception as exc:  # noqa: BLE001 - a broken picture must never stop the scan
        logger.debug("Picture not read: %s", exc)
        return []


def read_qr_array(grey: np.ndarray) -> list[str]:
    """Like :func:`read_qr_codes` for a grey picture (0 = black)."""
    low, high = float(grey.min()), float(grey.max())
    if high - low < 40:
        return []
    found: list[str] = []
    dark = grey < (low + high) / 2
    for image in (dark, ~dark):                            # also light codes on a dark background
        for text in _read(image):
            if text not in found:
                found.append(text)
        if found:
            break
    return found


# ---------------------------------------------------------------------------
# Finding the code in the picture
# ---------------------------------------------------------------------------

def _finder_rows(dark: np.ndarray) -> np.ndarray:
    """Centres of 1:1:3:1:1 dark/light runs in every row: array of (row, x, module size)."""
    height, width = dark.shape
    padded = np.zeros((height, width + 2), dtype=np.int8)
    padded[:, 1:-1] = dark
    change = np.diff(padded, axis=1)
    rows, edges = np.nonzero(change)                       # dark starts, dark ends, dark starts, ...
    if len(rows) < 6:
        return np.empty((0, 3))
    first = np.arange(len(rows) - 5)
    runs = np.stack([edges[first + i + 1] - edges[first + i] for i in range(5)], axis=1).astype(float)
    ok = (rows[first] == rows[first + 5]) & (change[rows[first], edges[first]] > 0)
    module = runs.sum(axis=1) / 7
    ok &= module >= 1
    slack = module * 0.6 + 0.4
    for i, parts in enumerate((1, 1, 3, 1, 1)):
        ok &= np.abs(runs[:, i] - parts * module) <= slack * (1.5 if parts == 3 else 1)
    picked = first[ok]
    centre = edges[picked + 2] + runs[ok][:, 2] / 2 - 0.5
    return np.stack([rows[picked].astype(float), centre, module[ok]], axis=1)


def _finders(dark: np.ndarray) -> list[tuple[float, float, float]]:
    """Corner squares as ``(x, y, module)``: seen along rows and along columns."""
    across = _finder_rows(dark)
    down = _finder_rows(dark.T)
    if not len(across) or not len(down):
        return []
    if len(across) > 4000:                                 # a picture full of noise: look at a part of the rows
        across = across[:: len(across) // 4000 + 1]
    groups: list[list[float]] = []                         # x, y, module, count
    order = np.argsort(down[:, 0], kind="stable")
    down = down[order]
    for row, x, module in across:
        first, last = np.searchsorted(down[:, 0], (x - module, x + module + 1e-9))
        part = down[first:last]
        near = part[(np.abs(part[:, 1] - row) <= module * 1.6) & (np.abs(part[:, 2] - module) <= module * 0.5 + 0.5)]
        if not len(near):
            continue
        y = float(near[:, 1].mean())
        size = (module + float(near[:, 2].mean())) / 2
        for group in groups:
            if abs(group[0] - x) <= size * 2 and abs(group[1] - y) <= size * 2:
                n = group[3]
                group[0], group[1] = (group[0] * n + x) / (n + 1), (group[1] * n + y) / (n + 1)
                group[2], group[3] = (group[2] * n + size) / (n + 1), n + 1
                break
        else:
            if len(groups) < 200:
                groups.append([float(x), y, size, 1])
    groups.sort(key=lambda g: -g[3])
    return [(g[0], g[1], g[2]) for g in groups[:_MAX_FINDERS]]


def _read(dark: np.ndarray) -> list[str]:
    finders = _finders(dark)
    texts: list[str] = []
    used: set[int] = set()
    options: list[tuple[Any, ...]] = []
    for trio in itertools.combinations(range(len(finders)), 3):
        modules = [finders[i][2] for i in trio]
        if max(modules) > min(modules) * 1.6:
            continue
        for corner in range(3):                            # the top-left square has the right angle
            a = np.array(finders[trio[corner]][:2])
            b = np.array(finders[trio[(corner + 1) % 3]][:2])
            c = np.array(finders[trio[(corner + 2) % 3]][:2])
            side1, side2 = b - a, c - a
            len1, len2 = float(np.hypot(*side1)), float(np.hypot(*side2))
            if min(len1, len2) < 9 * min(modules) or max(len1, len2) > 1.25 * min(len1, len2):
                continue
            angle = abs(float(side1 @ side2)) / (len1 * len2)
            if angle > 0.2:
                continue
            if side1[0] * side2[1] - side1[1] * side2[0] < 0:
                b, c = c, b
            options.append((angle + abs(len1 - len2) / max(len1, len2), trio, a, b, c, sum(modules) / 3))
    options.sort(key=lambda o: o[0])
    for _, trio, a, b, c, module in options[:60]:
        if used & set(trio):
            continue
        text = _read_at(dark, a, b, c, module)
        if text is not None:
            used |= set(trio)
            if text not in texts:
                texts.append(text)
    return texts


def _read_at(dark: np.ndarray, top_left: np.ndarray, top_right: np.ndarray, bottom_left: np.ndarray,
             module: float) -> str | None:
    side = (float(np.hypot(*(top_right - top_left))) + float(np.hypot(*(bottom_left - top_left)))) / 2
    # in a turned picture the runs are longer than a module (up to 1 / cos 45)
    direction = (top_right - top_left) / max(side, 1.0)
    module *= max(abs(float(direction[0])), abs(float(direction[1])))
    guess = (side / module + 7 - 17) / 4
    for version in sorted(range(1, 41), key=lambda v: abs(v - guess))[:7]:
        try:
            return _decode_grid(_sample(dark, top_left, top_right, bottom_left, 17 + 4 * version))
        except _UnreadableError:
            continue
    return None


def _sample(dark: np.ndarray, top_left: np.ndarray, top_right: np.ndarray, bottom_left: np.ndarray,
            size: int) -> np.ndarray:
    """Read the colour at the centre of every module."""
    right, down = (top_right - top_left) / (size - 7), (bottom_left - top_left) / (size - 7)
    col, row = np.meshgrid(np.arange(size) - 3.0, np.arange(size) - 3.0)
    x = np.rint(top_left[0] + col * right[0] + row * down[0]).astype(int)
    y = np.rint(top_left[1] + col * right[1] + row * down[1]).astype(int)
    if x.min() < 0 or y.min() < 0 or x.max() >= dark.shape[1] or y.max() >= dark.shape[0]:
        raise _UnreadableError
    grid = dark[y, x]
    timing = np.arange(8, size - 8) % 2 == 0
    if (grid[6, 8:size - 8] != timing).mean() > 0.2 or (grid[8:size - 8, 6] != timing).mean() > 0.2:
        raise _UnreadableError                             # the dotted lines do not fit: wrong size
    return grid


# ---------------------------------------------------------------------------
# From modules to text
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1)
def _formats() -> dict[int, int]:
    """Every valid format code (with its check bits) -> its 5 data bits."""
    codes = {}
    for data in range(32):
        rest = data << 10
        for bit in range(14, 9, -1):
            if rest >> bit & 1:
                rest ^= 0x537 << (bit - 10)
        codes[(data << 10 | rest) ^ 0x5412] = data
    return codes


def _format(grid: np.ndarray) -> int:
    n = len(grid)
    places = (
        [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8),
         (1, 8), (0, 8)],
        [(n - 1, 8), (n - 2, 8), (n - 3, 8), (n - 4, 8), (n - 5, 8), (n - 6, 8), (n - 7, 8), (8, n - 8), (8, n - 7),
         (8, n - 6), (8, n - 5), (8, n - 4), (8, n - 3), (8, n - 2), (8, n - 1)],
    )
    best = (99, 0)
    for copy in places:
        value = 0
        for r, c in copy:
            value = value << 1 | int(grid[r, c])
        for code, data in _formats().items():
            best = min(best, ((code ^ value).bit_count(), data))
    if best[0] > 3:
        raise _UnreadableError
    return best[1]


def _alignment(version: int) -> list[int]:
    if version == 1:
        return []
    count = version // 7 + 2
    step = 26 if version == 32 else (version * 4 + count * 2 + 1) // (count * 2 - 2) * 2
    return sorted([6] + [version * 4 + 10 - i * step for i in range(count - 1)])


@lru_cache(maxsize=40)
def _reserved(version: int) -> np.ndarray:
    """Modules that carry no data."""
    n = 17 + 4 * version
    out = np.zeros((n, n), dtype=bool)
    out[:9, :9] = out[:9, n - 8:] = out[n - 8:, :9] = True
    out[6, :] = out[:, 6] = True
    centres = _alignment(version)
    for r in centres:
        for c in centres:
            if (r, c) not in ((6, 6), (6, n - 7), (n - 7, 6)):
                out[r - 2:r + 3, c - 2:c + 3] = True
    if version >= 7:
        out[:6, n - 11:n - 8] = out[n - 11:n - 8, :6] = True
    return out


def _unmask(grid: np.ndarray, mask: int) -> np.ndarray:
    r, c = np.indices(grid.shape)
    product = r * c
    rest = ((r + c) % 2, r % 2, c % 3, (r + c) % 3, (r // 2 + c // 3) % 2, product % 2 + product % 3,
            (product % 2 + product % 3) % 2, ((r + c) % 2 + product % 3) % 2)[mask]
    return grid ^ (rest == 0)


def _decode_grid(grid: np.ndarray) -> str:
    version = (len(grid) - 17) // 4
    form = _format(grid)
    level, mask = _LEVEL_OF_BITS[form >> 3], form & 7
    plain, reserved = _unmask(grid, mask), _reserved(version)
    n = len(grid)
    bits: list[int] = []
    upwards = True
    col = n - 1
    while col > 0:
        if col == 6:
            col -= 1
        for row in range(n - 1, -1, -1) if upwards else range(n):
            for c in (col, col - 1):
                if not reserved[row, c]:
                    bits.append(int(plain[row, c]))
        upwards = not upwards
        col -= 2
    data = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits) - 7, 8)]
    return _text(_repair_blocks(data, version, level), version)


def _repair_blocks(data: list[int], version: int, level: int) -> bytes:
    blocks, extra = _BLOCKS[level][version - 1], _EC_PER_BLOCK[level][version - 1]
    total = len(data)
    short_blocks = blocks - total % blocks
    short = total // blocks - extra
    parts: list[list[int]] = [[] for _ in range(blocks)]
    at = 0
    for i in range(short + 1):
        for b in range(blocks):
            if i < short or b >= short_blocks:
                parts[b].append(data[at])
                at += 1
    for _ in range(extra):
        for b in range(blocks):
            parts[b].append(data[at])
            at += 1
    return b"".join(bytes(_repair(part, extra)[:-extra]) for part in parts)


# -- Reed-Solomon over GF(256) ------------------------------------------------

def _tables() -> tuple[list[int], list[int]]:
    exp, log = [0] * 512, [0] * 256
    x = 1
    for i in range(255):
        exp[i], log[x] = x, i
        x = x << 1 ^ (0x11D if x & 0x80 else 0)
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_EXP, _LOG = _tables()


def _mul(a: int, b: int) -> int:
    return _EXP[_LOG[a] + _LOG[b]] if a and b else 0


def _eval(poly: list[int], x: int) -> int:
    """Value at *x*; the first coefficient belongs to the highest power."""
    value = 0
    for coefficient in poly:
        value = _mul(value, x) ^ coefficient
    return value


def _repair(block: list[int], extra: int) -> list[int]:
    syndromes = [_eval(block, _EXP[i]) for i in range(extra)]
    if not any(syndromes):
        return block
    # Berlekamp-Massey: the error locator, lowest power first
    locator, previous = [1], [1]
    length, shift, last = 0, 1, 1
    for n in range(extra):
        delta = syndromes[n]
        for i in range(1, length + 1):
            if i < len(locator):
                delta ^= _mul(locator[i], syndromes[n - i])
        if delta == 0:
            shift += 1
            continue
        factor = _EXP[(_LOG[delta] - _LOG[last]) % 255]
        changed = locator + [0] * max(0, len(previous) + shift - len(locator))
        for i, coefficient in enumerate(previous):
            changed[i + shift] ^= _mul(factor, coefficient)
        if 2 * length <= n:
            previous, last, length, shift = locator, delta, n + 1 - length, 1
        else:
            shift += 1
        locator = changed
    while locator and locator[-1] == 0:
        locator.pop()
    errors = len(locator) - 1
    if errors > extra // 2:
        raise _UnreadableError
    places = [p for p in range(len(block)) if _eval(locator[::-1], _EXP[(255 - p) % 255]) == 0]
    if len(places) != errors:
        raise _UnreadableError
    # Forney: how much each wrong byte is off
    evaluator = [0] * extra
    for i, s in enumerate(syndromes):
        for j, coefficient in enumerate(locator):
            if i + j < extra:
                evaluator[i + j] ^= _mul(s, coefficient)
    fixed = list(block)
    for p in places:
        inverse = _EXP[(255 - p) % 255]
        below = 0
        for i in range(1, len(locator), 2):
            below ^= _mul(locator[i], _EXP[(_LOG[inverse] * (i - 1)) % 255])
        if below == 0:
            raise _UnreadableError
        above = _mul(_eval(evaluator[::-1], inverse), _EXP[p % 255])
        fixed[len(block) - 1 - p] ^= _mul(above, _EXP[(255 - _LOG[below]) % 255])
    if any(_eval(fixed, _EXP[i]) for i in range(extra)):
        raise _UnreadableError
    return fixed


class _Bits:
    def __init__(self, data: bytes) -> None:
        self._bits = "".join(f"{byte:08b}" for byte in data)
        self._at = 0

    def left(self) -> int:
        return len(self._bits) - self._at

    def take(self, count: int) -> int:
        if count > self.left():
            raise _UnreadableError
        value = int(self._bits[self._at:self._at + count], 2)
        self._at += count
        return value


def _decoded(raw: bytes, encoding: str) -> str:
    for name in (encoding, "utf-8", "latin-1"):
        try:
            if name:
                return raw.decode(name)
        except (UnicodeDecodeError, LookupError):
            continue
    return ""


def _text(data: bytes, version: int) -> str:
    bits = _Bits(data)
    take = bits.take
    size = 0 if version <= 9 else 1 if version <= 26 else 2
    out: list[str] = []
    encoding = ""
    while bits.left() >= 4:
        mode = take(4)
        if mode == 0:
            break
        if mode == 4:                                      # bytes
            count = take((8, 16, 16)[size])
            out.append(_decoded(bytes(take(8) for _ in range(count)), encoding))
        elif mode == 1:                                    # digits
            count = take((10, 12, 14)[size])
            for _ in range(count // 3):
                out.append(f"{take(10):03d}")
            if count % 3:
                out.append(f"{take(7):02d}" if count % 3 == 2 else f"{take(4):d}")
        elif mode == 2:                                    # capital letters and digits
            count = take((9, 11, 13)[size])
            for _ in range(count // 2):
                pair = take(11)
                if pair >= 45 * 45:
                    raise _UnreadableError
                out.append(_ALNUM[pair // 45] + _ALNUM[pair % 45])
            if count % 2:
                out.append(_ALNUM[take(6) % 45])
        elif mode == 8:                                    # Japanese
            for _ in range(take((8, 10, 12)[size])):
                value = take(13)
                value = (value // 0xC0 << 8) + value % 0xC0
                value += 0x8140 if value < 0x1F00 else 0xC140
                out.append(value.to_bytes(2, "big").decode("shift_jis", "replace"))
        elif mode == 7:                                    # which alphabet the bytes use
            first = take(8)
            if first & 0x80:
                first = (first & 0x1F) << 16 | take(16) if first & 0x40 else (first & 0x3F) << 8 | take(8)
            encoding = {3: "latin-1", 20: "shift_jis", 25: "utf-16-be", 26: "utf-8"}.get(first, "")
        elif mode == 3:                                    # one part of several codes
            take(16)
        elif mode == 9:
            take(8)
        elif mode != 5:
            raise _UnreadableError
    text = "".join(out).strip()
    if not text:
        raise _UnreadableError
    return text
