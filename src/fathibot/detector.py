"""Impersonation detection via Unicode/Persian name normalization and perceptual image hashing."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

import imagehash
from PIL import Image, UnidentifiedImageError
from rapidfuzz import fuzz

SUPPORTED_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".bmp"}

# Confusable homoglyphs (Cyrillic, Greek, Arabic/Persian variants) mapped to canonical forms.
_CHAR_MAP = str.maketrans(
    {
        # Arabic / Persian unification
        "\u064a": "\u06cc",  # ي -> ی
        "\u0649": "\u06cc",  # ى -> ی
        "\u0626": "\u06cc",  # ئ -> ی
        "\u0643": "\u06a9",  # ك -> ک
        "\u0629": "\u0647",  # ة -> ه
        "\u06c0": "\u0647",  # ۀ -> ه
        "\u0624": "\u0648",  # ؤ -> و
        "\u0622": "\u0627",  # آ -> ا
        "\u0623": "\u0627",  # أ -> ا
        "\u0625": "\u0627",  # إ -> ا
        "\u0671": "\u0627",  # ٱ -> ا
        "\u0640": "",  # Arabic tatweel ـ
        # Persian & Eastern Arabic digits -> ASCII
        "۰": "0",
        "۱": "1",
        "۲": "2",
        "۳": "3",
        "۴": "4",
        "۵": "5",
        "۶": "6",
        "۷": "7",
        "۸": "8",
        "۹": "9",
        "٠": "0",
        "١": "1",
        "٢": "2",
        "٣": "3",
        "٤": "4",
        "٥": "5",
        "٦": "6",
        "٧": "7",
        "٨": "8",
        "٩": "9",
        # Cyrillic lookalikes -> Latin
        "А": "A",
        "а": "a",
        "В": "B",
        "в": "b",
        "С": "C",
        "с": "c",
        "Е": "E",
        "е": "e",
        "Н": "H",
        "н": "h",
        "І": "I",
        "і": "i",
        "Ј": "J",
        "ј": "j",
        "К": "K",
        "к": "k",
        "М": "M",
        "м": "m",
        "О": "O",
        "о": "o",
        "Р": "P",
        "р": "p",
        "Ѕ": "S",
        "ѕ": "s",
        "Т": "T",
        "т": "t",
        "Х": "X",
        "х": "x",
        "Ү": "Y",
        "у": "y",
        # Greek lookalikes -> Latin
        "Α": "A",
        "α": "a",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "ο": "o",
        "Ρ": "P",
        "Τ": "T",
        "Χ": "X",
    }
)


def normalize_name(name: str) -> str:
    """Normalize display name across Unicode, homoglyphs, Persian/Arabic, and symbols."""
    if not name:
        return ""

    # NFKC converts mathematical/styled Unicode fonts (e.g. 𝐀𝐥𝐢) to plain forms.
    text = unicodedata.normalize("NFKC", name)

    # Drop invisible format characters (ZWJ, ZWNJ, LRM, RLM, etc.) and combining marks (diacritics).
    cleaned_chars: list[str] = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in {"Cf", "Mn", "Mc", "Me"}:
            continue
        cleaned_chars.append(ch)
    text = "".join(cleaned_chars)

    # Fold homoglyphs and Persian/Arabic variants.
    text = text.translate(_CHAR_MAP).casefold()

    # Replace punctuation/emojis/symbols with spaces, keeping letters & digits.
    tokens: list[str] = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat.startswith(("L", "N")):
            tokens.append(ch)
        else:
            tokens.append(" ")
    return re.sub(r"\s+", " ", "".join(tokens)).strip()


def compute_name_similarity(candidate_name: str, target_name: str) -> float:
    """Return similarity score in [0.0, 1.0] between candidate and target names."""
    cand_norm = normalize_name(candidate_name)
    target_norm = normalize_name(target_name)
    if not cand_norm or not target_norm:
        return 0.0

    if cand_norm == target_norm:
        return 1.0

    cand_compact = cand_norm.replace(" ", "")
    target_compact = target_norm.replace(" ", "")
    if cand_compact == target_compact:
        return 0.99

    ratio = fuzz.ratio(cand_norm, target_norm) / 100.0
    token_sort = fuzz.token_sort_ratio(cand_norm, target_norm) / 100.0
    compact_ratio = fuzz.ratio(cand_compact, target_compact) / 100.0
    best = max(ratio, token_sort, compact_ratio)

    # Catch cases where the scammer appends tags like "پشتیبانی" or "Admin".
    if len(target_compact) >= 4:
        boundary_pattern = rf"(?:^|\s){re.escape(target_norm)}(?:\s|$)"
        if re.search(boundary_pattern, cand_norm):
            best = max(best, 0.95)

    return round(best, 4)


@dataclass(frozen=True, slots=True)
class ImageHashes:
    """Perceptual hashes for an image."""

    phash: imagehash.ImageHash
    dhash: imagehash.ImageHash


@dataclass(frozen=True, slots=True)
class ReferencePhoto:
    """Loaded reference profile photo with precomputed perceptual hashes."""

    name: str
    path: Path
    hashes: ImageHashes


@dataclass(frozen=True, slots=True)
class NameMatchResult:
    matched: bool
    score: float
    matched_target: str | None


@dataclass(frozen=True, slots=True)
class PhotoMatchResult:
    matched: bool
    distance: int | None
    phash_distance: int | None
    dhash_distance: int | None
    matched_reference: str | None


@dataclass(frozen=True, slots=True)
class DetectionResult:
    is_impersonator: bool
    name_result: NameMatchResult
    photo_result: PhotoMatchResult
    reason: str


def compute_image_hashes(image_bytes: bytes) -> ImageHashes:
    """Compute pHash and dHash from raw image bytes."""
    try:
        with Image.open(BytesIO(image_bytes)) as img:
            rgb = img.convert("RGB")
            return ImageHashes(
                phash=imagehash.phash(rgb),
                dhash=imagehash.dhash(rgb),
            )
    except (UnidentifiedImageError, OSError) as exc:
        raise ValueError(f"Invalid image data: {exc}") from exc


def load_reference_photos(directory: Path) -> list[ReferencePhoto]:
    """Load and hash all valid image files from a reference photo directory."""
    if not directory.exists():
        return []

    refs: list[ReferencePhoto] = []
    for path in sorted(directory.iterdir()):
        if not path.is_file() or path.suffix.lower() not in SUPPORTED_IMAGE_EXTENSIONS:
            continue
        try:
            hashes = compute_image_hashes(path.read_bytes())
        except ValueError:
            continue
        refs.append(ReferencePhoto(name=path.name, path=path, hashes=hashes))
    return refs


def match_name(
    candidate_name: str,
    target_names: list[str],
    threshold: float,
) -> NameMatchResult:
    """Check if candidate_name matches any protected target name."""
    best_score = 0.0
    best_target: str | None = None

    for target in target_names:
        score = compute_name_similarity(candidate_name, target)
        if score > best_score:
            best_score = score
            best_target = target

    return NameMatchResult(
        matched=best_score >= threshold and best_target is not None,
        score=best_score,
        matched_target=best_target,
    )


def match_photos(
    candidate_photos: list[bytes],
    references: list[ReferencePhoto],
    max_distance: int,
) -> PhotoMatchResult:
    """Check if any candidate profile photo matches any reference photo."""
    if not candidate_photos or not references:
        return PhotoMatchResult(
            matched=False,
            distance=None,
            phash_distance=None,
            dhash_distance=None,
            matched_reference=None,
        )

    best_effective_dist: int | None = None
    best_phash_dist: int | None = None
    best_dhash_dist: int | None = None
    best_ref_name: str | None = None
    matched = False

    for raw_bytes in candidate_photos:
        try:
            cand_hashes = compute_image_hashes(raw_bytes)
        except ValueError:
            continue

        for ref in references:
            p_dist = int(cand_hashes.phash - ref.hashes.phash)
            d_dist = int(cand_hashes.dhash - ref.hashes.dhash)
            effective_dist = min(p_dist, d_dist)

            is_hit = (p_dist <= max_distance) or (
                d_dist <= max_distance and p_dist <= max_distance + 4
            )

            if best_effective_dist is None or effective_dist < best_effective_dist:
                best_effective_dist = effective_dist
                best_phash_dist = p_dist
                best_dhash_dist = d_dist
                best_ref_name = ref.name

            if is_hit:
                matched = True
                # Prefer reporting the exact hitting reference if current best wasn't a hit.
                if effective_dist <= best_effective_dist:
                    best_effective_dist = effective_dist
                    best_phash_dist = p_dist
                    best_dhash_dist = d_dist
                    best_ref_name = ref.name

    return PhotoMatchResult(
        matched=matched,
        distance=best_effective_dist,
        phash_distance=best_phash_dist,
        dhash_distance=best_dhash_dist,
        matched_reference=best_ref_name,
    )


def evaluate_impersonation(
    candidate_name: str,
    candidate_photos: list[bytes],
    target_names: list[str],
    reference_photos: list[ReferencePhoto],
    name_threshold: float,
    photo_max_distance: int,
    match_mode: str = "and",
) -> DetectionResult:
    """Evaluate whether a user is impersonating a protected admin."""
    name_res = match_name(candidate_name, target_names, name_threshold)
    photo_res = match_photos(candidate_photos, reference_photos, photo_max_distance)

    if match_mode == "or":
        is_imp = name_res.matched or photo_res.matched
    else:
        is_imp = name_res.matched and photo_res.matched

    if is_imp:
        reason = (
            f"Matched name ({name_res.score:.2f} vs '{name_res.matched_target}') "
            f"and/or photo (distance={photo_res.distance} vs '{photo_res.matched_reference}')"
        )
    else:
        reason = (
            f"Not matched (mode={match_mode}, name_matched={name_res.matched} "
            f"score={name_res.score:.2f}, photo_matched={photo_res.matched} "
            f"dist={photo_res.distance})"
        )

    return DetectionResult(
        is_impersonator=is_imp,
        name_result=name_res,
        photo_result=photo_res,
        reason=reason,
    )
