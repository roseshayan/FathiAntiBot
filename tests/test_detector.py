"""Tests for name normalization, homoglyph folding, and perceptual photo matching."""

from __future__ import annotations

import io
from pathlib import Path

from PIL import Image, ImageDraw

from fathibot.detector import (
    compute_name_similarity,
    evaluate_impersonation,
    load_reference_photos,
    normalize_name,
)


def _make_pattern_image(variant: str = "target", quality: int = 92) -> bytes:
    """Create a synthetic textured image so pHash/dHash meaningfully distinguish images."""
    img = Image.new("RGB", (128, 128), (240, 240, 240))
    draw = ImageDraw.Draw(img)
    if variant == "target":
        draw.rectangle([10, 10, 118, 118], fill=(30, 80, 180))
        draw.ellipse([28, 28, 100, 100], fill=(240, 200, 40))
        draw.line([10, 118, 118, 10], fill=(255, 255, 255), width=8)
    else:
        draw.rectangle([0, 0, 128, 64], fill=(20, 150, 70))
        draw.polygon([(64, 15), (15, 115), (115, 115)], fill=(200, 40, 40))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


def test_normalize_name_persian_arabic_and_zero_width() -> None:
    assert normalize_name("علي\u200c فتحي ✅") == "علی فتحی"
    assert normalize_name("كريم   أحمد") == "کریم احمد"


def test_normalize_name_cyrillic_and_fancy_unicode() -> None:
    # Cyrillic А, е, о mixed with Latin + mathematical bold font
    spoofed = "𝐀𝐥i Fаthі"  # Cyrillic а and і
    assert normalize_name(spoofed) == "ali fathi"


def test_name_similarity_catches_suffix_and_homoglyphs() -> None:
    assert compute_name_similarity("علي فتحي ✅ پشتیبانی", "علی فتحی") >= 0.90
    assert compute_name_similarity("Alі Fаthі", "Ali Fathi") >= 0.99
    assert compute_name_similarity("محمد رضایی", "علی فتحی") < 0.60


def test_evaluate_impersonation_and_mode_requires_both(tmp_path: Path) -> None:
    ref_dir = tmp_path / "refs"
    ref_dir.mkdir()
    target_bytes = _make_pattern_image("target", quality=95)
    (ref_dir / "admin.jpg").write_bytes(target_bytes)
    refs = load_reference_photos(ref_dir)
    assert len(refs) == 1

    # Re-compressed copy of target photo should match
    recompressed = _make_pattern_image("target", quality=55)
    other_photo = _make_pattern_image("other", quality=95)

    # Both name & photo match -> impersonator
    hit = evaluate_impersonation(
        candidate_name="علي فتحي",
        candidate_photos=[recompressed],
        target_names=["علی فتحی"],
        reference_photos=refs,
        name_threshold=0.85,
        photo_max_distance=10,
        match_mode="and",
    )
    assert hit.is_impersonator is True
    assert hit.name_result.matched is True
    assert hit.photo_result.matched is True

    # Same name, different photo -> NOT impersonator in AND mode
    name_only = evaluate_impersonation(
        candidate_name="علی فتحی",
        candidate_photos=[other_photo],
        target_names=["علی فتحی"],
        reference_photos=refs,
        name_threshold=0.85,
        photo_max_distance=10,
        match_mode="and",
    )
    assert name_only.is_impersonator is False

    # Same photo, different name -> NOT impersonator in AND mode
    photo_only = evaluate_impersonation(
        candidate_name="کاربر عادی",
        candidate_photos=[recompressed],
        target_names=["علی فتحی"],
        reference_photos=refs,
        name_threshold=0.85,
        photo_max_distance=10,
        match_mode="and",
    )
    assert photo_only.is_impersonator is False
