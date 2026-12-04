"""Edit/write-back: apply field sets to an image, recompute page checksums,
round-trip check every edit, then write the file atomically.

Edits are supplied as:
  sets: [{"name": FieldName, "value": <codec-appropriate value>}, ...]
  raw:  [{"page": 0|"lower_memory"|null, "address": 200, "hex": "E0"}, ...]

Value grammar follows each field's codec: enums accept the code ('0x23') or
the table name; ASCII fields accept plain strings; scaled numerics accept
floats; bitmaps accept ints or dicts; blobs accept hex strings.
"""

import json
import shutil
from pathlib import Path

from .codec import CodecError, decode_field, encode_value
from .registry import PAGE_REGISTRY, find_field, page_key_by_name


class EditError(ValueError):
    """A user-facing edit failure (bad name, unrepresentable value...)."""


def _resolve_page_key(spec):
    """Accept int page number, page name string, or null (lower memory)."""
    if spec is None:
        return (None, None)
    if isinstance(spec, int):
        return (spec, None)
    key = page_key_by_name(str(spec))
    if key is None:
        raise EditError(f"unknown page {spec!r}")
    return key


def _parse_set(text):
    """'Name=Value' -> (name, JSON value when parseable, else raw string)."""
    if "=" not in text:
        raise EditError(f"--set expects Name=Value, got {text!r}")
    name, _, value = text.partition("=")
    value = value.strip()
    try:
        return name.strip(), json.loads(value)
    except json.JSONDecodeError:
        return name.strip(), value


def edit_field(image, pdef, fdef, value):
    """Encode `value` for field `fdef` on page `pdef` (with round-trip guard);
    return the patched image. Page checksums are NOT recomputed here -
    call recompute_checksums() afterwards (apply_sets does this for you)."""
    if not image.has_page(pdef.key):
        raise EditError(f"field {fdef.name} lives on {pdef.name}, "
                        f"which is not present in this file")
    try:
        data = encode_value(image, fdef, value)
    except CodecError as exc:
        raise EditError(f"{fdef.name}: {exc}") from None

    page_key = pdef.key if fdef.offset >= 128 else None
    patched = image.with_patch(fdef.offset, data, page_key=page_key)

    # Round-trip guard: decode(encode(value)) -> v2; encode(v2) must reproduce
    # the same bytes. Catches e.g. values that decode into a different form.
    try:
        v2 = decode_field(patched, fdef, page_key=pdef.key).value
        if encode_value(patched, fdef, v2) != data:
            raise EditError(
                f"{fdef.name}: value {value!r} does not round-trip through the "
                f"{fdef.codec} codec (decodes back as {v2!r})")
    except EditError:
        raise
    except Exception as exc:
        raise EditError(f"{fdef.name}: round-trip check failed: {exc}") from None
    return patched


def _apply_one(image, name, value):
    """Encode one field edit (lookup by field name); return patched image."""
    try:
        pdef, fdef = find_field(name)
    except KeyError as exc:
        raise EditError(str(exc)) from None
    return edit_field(image, pdef, fdef, value)


def apply_sets(image, sets, raw_edits=None):
    """Apply all edits to a copy of `image`; returns the new ModuleImage
    with all page checksums recomputed."""
    new_image = image

    for spec in sets:
        if isinstance(spec, str):
            name, value = _parse_set(spec)
        else:
            name = spec.get("name")
            value = spec.get("value")
            if name is None:
                raise EditError("set entry is missing 'name'")
        new_image = _apply_one(new_image, name, value)

    for spec in raw_edits or []:
        page_key = _resolve_page_key(spec.get("page"))
        addr = int(spec.get("address"))
        hex_text = str(spec.get("hex", "")).replace(" ", "")
        try:
            data = bytes.fromhex(hex_text)
        except ValueError as exc:
            raise EditError(f"raw edit at {addr}: bad hex {hex_text!r}: {exc}") from None
        if addr < 0 or addr + len(data) > 256:
            raise EditError(f"raw edit at {addr} runs outside bytes 00h-FFh")
        if addr < 128:
            if page_key != (None, None):
                raise EditError(f"raw edit at {addr} (< 128) targets Lower Memory; "
                                f"page must be null")
        else:
            if page_key not in new_image.pages:
                raise EditError(
                    f"raw edit targets page {page_key} which is not stored in "
                    f"this image (stored: {sorted(new_image.pages)})")
        new_image = new_image.with_patch(addr, data,
                                         page_key=page_key if addr >= 128 else None)

    return recompute_checksums(new_image)


def recompute_checksums(image):
    """Rewrite every stored page's checksum byte from its ChecksumRule.
    Ranges are read from each page's own storage (absolute upper addresses
    are ambiguous once several pages are stored)."""
    new_image = image
    for key, pdef in PAGE_REGISTRY.items():
        if key not in new_image.pages:
            continue
        for rule in pdef.checksums:
            page = new_image.page_bytes(key)
            computed = sum(page[rule.start - 128: rule.end - 128 + 1]) & 0xFF
            new_image = new_image.with_patch(rule.checksum_addr,
                                             bytes([computed]), page_key=key)
    return new_image


def edit_file(src, sets=None, raw_edits=None, out=None, in_place=False,
              fail_on_error=False, manifest=None):
    """High-level edit pipeline: load -> edit -> validate -> write.

    Returns (new_image, report_dict, written_path_or_None).
    Raises EditError / CodecError with a clear message on bad input.
    """
    from .memory import ModuleImage
    from .report import build_report

    src = Path(src)
    image = ModuleImage.load(src, manifest=manifest)

    edited_sets = list(sets or [])
    raw = list(raw_edits or [])
    if not edited_sets and not raw:
        raise EditError("no edits requested: pass --set Name=Value or --patch file")

    new_image = apply_sets(image, edited_sets, raw)
    report = build_report(new_image)
    errors = report["validation"]["errors"]

    if fail_on_error and errors:
        raise EditError(
            f"edited file would have {errors} validation error(s); "
            f"--fail-on-error prevents writing it")

    target = None
    if in_place:
        backup = src.with_suffix(src.suffix + ".bak")
        if not backup.exists():
            shutil.copy2(src, backup)
        target = src
    elif out is not None:
        target = Path(out)

    if target is not None:
        new_image.save(target)
    return new_image, report, target
