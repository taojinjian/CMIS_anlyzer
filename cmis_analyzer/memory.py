"""ModuleImage: maps a write-code file onto CMIS Lower Memory + Upper pages.

File conventions supported:
- 256 bytes       -> Lower Memory (0-127) + Upper Page 00h (128-255),
                     the standard flat-image write-code layout (verified
                     against the sample bin).
- larger files    -> via a manifest that maps file offsets to (page, bank):

    {"format": "cmis_pages",
     "pages": [
       {"page": null,        "offset": 0},
       {"page": 0,           "offset": 128},
       {"page": 1,           "offset": 256},
       {"page": 16, "bank": 0, "offset": 384}
     ]}

  The manifest is passed with --manifest or auto-detected as a sidecar
  `<file>.manifest.json` / `<file>.json`.

The public surface of this class already accommodates banked pages: each
stored page is keyed (page, bank).
"""

import json
import os
import tempfile
from pathlib import Path

LOWER = (None, None)
_PAGE_SIZE = 128


class ModuleImage:
    """In-memory representation of a module's CMIS addressable image."""

    PAGE_SIZE = _PAGE_SIZE

    def __init__(self, lower, pages=None, layout=None):
        if len(lower) != _PAGE_SIZE:
            raise ValueError(f"lower memory must be {_PAGE_SIZE} bytes, got {len(lower)}")
        self.lower = bytes(lower)
        self.pages = {}
        for key, data in (pages or {}).items():
            if len(data) != _PAGE_SIZE:
                raise ValueError(f"page {key} must be {_PAGE_SIZE} bytes, got {len(data)}")
            self.pages[key] = bytes(data)
        # layout: ordered [(page_key, file_offset)] describing how a multi-
        # page file serializes; None = the 256-byte flat convention.
        self.layout = list(layout) if layout else None

    # ------------------------------------------------------------ loading
    @classmethod
    def load(cls, path, manifest=None):
        """Load a write-code file. 256B = lower + page 00h; larger files need
        a manifest (explicit or auto-detected sidecar)."""
        path = Path(path)
        data = path.read_bytes()
        if manifest is None:
            for cand in (Path(str(path) + ".manifest.json"), Path(str(path) + ".json")):
                if cand.exists():
                    try:
                        parsed = json.loads(cand.read_text(encoding="utf-8"))
                    except json.JSONDecodeError:
                        continue
                    if isinstance(parsed, dict) and parsed.get("format") == "cmis_pages":
                        manifest = parsed
                        break
        if manifest is not None:
            if isinstance(manifest, (str, Path)):
                manifest = json.loads(Path(manifest).read_text(encoding="utf-8"))
            return cls._from_manifest(data, manifest)
        if len(data) == 256:
            return cls(lower=data[:_PAGE_SIZE],
                       pages={(0x00, None): data[_PAGE_SIZE:]})
        raise ValueError(
            f"unsupported file size {len(data)}: 256-byte images (Lower Memory "
            f"+ Page 00h) load directly; larger multi-page images need a "
            f"--manifest file (see cmis_analyzer.memory docstring)")

    @classmethod
    def _from_manifest(cls, data, manifest):
        if not isinstance(manifest, dict) or manifest.get("format") != "cmis_pages":
            raise ValueError('manifest must be {"format": "cmis_pages", "pages": [...]}')
        entries = manifest.get("pages")
        if not isinstance(entries, list) or not entries:
            raise ValueError("manifest has no 'pages' list")
        lower = None
        pages = {}
        layout = []
        for i, entry in enumerate(entries):
            page = entry.get("page", 0)
            bank = entry.get("bank")
            key = LOWER if page is None else (int(page), None if bank is None else int(bank))
            offset = int(entry.get("offset", i * _PAGE_SIZE))
            if offset % _PAGE_SIZE != 0 or offset < 0:
                raise ValueError(f"manifest entry {i}: offset {offset} must be a "
                                 f"multiple of {_PAGE_SIZE}")
            if offset + _PAGE_SIZE > len(data):
                raise ValueError(f"manifest entry {i} (page {key}): offset {offset} "
                                 f"+ 128 exceeds file size {len(data)}")
            chunk = data[offset:offset + _PAGE_SIZE]
            if key == LOWER:
                if lower is not None:
                    raise ValueError("manifest lists Lower Memory more than once")
                lower = chunk
            else:
                if key in pages:
                    raise ValueError(f"manifest lists page {key} more than once")
                pages[key] = chunk
            layout.append((key, offset))
        if lower is None:
            lower = data[:_PAGE_SIZE]   # implicit: file starts with lower memory
        return cls(lower=lower, pages=pages, layout=layout)

    # ------------------------------------------------------------ access
    def page_bytes(self, page_key):
        """The 128 raw bytes of a page key; lower memory for (None, None)."""
        if page_key == LOWER:
            return self.lower
        if page_key in self.pages:
            return self.pages[page_key]
        raise KeyError(f"page {page_key} not present in this image")

    def has_page(self, page_key):
        return page_key == LOWER or page_key in self.pages

    def get(self, offset, size):
        """Read `size` bytes at absolute CMIS address `offset`.

        Absolute addresses 0-127 hit Lower Memory. For 128-255 the flat
        convention (one stored upper page) applies; with several stored
        pages use page_bytes()/decode_field(page_key=...) instead.
        """
        if offset < 0 or offset + size > 256:
            raise ValueError(f"address range {offset}..{offset + size - 1} outside 00h-FFh")
        if offset + size <= 128:
            return self.lower[offset:offset + size]
        if offset < 128:
            raise ValueError("field straddles the lower/upper memory boundary at 128")
        page_key = self.page_at(offset)
        data = self.pages[page_key]
        return data[offset - 128: offset - 128 + size]

    def page_at(self, offset):
        """Which stored page contains this upper address (offset >= 128).
        Unambiguous only in the flat single-page convention."""
        if not self.pages:
            raise KeyError("no upper pages loaded")
        if len(self.pages) == 1 or (0x00, None) in self.pages:
            return (0x00, None)
        raise KeyError(f"cannot locate page for offset {offset}: several pages "
                       f"stored {sorted(self.pages)}; use page-scoped access")

    # ------------------------------------------------------------ mutation
    def with_patch(self, offset, data, page_key=None):
        """Functional update: return a new ModuleImage with `data` written at
        absolute address `offset` (within lower memory or a stored page).

        For upper addresses with several stored pages, pass `page_key` to
        name the destination page explicitly; otherwise the flat convention
        (page 00h) is used."""
        offset = int(offset)
        data = bytes(data)
        if offset < 128:
            if offset + len(data) > 128:
                raise ValueError("patch straddles lower/upper boundary at 128")
            lower = self.lower[:offset] + data + self.lower[offset + len(data):]
            return ModuleImage(lower=lower, pages=dict(self.pages), layout=self.layout)
        if page_key is None:
            page_key = self.page_at(offset)
        if page_key not in self.pages:
            raise KeyError(f"page {page_key} not present in this image")
        page = self.pages[page_key]
        idx = offset - 128
        if idx + len(data) > 128:
            raise ValueError("patch runs past end of page")
        new_page = page[:idx] + data + page[idx + len(data):]
        pages = dict(self.pages)
        pages[page_key] = new_page
        return ModuleImage(lower=self.lower, pages=pages, layout=self.layout)

    # ------------------------------------------------------------ output
    def to_bytes(self):
        """Serialize: 256-byte flat convention, or per the stored manifest layout."""
        if self.layout:
            size = max(off + _PAGE_SIZE for _key, off in self.layout)
            out = bytearray(size)
            for key, off in self.layout:
                chunk = self.lower if key == LOWER else self.pages[key]
                out[off:off + _PAGE_SIZE] = chunk
            return bytes(out)
        if not self.pages:
            return self.lower
        page = self.pages.get((0x00, None))
        if page is None:
            raise ValueError("serialization supports lower memory + page 00h only "
                             "(multi-page output needs a manifest layout)")
        return self.lower + page

    def save(self, path, atomic=True):
        """Write image to disk; atomic write via temp file + os.replace."""
        path = Path(path)
        data = self.to_bytes()
        if atomic:
            fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                os.replace(tmp, path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        else:
            path.write_bytes(data)
        return path
