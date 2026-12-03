import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from app.errors import InvalidInput
from app.ingestion.models import SourceBundle
from app.ingestion.parsing import safe_relative_path


@contextmanager
def workspace(bundle: SourceBundle) -> Iterator[Path]:
    root = Path(tempfile.mkdtemp(prefix="audit_")).resolve()
    try:
        for rel, content in bundle.files.items():
            try:
                target = (root / safe_relative_path(rel)).resolve()
            except ValueError as exc:
                raise InvalidInput(str(exc)) from exc
            if not target.is_relative_to(root):
                raise InvalidInput(f"Unsafe file path: {rel!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)
