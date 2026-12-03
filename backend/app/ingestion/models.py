import re
from dataclasses import dataclass, field


@dataclass
class SourceBundle:
    files: dict[str, str]
    compiler_version: str
    origin: str
    contract_name: str | None = None
    chain: str | None = None
    address: str | None = None
    proxy_address: str | None = None
    proxy_implementation: str | None = None
    entry: str | None = None
    extra: dict = field(default_factory=dict)

    @property
    def total_bytes(self) -> int:
        return sum(len(s.encode("utf-8")) for s in self.files.values())

    def pick_entry(self) -> str:
        if self.entry and self.entry in self.files:
            return self.entry
        if len(self.files) == 1 or not self.contract_name:
            return next(iter(self.files))
        pattern = re.compile(rf"\b(contract|library)\s+{re.escape(self.contract_name)}\b")
        for path, src in self.files.items():
            if pattern.search(src):
                return path
        return next(iter(self.files))
