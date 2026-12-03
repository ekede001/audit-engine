from pydantic import BaseModel, Field


class AddressRequest(BaseModel):
    chain: str = Field(examples=["ethereum"])
    address: str


class PasteRequest(BaseModel):
    code: str
    compiler_version: str | None = Field(
        default=None, description="e.g. 0.8.19. Auto-detected from pragma if omitted."
    )


class FunctionInfo(BaseModel):
    id: str
    contract: str
    name: str
    signature: str
    visibility: str
    mutability: str
    is_constructor: bool
    file: str
    start_line: int
    end_line: int


class IngestResponse(BaseModel):
    origin: str
    chain: str | None = None
    address: str | None = None
    proxy_address: str | None = None
    contract_name: str | None = None
    compiler_version: str
    entry_file: str
    files: dict[str, str]
    functions: list[FunctionInfo]


class ScanRequest(BaseModel):
    files: dict[str, str]
    entry_file: str
    compiler_version: str


class Finding(BaseModel):
    id: str
    tool: str = "slither"
    check: str
    severity: str
    confidence: str
    title: str
    description: str
    contract: str | None = None
    file: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    function_id: str | None = None


class ScanResponse(BaseModel):
    functions: list[FunctionInfo]
    findings: list[Finding]
    summary: dict[str, int]
    by_function: dict[str, dict[str, int]]
    dependency_findings_hidden: int
