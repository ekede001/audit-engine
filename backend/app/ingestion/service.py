import httpx

from app.config import get_settings
from app.errors import AppError, InvalidInput, NotVerified, UpstreamError
from app.ingestion import etherscan, sourcify
from app.ingestion.chains import resolve_chain
from app.ingestion.models import SourceBundle
from app.ingestion.parsing import (
    ADDRESS_RE,
    detect_compiler_version,
    detect_contract_name,
    normalize_version,
)


def _enforce_size(bundle: SourceBundle, limit: int) -> None:
    if bundle.total_bytes > limit:
        raise InvalidInput(f"Source is too large ({bundle.total_bytes} bytes, limit {limit}).")


async def _fetch(client: httpx.AsyncClient, chain_id: int, address: str) -> SourceBundle:
    first_error: AppError | None = None
    if get_settings().etherscan_api_key:
        try:
            return await etherscan.fetch_verified_source(client, chain_id, address)
        except (NotVerified, UpstreamError) as exc:
            first_error = exc
    try:
        return await sourcify.fetch_verified_source(client, chain_id, address)
    except (NotVerified, UpstreamError) as exc:
        raise first_error or exc


async def ingest_address(chain: str, address: str) -> SourceBundle:
    address = address.strip()
    if not ADDRESS_RE.match(address):
        raise InvalidInput("Invalid address. Expected 0x followed by 40 hex characters.")
    chain_id = resolve_chain(chain)
    resolved_address = address

    async with httpx.AsyncClient(timeout=get_settings().http_timeout_s) as client:
        bundle = await _fetch(client, chain_id, address)

        impl = bundle.proxy_implementation
        if impl and ADDRESS_RE.match(impl) and impl.lower() != address.lower():
            impl_bundle = await _fetch(client, chain_id, impl)
            impl_bundle.proxy_address = address
            bundle, resolved_address = impl_bundle, impl

    bundle.chain, bundle.address = chain.lower(), resolved_address
    _enforce_size(bundle, get_settings().max_source_bytes)
    return bundle


def ingest_paste(code: str, compiler_version: str | None) -> SourceBundle:
    code = code.strip()
    if not code:
        raise InvalidInput("No code provided.")

    version = normalize_version(compiler_version) if compiler_version else detect_compiler_version(code)
    if not version:
        raise InvalidInput("Could not detect the compiler version from the pragma. Please select one.")

    bundle = SourceBundle(
        files={"Contract.sol": code},
        compiler_version=version,
        origin="paste",
        contract_name=detect_contract_name(code),
    )
    _enforce_size(bundle, get_settings().max_paste_bytes)
    return bundle


def bundle_from_scan(files: dict[str, str], entry_file: str, compiler_version: str) -> SourceBundle:
    version = normalize_version(compiler_version)
    if not version:
        raise InvalidInput("Invalid compiler version.")
    if not files or entry_file not in files:
        raise InvalidInput("entry_file must be one of the provided files.")
    bundle = SourceBundle(files=files, compiler_version=version, origin="client", entry=entry_file)
    _enforce_size(bundle, get_settings().max_source_bytes)
    return bundle
