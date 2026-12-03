import httpx

from app.config import get_settings
from app.errors import NotVerified, UpstreamError
from app.ingestion.models import SourceBundle
from app.ingestion.parsing import normalize_version, parse_etherscan_sources

API_URL = "https://api.etherscan.io/v2/api"


async def fetch_verified_source(
    client: httpx.AsyncClient, chain_id: int, address: str
) -> SourceBundle:
    params = {
        "chainid": chain_id,
        "module": "contract",
        "action": "getsourcecode",
        "address": address,
        "apikey": get_settings().etherscan_api_key,
    }
    try:
        resp = await client.get(API_URL, params=params)
        resp.raise_for_status()
        payload = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise UpstreamError(f"Etherscan request failed: {exc}") from exc

    if payload.get("status") != "1" or not isinstance(payload.get("result"), list):
        raise UpstreamError(f"Etherscan error: {payload.get('result') or payload.get('message')}")

    item = payload["result"][0]
    raw = item.get("SourceCode") or ""
    if not raw:
        raise NotVerified("Contract source is not verified on Etherscan.")

    try:
        files = parse_etherscan_sources(raw)
    except (KeyError, ValueError) as exc:
        raise UpstreamError(f"Could not parse Etherscan source: {exc}") from exc

    version = normalize_version(item.get("CompilerVersion"))
    if not version:
        raise UpstreamError("Etherscan did not return a compiler version.")

    return SourceBundle(
        files=files,
        compiler_version=version,
        origin="etherscan",
        contract_name=item.get("ContractName") or None,
        proxy_implementation=item.get("Implementation") or None,
    )
