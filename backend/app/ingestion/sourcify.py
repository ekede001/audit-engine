import httpx

from app.errors import NotVerified, UpstreamError
from app.ingestion.models import SourceBundle
from app.ingestion.parsing import normalize_version

API_URL = "https://sourcify.dev/server/v2/contract/{chain_id}/{address}"


async def fetch_verified_source(
    client: httpx.AsyncClient, chain_id: int, address: str
) -> SourceBundle:
    url = API_URL.format(chain_id=chain_id, address=address)
    try:
        resp = await client.get(url, params={"fields": "sources,compilation"})
    except httpx.HTTPError as exc:
        raise UpstreamError(f"Sourcify request failed: {exc}") from exc

    if resp.status_code == 404:
        raise NotVerified("Contract source is not verified on Sourcify.")
    if resp.status_code != 200:
        raise UpstreamError(f"Sourcify returned HTTP {resp.status_code}.")

    data = resp.json()
    sources = data.get("sources") or {}
    compilation = data.get("compilation") or {}
    version = normalize_version(compilation.get("compilerVersion"))
    if not sources or not version:
        raise NotVerified("Sourcify has no usable source for this contract.")

    return SourceBundle(
        files={path: f["content"] for path, f in sources.items()},
        compiler_version=version,
        origin="sourcify",
        contract_name=compilation.get("name"),
    )
