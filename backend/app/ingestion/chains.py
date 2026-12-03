from app.errors import InvalidInput

CHAINS: dict[str, int] = {
    "ethereum": 1,
    "base": 8453,
    "arbitrum": 42161,
    "polygon": 137,
    "bnb": 56,
}


def resolve_chain(name: str) -> int:
    try:
        return CHAINS[name.lower()]
    except KeyError:
        raise InvalidInput(f"Unsupported chain '{name}'. Supported: {', '.join(CHAINS)}")
