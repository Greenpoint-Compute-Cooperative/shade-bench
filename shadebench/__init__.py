"""shadebench: reproducible multi-layer benchmark suite for ShadeNet."""

__version__ = "0.2.0"
SCHEMA_VERSION = 1

OUTCOMES = (
    "OK",
    "TIMEOUT",
    "NODE_REFUSED",
    "RPC_ERR",
    "TRANSPORT_ERR",
    "HTTP_BLOCK",
)

STANDARD_CAVEATS = [
    "Single vantage point: runs reflect one client location and ISP; Tor guard selection and latency vary by geography and time of day.",
    "Fleet colocation: many Sepolia preview nodes share a small number of host servers and proxy providers; N nodes are not N independent geographic operators.",
    "Different exit IPs across arms: Direct, regular 3-hop Tor, and ShadeNet exit from different IPs and may take different routes (except controlled plain-onion vs ShadeNet in the phases suite).",
    "Arti vs C Tor: the Rust ShadeNet client uses embedded Arti while regular Tor controls and the JS ShadeNet client use C Tor. Tor implementation is always labeled explicitly.",
    "Testnet RPC noise: Sepolia public RPC endpoints throttle unpredictably; cold-start RPC sync times are isolated and never mixed into data-plane throughput.",
    "IP-reputation ethics: speed and throughput suites only hit neutral hosts; site-access tests never retry blocks and run on low-frequency schedules.",
    "Research preview: numbers reflect Sepolia research preview builds, not mainnet production.",
]
