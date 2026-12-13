"""Optional ping sweep, started by a button. Uses the system ping (iputils)."""

import asyncio
import ipaddress
import shutil


async def _ping(ip: str, sem: asyncio.Semaphore) -> tuple[str, bool]:
    async with sem:
        proc = await asyncio.create_subprocess_exec(
            "ping", "-c", "1", "-W", "1", "-q", ip,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )
        return ip, (await proc.wait()) == 0


async def sweep(network: str, concurrency: int = 64) -> dict[str, bool]:
    if not shutil.which("ping"):
        raise RuntimeError("ping is not installed in this container")
    net = ipaddress.ip_network(network, strict=False)
    if net.num_addresses > 1024:
        raise RuntimeError("Network too large for a ping sweep (max /22)")
    sem = asyncio.Semaphore(concurrency)
    results = await asyncio.gather(*(_ping(str(ip), sem) for ip in net.hosts()))
    return dict(results)
