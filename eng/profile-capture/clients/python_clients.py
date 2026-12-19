"""Python's HTTP clients with their defaults. Run by CaptureTool.ps1 with requests, httpx or aiohttp as the first argument: alone, it
prints "<version>|<label>", otherwise the inspector's https and http addresses follow."""

import importlib
import platform
import ssl
import sys

CALLER = {"X-Capture-B": "b", "X-Capture-A": "a"}
COOKIES = {"a": "1", "b": "2"}
BODY = {"capture": True}
LARGE = 32 << 20


def synchronous(client, addresses):
    """requests and httpx share this API."""
    for address in addresses:
        client.get(f"{address}/capture/get").raise_for_status()
        client.get(f"{address}/capture/headers", headers=CALLER).raise_for_status()
    client.get(f"{addresses[0]}/capture/bytes/{LARGE}").raise_for_status()
    client.cookies.update(COOKIES)
    for address in addresses:
        client.post(f"{address}/capture/post", headers=CALLER, json=BODY).raise_for_status()


async def aiohttp_client(aiohttp, addresses):
    async with aiohttp.ClientSession(raise_for_status=True) as session:
        for address in addresses:
            for path, options in (("get", {}), ("headers", {"headers": CALLER}), (f"bytes/{LARGE}", {})):
                async with session.get(f"{address}/capture/{path}", **options) as response:
                    await response.read()
            async with session.post(f"{address}/capture/post", headers=CALLER, json=BODY, cookies=COOKIES) as response:
                await response.read()
        async with session.ws_connect(f"{addresses[0]}/capture/ws", headers=CALLER) as socket:
            await socket.receive()


def main(name, *addresses):
    module = importlib.import_module(name)
    if not addresses:
        version = ".".join(module.__version__.split(".")[:2])
        print(f"{version}|{name} {module.__version__} (Python {platform.python_version()}, {ssl.OPENSSL_VERSION})")
    elif name == "requests":
        with module.Session() as session:
            synchronous(session, addresses)
    elif name == "httpx":
        with module.Client() as client:
            synchronous(client, addresses)
    else:
        import asyncio

        asyncio.run(aiohttp_client(module, addresses))


main(*sys.argv[1:])
