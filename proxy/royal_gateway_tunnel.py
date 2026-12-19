#!/usr/bin/env python3
"""Local Royal gateway adapter for an authenticated connection to the LM proxy."""

import argparse
import asyncio
import logging
import ssl

logger = logging.getLogger("RoyalGatewayTunnel")


async def _copy(reader, writer):
    """Relay opaque SSH bytes without inspecting or logging them."""
    while data := await reader.read(32768):
        writer.write(data)
        await writer.drain()


async def _relay(reader, writer, host, port, server_name, context):
    """Bridge a local gateway connection over verified mutual TLS."""
    remote = None
    try:
        remote_reader, remote = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=context, server_hostname=server_name), 10)
        tasks = [asyncio.create_task(_copy(reader, remote)),
                 asyncio.create_task(_copy(remote_reader, writer))]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        logger.warning("Gateway connection failed (%s)", type(exc).__name__)
    finally:
        if remote is not None:
            remote.close()
            try:
                await remote.wait_closed()
            except (ConnectionError, ssl.SSLError) as exc:
                logger.debug("Proxy TLS closed (%s)", type(exc).__name__)
        writer.close()
        await writer.wait_closed()


async def _run(args):
    """Listen only on gateway loopback and require verified proxy TLS."""
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=args.proxy_ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.client_cert, args.client_key)
    server = await asyncio.start_server(
        lambda reader, writer: _relay(reader, writer, args.proxy_host, args.proxy_port,
                                      args.proxy_name, context),
        "127.0.0.1", args.listen_port)
    async with server:
        await server.serve_forever()


def main():
    """Read gateway certificate paths and start the authenticated adapter."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy-host", required=True)
    parser.add_argument("--proxy-port", type=int, required=True)
    parser.add_argument("--proxy-name", required=True, help="DNS name or IP in the proxy TLS certificate")
    parser.add_argument("--proxy-ca", required=True, help="trusted CA or pinned proxy certificate PEM")
    parser.add_argument("--client-cert", required=True, help="gateway client certificate PEM")
    parser.add_argument("--client-key", required=True, help="gateway client private key PEM")
    parser.add_argument("--listen-port", type=int, default=2222)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
