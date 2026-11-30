#!/usr/bin/env python3
"""
WhatsApp Proxy Relay Server (Compatible with https://github.com/WhatsApp/proxy)
- Port 8443: TLS-terminated Chat Relay -> g.whatsapp.net:5222
- Port 5222: Direct TCP Chat Relay -> g.whatsapp.net:5222
- Port 8199: Media Relay -> mmg.whatsapp.net:443
"""
import asyncio
import ssl
import os
import socket
import sys

CHAT_UPSTREAM_HOST = "g.whatsapp.net"
CHAT_UPSTREAM_PORT = 5222

MEDIA_UPSTREAM_HOST = "mmg.whatsapp.net"
MEDIA_UPSTREAM_PORT = 443

CERT_FILE = os.environ.get("SMARTIWAY_TLS_CERTIFICATE", "")
KEY_FILE = os.environ.get("SMARTIWAY_TLS_KEY", "")
BIND_HOST = os.environ.get("SMARTIWAY_WHATSAPP_BIND", "0.0.0.0")

async def pipe_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

async def handle_relay(client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter, target_host: str, target_port: int):
    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(target_host, target_port),
            timeout=10.0
        )
    except Exception:
        try:
            client_writer.close()
            await client_writer.wait_closed()
        except Exception:
            pass
        return

    await asyncio.gather(
        pipe_stream(client_reader, upstream_writer),
        pipe_stream(upstream_reader, client_writer),
        return_exceptions=True
    )

async def main():
    servers = []
    notify_address = os.environ.get("NOTIFY_SOCKET")

    # 1. Port 8443 (TLS Chat Relay)
    if notify_address or CERT_FILE or KEY_FILE:
        if not os.path.isfile(CERT_FILE) or not os.path.isfile(KEY_FILE):
            raise RuntimeError("The configured WhatsApp TLS certificate or key is missing.")
        ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ssl_ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
        srv_8443 = await asyncio.start_server(
            lambda r, w: handle_relay(r, w, CHAT_UPSTREAM_HOST, CHAT_UPSTREAM_PORT),
            host=BIND_HOST,
            port=8443,
            ssl=ssl_ctx
        )
        servers.append(srv_8443)
        print(f"[*] WhatsApp TLS Chat Proxy listening on {BIND_HOST}:8443 -> g.whatsapp.net:5222")

    # 2. Port 5222 (TCP Chat Relay)
    srv_5222 = await asyncio.start_server(
        lambda r, w: handle_relay(r, w, CHAT_UPSTREAM_HOST, CHAT_UPSTREAM_PORT),
        host=BIND_HOST,
        port=5222
    )
    servers.append(srv_5222)
    print(f"[*] WhatsApp TCP Chat Proxy listening on {BIND_HOST}:5222 -> g.whatsapp.net:5222")

    # 3. Port 8199 (Media Relay)
    srv_8199 = await asyncio.start_server(
        lambda r, w: handle_relay(r, w, MEDIA_UPSTREAM_HOST, MEDIA_UPSTREAM_PORT),
        host=BIND_HOST,
        port=8199
    )
    servers.append(srv_8199)
    print(f"[*] WhatsApp Media Proxy listening on {BIND_HOST}:8199 -> mmg.whatsapp.net:443")

    if notify_address:
        if notify_address.startswith("@"):
            notify_address = "\0" + notify_address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notifier:
            notifier.sendto(b"READY=1", notify_address)

    await asyncio.gather(*(s.serve_forever() for s in servers))

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
