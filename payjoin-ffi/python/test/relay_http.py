"""What a wallet writes to send its session requests through OHTTP relays:
one HTTP POST, with the timeout and size limit the library gives it."""

import asyncio

import httpx2

from payjoin import RelayHttp, RelayHttpError


class HttpxRelayHttp(RelayHttp):
    """A RelayHttp over httpx2 that sends no headers of its own."""

    def __init__(self, trust_env: bool = True):
        self.trust_env = trust_env

    async def post(self, url, content_type, body, timeout_ms, max_bytes):
        try:
            return await asyncio.wait_for(
                self._post(url, content_type, body, max_bytes), timeout_ms / 1000
            )
        except asyncio.TimeoutError:
            raise RelayHttpError.Timeout()
        except httpx2.HTTPError as e:
            raise RelayHttpError.Transport(str(e))

    async def _post(self, url, content_type, body, max_bytes):
        async with httpx2.AsyncClient(trust_env=self.trust_env) as http:
            # httpx2 adds User-Agent, Accept and Accept-Encoding by default.
            http.headers.clear()
            request = http.build_request(
                "POST",
                url,
                headers={"Content-Type": content_type, "Accept": "*/*"},
                content=body,
            )
            response = await http.send(request, stream=True, follow_redirects=False)
            try:
                if not response.is_success:
                    raise RelayHttpError.Status(response.status_code)
                data = bytearray()
                async for chunk in response.aiter_raw():
                    data += chunk
                    if len(data) > max_bytes:
                        raise RelayHttpError.Oversize()
                return bytes(data)
            finally:
                await response.aclose()
