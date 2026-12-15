import asyncio
import os
import sys
import unittest

sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
)

from payjoin import *

from .relay_http import HttpxRelayHttp
from .utils import InMemoryReceiverPersister

ADDRESS = "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4"
OHTTP_KEYS = OhttpKeys.decode(
    bytes.fromhex(
        "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
    )
)
RELAY_TIMEOUT_MS = 60_000
MAX_RESPONSE_BYTES = 8_320


def receiver(directory: str, ohttp_keys: OhttpKeys = OHTTP_KEYS) -> Initialized:
    return (
        ReceiverBuilder(address=ADDRESS, directory=directory, ohttp_keys=ohttp_keys)
        .build()
        .save(InMemoryReceiverPersister())
    )


class ScriptedRelayHttp(RelayHttp):
    """Answers each relay as scripted and records every call."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    async def post(self, url, content_type, body, timeout_ms, max_bytes):
        relay = next(r for r in self.answers if url.startswith(r))
        self.calls.append((relay, content_type, timeout_ms, max_bytes))
        return await self.answers[relay]()


async def timeout():
    raise RelayHttpError.Timeout()


async def bad_gateway():
    raise RelayHttpError.Status(502)


async def too_long():
    # An adapter that ignores max_bytes.
    return bytes(MAX_RESPONSE_BYTES + 1)


async def garbage():
    return bytes(8192)


class TestRelayLoop(unittest.IsolatedAsyncioTestCase):
    async def test_every_relay_fault_fails_over_with_the_library_limits(self):
        http = ScriptedRelayHttp(
            {
                "https://a.example.org": timeout,
                "https://b.example.org": bad_gateway,
                "https://c.example.org": too_long,
                "https://d.example.org": garbage,
            }
        )
        with self.assertRaises(RelayError.AllFailed) as failed:
            await receiver("https://example.com").poll_via_relays(
                list(http.answers), http
            )
        kinds = {f.relay: f.kind for f in failed.exception.failures}
        self.assertEqual(
            kinds,
            {
                "https://a.example.org/": RelayFaultKind.TIMEOUT,
                "https://b.example.org/": RelayFaultKind.STATUS,
                "https://c.example.org/": RelayFaultKind.OVERSIZE,
                "https://d.example.org/": RelayFaultKind.UNDECAPSULATED,
            },
        )
        # The order is the session's, not the order the wallet gave.
        tried = [f.relay for f in failed.exception.failures]
        self.assertEqual([relay + "/" for relay, *_ in http.calls], tried)
        for _, content_type, timeout_ms, max_bytes in http.calls:
            self.assertEqual(content_type, "message/ohttp-req")
            self.assertEqual(timeout_ms, RELAY_TIMEOUT_MS)
            self.assertEqual(max_bytes, MAX_RESPONSE_BYTES)
        session = receiver("https://example.com")
        orders = set()
        for relays in (list(http.answers), list(reversed(http.answers))):
            http.calls.clear()
            with self.assertRaises(RelayError.AllFailed):
                await session.poll_via_relays(relays, http)
            orders.add(tuple(relay for relay, *_ in http.calls))
        self.assertEqual(len(orders), 1)

    async def test_no_request_through_the_directory_operator(self):
        http = ScriptedRelayHttp({"https://relay.example.com": garbage})
        with self.assertRaises(RelayError.NoRelay):
            await receiver("https://example.com").poll_via_relays(
                ["https://relay.example.com"], http
            )
        self.assertEqual(http.calls, [])

    async def test_relay_cancel_drops_the_request_in_flight(self):
        started = asyncio.Event()
        cancelled = asyncio.Event()

        async def hang():
            started.set()
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                cancelled.set()
                raise

        http = ScriptedRelayHttp({"https://a.example.org": hang})
        cancel = RelayCancel()
        call = asyncio.ensure_future(
            receiver("https://example.com").poll_via_relays(
                ["https://a.example.org"], http, cancel
            )
        )
        await started.wait()
        cancel.cancel()
        with self.assertRaises(RelayError.Cancelled):
            await asyncio.wait_for(call, 1)
        await asyncio.wait_for(cancelled.wait(), 1)


class TestRelayLoopWithServices(unittest.IsolatedAsyncioTestCase):
    async def test_poll_fails_over_to_the_directory_answer(self):
        """A session fails over from a relay that is down to a live one, and
        stops at the first relay that delivers the directory's answer."""
        init_tracing()
        services = TestServices.initialize()
        services.wait_for_services_ready()
        directory = services.directory_url()
        live = services.ohttp_relay_url()
        ohttp_keys = services.fetch_ohttp_keys()
        # Nothing listens on the discard port, so this relay always fails.
        dead = "http://127.0.0.1:9"

        class Recording(HttpxRelayHttp):
            def __init__(self):
                super().__init__(trust_env=False)
                self.tried = []

            async def post(self, url, *args):
                self.tried.append(url.split("/")[2])
                return await super().post(url, *args)

        # Each session has its own order. Half of them try the dead relay
        # first and must fail over.
        for _ in range(64):
            http = Recording()
            outcome = (
                await receiver(directory, ohttp_keys).poll_via_relays(
                    [dead, live, directory], http
                )
            ).save(InMemoryReceiverPersister())
            self.assertTrue(outcome.is_STASIS())
            if http.tried[0] == dead.split("/")[2]:
                self.assertEqual(http.tried, [dead.split("/")[2], live.split("/")[2]])
                break
            self.assertEqual(http.tried, [live.split("/")[2]])
        else:
            self.fail("no session tried the dead relay first")


if __name__ == "__main__":
    unittest.main()
