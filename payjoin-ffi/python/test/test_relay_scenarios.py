"""A receiver written with the bindings, run through the relay fault scenarios.

`poll` is the part to replace with an application's own receiver.
"""

import asyncio
import unittest
from contextlib import asynccontextmanager
from typing import Optional

import httpx2

from payjoin import *

from .utils import InMemoryReceiverPersister

# A directory may hold a poll for 30 seconds before it answers, and the answer
# then has to cross the network.
RELAY_TIMEOUT = 40.0


async def poll(setup: RelayScenarioSetup, relay_timeout: Optional[float]) -> None:
    """Poll through one relay until it fails, then through the next."""
    persister = InMemoryReceiverPersister()
    receiver = (
        ReceiverBuilder(
            address="tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
            directory=setup.directory,
            ohttp_keys=setup.ohttp_keys,
        )
        .build()
        .save(persister)
    )
    relay = 0
    async with httpx2.AsyncClient(timeout=relay_timeout) as client:
        while True:
            poll_request = receiver.create_poll_request(
                setup.relays[relay % len(setup.relays)]
            )
            try:
                response = await client.post(
                    url=poll_request.request.url,
                    headers={"Content-Type": poll_request.request.content_type},
                    content=poll_request.request.body,
                )
                response.raise_for_status()
            except httpx2.HTTPError:
                relay += 1
                await asyncio.sleep(0.5)
                continue
            outcome = receiver.process_response(
                response.content, poll_request.client_response
            ).save(persister)
            # No sender takes part, so there is never a proposal to process.
            assert outcome.is_STASIS()


@asynccontextmanager
async def running(receiver):
    """Run `receiver` in the background, and report it if it crashed."""
    task = asyncio.create_task(receiver)
    try:
        yield
    finally:
        if not task.done():
            task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


async def verdict(scenario: RelayScenario, relay_timeout: Optional[float]) -> None:
    run = RelayScenarioRun.start(scenario)
    async with running(poll(run.setup(), relay_timeout)):
        await run.verdict()


class TestRelayScenarios(unittest.IsolatedAsyncioTestCase):
    async def test_relay_stalls_mid_session(self):
        # The second receiver never gives up on the stalled relay, which is
        # the mistake this scenario exists to catch.
        passed, caught = await asyncio.gather(
            verdict(RelayScenario.RELAY_STALLS_MID_SESSION, RELAY_TIMEOUT),
            verdict(RelayScenario.RELAY_STALLS_MID_SESSION, None),
            return_exceptions=True,
        )
        self.assertIsNone(passed)
        self.assertIsInstance(caught, FfiError.Message)
        self.assertIn("no request went through the other", str(caught))

    async def test_failed_relay_recovers(self):
        await verdict(RelayScenario.FAILED_RELAY_RECOVERS, RELAY_TIMEOUT)

    async def test_slow_relay_is_not_abandoned(self):
        await verdict(RelayScenario.SLOW_RELAY_IS_NOT_ABANDONED, RELAY_TIMEOUT)


if __name__ == "__main__":
    unittest.main()
