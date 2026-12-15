import { describe, test, before } from "node:test";
import assert from "node:assert";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
    payjoin as nodejsPayjoin,
    uniffiInitAsync as nodejsUniffiInitAsync,
} from "payjoin";
import * as webPayjoinModule from "../src/web/generated/payjoin.js";
import initWebAsync from "../src/web/generated/wasm-bindgen/index.js";
import * as testUtils from "../test-utils/index.js";
import { InMemoryReceiverPersister } from "./utils.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ADDRESS = "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4";
const RELAY_TIMEOUT_MS = 60_000n;
const MAX_RESPONSE_BYTES = 8_320n;
const OHTTP_KEYS = Uint8Array.from(
    Buffer.from(
        "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
        "hex",
    ),
);

type Payjoin = typeof nodejsPayjoin;

function runRelayLoopTests(name: string, payjoin: Payjoin) {
    const E = payjoin.RelayHttpError;

    function receiver(
        directory: string,
        keys?: InstanceType<Payjoin["OhttpKeys"]>,
    ) {
        return new payjoin.ReceiverBuilder(
            ADDRESS,
            directory,
            keys ?? payjoin.OhttpKeys.decode(OHTTP_KEYS.buffer as ArrayBuffer),
        )
            .build()
            .save(new InMemoryReceiverPersister());
    }

    /**
     * What a wallet writes to send its session requests through OHTTP
     * relays: one HTTP POST over fetch, with the timeout and size limit the
     * library gives it. The library's AbortSignal cancels the request when
     * the caller cancels the call.
     */
    class FetchRelayHttp {
        tried: string[] = [];

        async post(
            url: string,
            contentType: string,
            body: ArrayBuffer,
            timeoutMs: bigint,
            maxBytes: bigint,
            asyncOpts_?: { signal: AbortSignal },
        ): Promise<ArrayBuffer> {
            this.tried.push(new URL(url).host);
            const timeout = AbortSignal.timeout(Number(timeoutMs));
            const signal = asyncOpts_?.signal
                ? AbortSignal.any([timeout, asyncOpts_.signal])
                : timeout;
            try {
                const response = await fetch(url, {
                    method: "POST",
                    headers: { "content-type": contentType, accept: "*/*" },
                    body,
                    // A redirect is the relay's answer, not a place to go.
                    redirect: "manual",
                    signal,
                });
                if (!response.ok)
                    throw new E.Status({ status: response.status });
                const chunks: Uint8Array[] = [];
                let length = 0;
                for await (const chunk of response.body ?? []) {
                    length += chunk.length;
                    if (BigInt(length) > maxBytes) throw new E.Oversize();
                    chunks.push(chunk);
                }
                const data = new Uint8Array(length);
                let offset = 0;
                for (const chunk of chunks) {
                    data.set(chunk, offset);
                    offset += chunk.length;
                }
                return data.buffer;
            } catch (e: any) {
                if (E.instanceOf(e)) throw e;
                if (timeout.aborted) throw new E.Timeout();
                throw new E.Transport({
                    message: String(e?.cause?.code ?? e?.message ?? e),
                });
            }
        }
    }

    /** Answers each relay as scripted and records every call. */
    class ScriptedRelayHttp {
        calls: [string, string, bigint, bigint][] = [];
        constructor(
            readonly answers: Record<string, () => Promise<ArrayBuffer>>,
        ) {}

        async post(
            url: string,
            contentType: string,
            _body: ArrayBuffer,
            timeoutMs: bigint,
            maxBytes: bigint,
        ): Promise<ArrayBuffer> {
            const relay = Object.keys(this.answers).find((r) =>
                url.startsWith(r),
            )!;
            this.calls.push([relay, contentType, timeoutMs, maxBytes]);
            return this.answers[relay]();
        }
    }

    describe(`[${name}] relay loop`, () => {
        test("every relay fault fails over with the library's limits", async () => {
            const http = new ScriptedRelayHttp({
                "https://a.example.org": async () => {
                    throw new E.Timeout();
                },
                "https://b.example.org": async () => {
                    throw new E.Status({ status: 502 });
                },
                // An adapter that ignores maxBytes.
                "https://c.example.org": async () =>
                    new ArrayBuffer(Number(MAX_RESPONSE_BYTES) + 1),
                "https://d.example.org": async () => new ArrayBuffer(8192),
            });
            const session = receiver("https://example.com");
            const relays = Object.keys(http.answers);

            let failures: { relay: string; kind: unknown }[] = [];
            await assert.rejects(
                session.pollViaRelays(relays, http),
                (e: any) => {
                    assert.ok(payjoin.RelayError.AllFailed.instanceOf(e));
                    failures = e.inner.failures;
                    return true;
                },
            );

            assert.deepStrictEqual(
                Object.fromEntries(failures.map((f) => [f.relay, f.kind])),
                {
                    "https://a.example.org/": payjoin.RelayFaultKind.Timeout,
                    "https://b.example.org/": payjoin.RelayFaultKind.Status,
                    "https://c.example.org/": payjoin.RelayFaultKind.Oversize,
                    "https://d.example.org/":
                        payjoin.RelayFaultKind.Undecapsulated,
                },
            );
            for (const [, contentType, timeoutMs, maxBytes] of http.calls) {
                assert.strictEqual(contentType, "message/ohttp-req");
                assert.strictEqual(timeoutMs, RELAY_TIMEOUT_MS);
                assert.strictEqual(maxBytes, MAX_RESPONSE_BYTES);
            }
            // The order is the session's, whatever order the wallet passes.
            const order = http.calls.map((c) => c[0]);
            http.calls = [];
            await assert.rejects(
                session.pollViaRelays([...relays].reverse(), http),
                (e: any) => payjoin.RelayError.AllFailed.instanceOf(e),
            );
            assert.deepStrictEqual(
                http.calls.map((c) => c[0]),
                order,
            );
        });

        test("no request through the directory's operator", async () => {
            const http = new ScriptedRelayHttp({
                "https://relay.example.com": async () => new ArrayBuffer(8192),
            });
            await assert.rejects(
                receiver("https://example.com").pollViaRelays(
                    ["https://relay.example.com"],
                    http,
                ),
                (e: any) => payjoin.RelayError.NoRelay.instanceOf(e),
            );
            assert.deepStrictEqual(http.calls, []);
        });

        test("cancelling the call aborts the request in flight", async () => {
            let aborted = false;
            let started!: () => void;
            const inFlight = new Promise<void>(
                (resolve) => (started = resolve),
            );
            const http = {
                post: (
                    _url: string,
                    _type: string,
                    _body: ArrayBuffer,
                    _timeout: bigint,
                    _max: bigint,
                    asyncOpts_?: { signal: AbortSignal },
                ) =>
                    new Promise<ArrayBuffer>(() => {
                        asyncOpts_?.signal.addEventListener(
                            "abort",
                            () => (aborted = true),
                        );
                        started();
                    }),
            };
            const controller = new AbortController();
            const call = receiver("https://example.com").pollViaRelays(
                ["https://a.example.org"],
                http,
                undefined,
                { signal: controller.signal },
            );
            await inFlight;
            controller.abort();
            await assert.rejects(call);
            assert.ok(aborted);

            const cancel = new payjoin.RelayCancel();
            const cancelled = receiver("https://example.com").pollViaRelays(
                ["https://a.example.org"],
                http,
                cancel,
            );
            cancel.cancel();
            await assert.rejects(cancelled, (e: any) =>
                payjoin.RelayError.Cancelled.instanceOf(e),
            );
        });

        // A session fails over from a relay that is down to the test relay,
        // and stops at the first relay that delivers the directory's answer.
        test("poll fails over to the directory's answer", async () => {
            const services = new testUtils.TestServices();
            services.waitForServicesReady();
            const directory = services.directoryUrl();
            const live = services.ohttpRelayUrl();
            const keys = payjoin.OhttpKeys.decode(
                services.fetchOhttpKeys().buffer as ArrayBuffer,
            );
            // Nothing listens on the discard port, so this relay always fails.
            const dead = "http://127.0.0.1:9";
            const host = (url: string) => new URL(url).host;

            // Each session has its own order. Half of them try the dead
            // relay first and must fail over.
            for (let i = 0; i < 64; i++) {
                const http = new FetchRelayHttp();
                const transition = await receiver(
                    directory,
                    keys,
                ).pollViaRelays([dead, live, directory], http);
                const outcome = transition.save(
                    new InMemoryReceiverPersister(),
                );
                assert.ok(
                    outcome instanceof
                        payjoin.InitializedTransitionOutcome.Stasis,
                );
                if (http.tried[0] === host(dead)) {
                    assert.deepStrictEqual(http.tried, [
                        host(dead),
                        host(live),
                    ]);
                    return;
                }
                assert.deepStrictEqual(http.tried, [host(live)]);
            }
            assert.fail("no session tried the dead relay first");
        });
    });
}

before(async () => {
    await nodejsUniffiInitAsync();
    const wasmBytes = readFileSync(
        join(__dirname, "../src/web/generated/wasm-bindgen/index_bg.wasm"),
    );
    await initWebAsync({ module_or_path: wasmBytes });
    webPayjoinModule.default.initialize();
});

runRelayLoopTests("nodejs", nodejsPayjoin);
runRelayLoopTests("web", webPayjoinModule as unknown as Payjoin);
