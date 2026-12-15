import "dart:async";
import "dart:io";
import "dart:typed_data";

import "package:convert/convert.dart";
import "package:test/test.dart";

import "package:payjoin/payjoin.dart" as payjoin;
import "package:payjoin/test_utils.dart" as test_utils;

import "utils.dart";

const address = "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4";
const relayTimeoutMs = 60000;
const maxResponseBytes = 8320;

final testKeys = payjoin.OhttpKeys.decode(
  bytes: Uint8List.fromList(
    hex.decode(
      "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
    ),
  ),
);

payjoin.Initialized receiver(String directory, [payjoin.OhttpKeys? keys]) =>
    payjoin.ReceiverBuilder(
      address: address,
      directory: directory,
      ohttpKeys: keys ?? testKeys,
    ).build().save(persister: InMemoryReceiverPersister());

/// What a wallet writes to send its session requests through OHTTP relays:
/// one HTTP POST over dart:io, with the timeout and size limit the library
/// gives it.
class HttpRelayHttp implements payjoin.RelayHttp {
  final tried = <String>[];

  @override
  Future<Uint8List> post(
    String url,
    String contentType,
    Uint8List body,
    int timeoutMs,
    int maxBytes,
  ) async {
    tried.add(Uri.parse(url).authority);
    // dart:io sends a User-Agent unless it is cleared.
    final client = HttpClient()
      ..findProxy = ((_) => "DIRECT")
      ..userAgent = null;
    Future<Uint8List> exchange() async {
      final request = await client.postUrl(Uri.parse(url));
      request.followRedirects = false;
      request.headers.removeAll(HttpHeaders.acceptEncodingHeader);
      request.headers.set(HttpHeaders.acceptHeader, "*/*");
      request.headers.contentType = ContentType.parse(contentType);
      request.contentLength = body.length;
      request.add(body);
      final response = await request.close();
      if (response.statusCode < 200 || response.statusCode > 299) {
        throw payjoin.StatusRelayHttpException(response.statusCode);
      }
      final data = BytesBuilder(copy: false);
      await for (final chunk in response) {
        if (data.length + chunk.length > maxBytes) {
          throw payjoin.OversizeRelayHttpException();
        }
        data.add(chunk);
      }
      return data.takeBytes();
    }

    try {
      return await exchange().timeout(Duration(milliseconds: timeoutMs));
    } on TimeoutException {
      throw payjoin.TimeoutRelayHttpException();
    } on IOException catch (e) {
      throw payjoin.TransportRelayHttpException(e.toString());
    } finally {
      client.close(force: true);
    }
  }
}

/// Answers each relay as scripted and records every call.
class ScriptedRelayHttp implements payjoin.RelayHttp {
  final Map<String, Future<Uint8List> Function()> answers;
  final calls = <(String, String, int, int)>[];

  ScriptedRelayHttp(this.answers);

  @override
  Future<Uint8List> post(
    String url,
    String contentType,
    Uint8List body,
    int timeoutMs,
    int maxBytes,
  ) {
    final relay = answers.keys.firstWhere(url.startsWith);
    calls.add((relay, contentType, timeoutMs, maxBytes));
    return answers[relay]!();
  }
}

/// Tests of the library's relay loop. They run from the unit test file
/// rather than their own: the Dart VM can crash when Rust async calls run in
/// more than one test isolate at once, which `dart test` does across files.
void relayLoopTests() {
  test("every relay fault fails over with the library's limits", () async {
    final http = ScriptedRelayHttp({
      "https://a.example.org": () async =>
          throw payjoin.TimeoutRelayHttpException(),
      "https://b.example.org": () async =>
          throw payjoin.StatusRelayHttpException(502),
      // An adapter that ignores maxBytes.
      "https://c.example.org": () async => Uint8List(maxResponseBytes + 1),
      "https://d.example.org": () async => Uint8List(8192),
    });
    final session = receiver("https://example.com");
    final relays = http.answers.keys.toList();

    final failed = await session
        .pollViaRelays(relays: relays, http: http, cancel: null)
        .then<payjoin.AllFailedRelayException>(
          (_) => fail("every relay should fail"),
          onError: (e) => e as payjoin.AllFailedRelayException,
        );

    expect(
      {for (final f in failed.failures) f.relay: f.kind},
      {
        "https://a.example.org/": payjoin.RelayFaultKind.timeout,
        "https://b.example.org/": payjoin.RelayFaultKind.status,
        "https://c.example.org/": payjoin.RelayFaultKind.oversize,
        "https://d.example.org/": payjoin.RelayFaultKind.undecapsulated,
      },
    );
    for (final (_, contentType, timeoutMs, maxBytes) in http.calls) {
      expect(contentType, "message/ohttp-req");
      expect(timeoutMs, relayTimeoutMs);
      expect(maxBytes, maxResponseBytes);
    }
    // The order is the session's, whatever order the wallet passes.
    final order = [for (final c in http.calls) c.$1];
    http.calls.clear();
    await expectLater(
      session.pollViaRelays(
        relays: relays.reversed.toList(),
        http: http,
        cancel: null,
      ),
      throwsA(isA<payjoin.AllFailedRelayException>()),
    );
    expect([for (final c in http.calls) c.$1], order);
  });

  test("no request through the directory's operator", () async {
    final http = ScriptedRelayHttp({
      "https://relay.example.com": () async => Uint8List(8192),
    });
    await expectLater(
      receiver("https://example.com").pollViaRelays(
        relays: ["https://relay.example.com"],
        http: http,
        cancel: null,
      ),
      throwsA(isA<payjoin.NoRelayRelayException>()),
    );
    expect(http.calls, isEmpty);
  });

  // Dart futures cannot be cancelled, so a RelayCancel stops the loop and
  // drops the request in flight.
  test("RelayCancel stops the request in flight", () async {
    final started = Completer<void>();
    final http = ScriptedRelayHttp({
      "https://a.example.org": () {
        started.complete();
        return Completer<Uint8List>().future;
      },
    });
    final cancel = payjoin.RelayCancel();
    final call = receiver("https://example.com").pollViaRelays(
      relays: ["https://a.example.org"],
      http: http,
      cancel: cancel,
    );
    await started.future;
    final stopwatch = Stopwatch()..start();
    cancel.cancel();
    await expectLater(call, throwsA(isA<payjoin.CancelledRelayException>()));
    expect(stopwatch.elapsed, lessThan(const Duration(seconds: 1)));
  });

  // A session fails over from a relay that is down to the test relay, and
  // stops at the first relay that delivers the directory's answer.
  test("poll fails over to the directory's answer", () async {
    final services = test_utils.TestServices.initialize();
    services.waitForServicesReady();
    final directory = services.directoryUrl();
    final live = services.ohttpRelayUrl();
    final keys = services.fetchOhttpKeys();
    // Nothing listens on the discard port, so this relay always fails.
    const dead = "http://127.0.0.1:9";
    String host(String url) => Uri.parse(url).authority;

    // Each session has its own order. Half of them try the dead relay first
    // and must fail over.
    for (var i = 0; i < 64; i++) {
      final http = HttpRelayHttp();
      final transition = await receiver(directory, keys).pollViaRelays(
        relays: [dead, live, directory],
        http: http,
        cancel: null,
      );
      final outcome = transition.save(persister: InMemoryReceiverPersister());
      expect(outcome, isA<payjoin.StasisInitializedTransitionOutcome>());
      if (http.tried.first == host(dead)) {
        expect(http.tried, [host(dead), host(live)]);
        return;
      }
      expect(http.tried, [host(live)]);
    }
    fail("no session tried the dead relay first");
  }, timeout: const Timeout(Duration(minutes: 5)));
}
