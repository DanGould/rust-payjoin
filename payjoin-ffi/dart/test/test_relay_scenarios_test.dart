// A receiver written with the bindings, run through the relay fault
// scenarios. `Receiver` is the part to replace with an application's own.
import "dart:async";

import "package:http/http.dart" as http;
import "package:test/test.dart";

import "package:payjoin/payjoin.dart" as payjoin;
import "package:payjoin/test_utils.dart" as test_utils;

import "utils.dart";

// A directory may hold a poll for 30 seconds before it answers, and the
// answer then has to cross the network.
const relayTimeout = Duration(seconds: 40);

/// Polls through one relay until it fails, then through the next.
class Receiver {
  final test_utils.RelayScenarioSetup setup;
  final Duration? timeout;
  final http.Client _client = http.Client();
  bool _stopped = false;

  Receiver(this.setup, this.timeout);

  Future<void> run() async {
    final persister = InMemoryReceiverPersister();
    final receiver = payjoin.ReceiverBuilder(
      address: "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
      directory: setup.directory,
      ohttpKeys: setup.ohttpKeys,
    ).build().save(persister: persister);
    var relay = 0;
    while (!_stopped) {
      final poll = receiver.createPollRequest(
        ohttpRelay: setup.relays[relay % setup.relays.length],
      );
      final http.Response response;
      try {
        response = await _post(poll.request);
      } on Exception {
        relay++;
        await Future<void>.delayed(const Duration(milliseconds: 500));
        continue;
      }
      final outcome = receiver
          .processResponse(body: response.bodyBytes, ctx: poll.clientResponse)
          .save(persister: persister);
      // No sender takes part, so there is never a proposal to process.
      if (outcome is! payjoin.StasisInitializedTransitionOutcome) {
        throw StateError("unexpected outcome $outcome");
      }
    }
  }

  Future<http.Response> _post(payjoin.Request request) async {
    final pending = _client.post(
      Uri.parse(request.url),
      headers: {"Content-Type": request.contentType},
      body: request.body,
    );
    final limit = timeout;
    final response = await (limit == null ? pending : pending.timeout(limit));
    if (response.statusCode != 200) {
      throw http.ClientException("relay answered ${response.statusCode}");
    }
    return response;
  }

  void stop() {
    _stopped = true;
    _client.close();
  }
}

Future<void> verdict(
  test_utils.RelayScenario scenario,
  Duration? timeout,
) async {
  final run = test_utils.RelayScenarioRun.start(scenario: scenario);
  final receiver = Receiver(run.setup(), timeout);
  final running = receiver.run();
  try {
    // A receiver that crashes ends the wait with its own error.
    await Future.any([run.verdict(), running]);
  } finally {
    receiver.stop();
    run.dispose();
  }
  await running;
}

Matcher failsWith(String expected) => throwsA(
  isA<payjoin.MessageFfiException>().having(
    (e) => e.toString(),
    "message",
    contains(expected),
  ),
);

void main() {
  group("Relay scenarios", () {
    test("a stalled relay is given up on", () async {
      await Future.wait([
        verdict(test_utils.RelayScenario.relayStallsMidSession, relayTimeout),
        // Without a timeout the receiver waits on the stalled relay forever.
        expectLater(
          verdict(test_utils.RelayScenario.relayStallsMidSession, null),
          failsWith("no request went through the other"),
        ),
      ]);
    });

    test("a failed relay is used again once it recovers", () async {
      await verdict(test_utils.RelayScenario.failedRelayRecovers, relayTimeout);
    });

    test("a slow relay is not abandoned", () async {
      await Future.wait([
        verdict(test_utils.RelayScenario.slowRelayIsNotAbandoned, relayTimeout),
        // `Future.timeout` leaves the abandoned request's connection open.
        expectLater(
          verdict(
            test_utils.RelayScenario.slowRelayIsNotAbandoned,
            const Duration(seconds: 10),
          ),
          failsWith("gave up on a relay"),
        ),
      ]);
    });
  }, timeout: const Timeout(Duration(minutes: 4)));
}
