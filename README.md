# Aegis Detection Consumer (Java)

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Fhionnghaile/aegis-detector/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Fhionnghaile/aegis-detector)

<!-- at-a-glance -->
> **A streaming detection consumer that turns a firehose of events into scored alerts.**  
> **Result:** 3 JUnit tests (RuleEngineTest) pass under `mvn test`, plus a dependency-free harness (19 checks, including the shipped rule files); table-driven detection logic.  
> **Reproduce:** `mvn test`  
> ![CI](https://github.com/fhionnghaile/aegis-detector/actions/workflows/ci.yml/badge.svg) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Fhionnghaile/aegis-detector/badge)](https://scorecard.dev/viewer/?uri=github.com/Fhionnghaile/aegis-detector)
>
> **What this is worth:** Where raw telemetry becomes 'something is wrong' — the signal a SOC actually acts on.


The second Aegis service: consume `events.raw` from Kafka, evaluate **Sigma-style detection rules**
in real time, publish matches to `detections`. At-least-once (produce, then commit).

## Rule model (Sigma-lite YAML, `rules/*.yml`)
- **stateless** — match a single event.
- **threshold** — N matches within a sliding window, grouped by a key, with cooldown + eviction.
- operators `eq` / `in` / `contains` / `regex`; combinators `all` / `any` (nestable); dotted field paths.

```yaml
id: auth-bruteforce
severity: high
when:
  all:
    - { field: source, eq: auth }
    - { field: type,   eq: login_failed }
threshold: { count: 5, within: 60s, group_by: [ "actor.user" ] }
```

## The engine is dependency-free and fully tested
`src/main/java/aegis/detect` parses JSON and the rule YAML with zero third-party libraries, so the
detection logic compiles and runs anywhere:
```bash
javac -d build $(find src/main src/test -name "*.java" ! -name DetectorApp.java ! -name RuleEngineTest.java)
java -cp build aegis.detect.Harness     # 15 checks, ALL PASS
```
Full build + JUnit + the Kafka consumer (kafka-clients 4.4.0):
```bash
mvn test            # runs RuleEngineTest
mvn -q package      # builds the DetectorApp consumer (kafka-clients)
```

## Threshold semantics (exact)
Per `group_key`: keep timestamps within `within`; on each match drop expired, append now; when
`size >= count` emit `Detection{count, groupKey}`, then **cooldown** for one window (no per-event
re-fire); a `sweep()` evicts empty/expired windows so memory stays bounded.

## Run with the gateway
`events.raw` is produced by **01 Gateway (Go)**. The whole loop (gateway → Redpanda → this consumer →
`detections` → responder → gateway block) runs from the gateway repository: `bash e2e/run.sh`, which
builds this repository with its `Dockerfile` and measures time to detect and time to contain.
(Corrected 29 Nov 2026: an earlier version of this section pointed to a compose file in an "Aegis
root" that did not exist.)

`rules/sensor-flood.yml` (50 events from one source within 10 s, high) is the rule the gateway's
responder blocks on by default; the harness checks that it fires at the 50th event, keyed by source.

## License
MIT.

## Key decisions

- JVM for a mature streaming ecosystem and strong typing on the detection rules.
- Detection logic is table-driven and unit-tested, so a new rule is data + a test, not a rewrite.
- Separated from ingest (the gateway) so each scales and fails independently.

## Scope & limits

- Reference detections, not a full ATT&CK-mapped catalogue — the framework is the contribution.
- Thresholds and false-positive rates are environment-specific and need tuning.

