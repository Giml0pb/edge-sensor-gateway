# edge-sensor-gateway

> **Status:** Active development — `v1.0` in progress (6-day build). See [ROADMAP.md](ROADMAP.md) for the day-by-day execution plan, protocol contract, and verification criteria.

A minimal, security-hardened **Embedded Linux (ARM64) distributed sensor gateway** running on a custom Buildroot image in QEMU, paired with a live **STM32 Nucleo-G491RE** physical sensor node and an automated System-in-the-Loop fault-injection and security verification suite.

## Motivation

Moving signal-processing and monitoring code from offline Python scripts into a deployed device introduces a different class of engineering problems: strict online causality, corrupted or missing sensor frames, network outages, constrained memory, OS attack surface, and untrusted configuration updates.

This project builds a compact, auditable end-to-end reference covering those layers without unnecessary cloud or framework bloat.

## Target Architecture (`v1.0`)

```text
[STM32 Nucleo-G491RE (node 1, C, UART/USB)] ──┐  Shared 20-byte binary frame
[Virtual nodes 2..N (Python fault injector)] ─┼─► sync + hdr + payload + CRC16
                                              ▼
┌──────── QEMU ARM64 · Minimal Buildroot Linux (~25 MB, hardened systemd) ────────┐
│  edge-gatewayd (minimal C++17, no heap in hot loop, unprivileged user)          │
│   1. Defensive framing parser (CRC-16/CCITT, sequence & timestamp checks)       │
│   2. Strictly causal per-node signal quality & anomaly engine                   │
│   3. Bounded local store-and-forward queue for upstream outages                 │
│   4. Ed25519-signed config loader (libsodium) with self-test & rollback         │
└─────────────────────────────────────────────────────────────────────────────────┘
                                              ▼  Authenticated telemetry batches
[Collector + System-in-the-Loop pytest suite + CycloneDX SBOM + CVE report]
```

## Planned Verification Criteria

1. **Strict causality:** modifying future samples after $t = 10\text{ s}$ produces zero change in earlier outputs.
2. **Fault resilience:** automated injection of sensor dropouts, gain steps, timestamp jitter, malformed/corrupt frames, and upstream network outages.
3. **Runtime & binary security:** PIE, Full RELRO, NX, stack protector, ASan/UBSan clean runs, unprivileged `systemd` service (`systemd-analyze security < 2.0`), rejection + rollback on tampered Ed25519 config bundles.
4. **Supply-chain traceability:** reproducible Buildroot `br2-external` configuration, CycloneDX SBOM, and CVE triage aligned with EU CRA and IEC 62443-4-2 principles.
5. **Hardware-in-the-loop:** physical STM32 Nucleo-G491RE streaming real frames over UART with live fault injection via the onboard user button.

## Explicit Scope Limits (`v1.0`)

To keep every component small enough to audit and debug cleanly, `v1.0` intentionally does **not** include hardware root-of-trust / verified U-Boot with TPM, full A/B flash partition updates (RAUC/Mender), `PREEMPT_RT` kernel tuning, Yocto layers, web dashboards, or clinical validation.
