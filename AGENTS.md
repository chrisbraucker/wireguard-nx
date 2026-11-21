# WireGuard Implementation Guidance

This repository owns the canonical tunnel implementation and transparent Horizon integration.
Start with [README.md](README.md), the [documentation index](docs/README.md), and the [integration plan](docs/work/horizon-integration-plan.md).

## Component ownership

| Folder | Responsibility |
| --- | --- |
| `wg-sysmodule/` | WireGuard protocol, peer lifecycle, cryptography, outer UDP transport, recovery, and tunnel-side IP boundary |
| `wg-sysmodule/src/ip/` | Serialized lwIP IPv4/UDP/raw-TCP adapter, separate from the cryptographic core |
| `mitm-sysmodule/` | Horizon BSD interception, descriptors, visible endpoint behavior, and one-time direct/tunnel route selection |
| `manager/`, `overlay/` | Peer configuration, selection, and observation through IPC |
| `common/include/wgnx/` | Shared private IPC and resource contracts |
| `docs/`, `tools/` | Architecture, active work, validation, retained history, and development utilities |

lwIP is the sole tunnel IP/transport construction, validation, checksum, fragmentation, reassembly, and TCP-state authority.
The MITM must not construct or parse tunnel IP packets, and the cryptographic core carries opaque complete inner IP packets without lwIP or BSD ownership.
Manager and overlay remain control-plane components.
Preserve the documented narrow UDP and Toolbox TCP surface and virtual local-endpoint semantics.
Do not expand the fixed-storage 1472-byte UDP payload contract without a measured bounded ownership design.

Keep fixed capacities, observable dispositions, generation checks, and deterministic cleanup explicit.
Keep platform I/O, filesystem work, lwIP calls, timers, and concrete work execution outside the daemon state mutex.
Use existing serialized post-lock owners and completion paths rather than adding unbounded storage or new global synchronization.
The private tunnel-flow contract is not backward-compatible by default.
Every incompatible change must increment `TunApiVersion` and update all in-tree consumers, Toolbox, tests, deployment artifacts, and documentation together.
Do not add compatibility shims before the interface is declared stable.

## Documentation and validation

Read the [BSD traffic boundary](docs/architecture/bsd-mitm-traffic.md), [tunnel-flow contract](docs/contracts/tunnel-flow-ipc.md), and [resource budgets](docs/runtime/resource-budgets.md) before changing their boundaries.
Use `docs/work/` for current milestones and acceptance intent and `docs/history/` for completed work.
Record only derived implementation consequences here, keeping raw firmware analysis and device evidence private.

Run the smallest relevant host check first and use `make -C wg-sysmodule verify` before handoff when practical.
Run focused fuzz targets for parser, crypto, or lwIP-boundary changes and use clang-tidy 21 in the development container.
Warnings in unmodified Atmosphere dependency sources are not first-party regressions.
Horizon IPC, socket, lifecycle, worker, and real-peer behavior require focused device validation beyond host checks.
Disable packet-granularity logging during measurements, retain aggregate summaries, and reconcile private logs with the companion report tools.
Treat unexplained loss, stale delivery, timeouts, malformed records, and accounting mismatches as regressions.
