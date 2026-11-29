# Hoodi native state bootstrap

`--network hoodi` is a builder state observer, not a pre-Gloas execution client.
It requires `--shadow-state` and an explicit trusted local `--shadow-beacon-url`.
The combined constructor can be started in shadow mode before the fork, but has
no usable native state or authorized construction work until the gates below
succeed. The existing proof-backed constructor remains the serving backend until
native state and construction have separately qualified.

## Identity and authority

The EL chain ID is 560048. The pinned genesis header hashes to
`0xbbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b`.
Amsterdam is timestamp 1797361944 (Gloas epoch143616, slot4595712,
2026-12-15 19:12:24UTC). The genesis and fork schedule follow
[the official Hoodi metadata](https://github.com/eth-clients/hoodi/tree/615af5e5c734f1515f1ee1b9f935220bb2601b50/metadata).
Historical qualification evidence and the cancelled October fork are unchanged.

Before its first anchor, the Hoodi tracker checks the CL genesis time, validators
root and fork version, then the chain ID, Gloas epoch/version and slot duration.
A wrong identity, changed fork, unavailable API or Fulu finalized block leaves it
waiting: no anchor, state lease or attribute event is admitted. Checks repeat
while waiting, every12seconds, with a waiting notice at most once per5minutes.
GETs retain the existing2second deadline and4MiB response bound. After initial
admission the existing trusted-CL lifecycle applies; changing the configured
beacon network requires an explicit restart/requalification.

Only a nonoptimistic, finalized, canonical Gloas beacon block supplies the initial
execution-parent hash. That parent is fetched from peers and must hash exactly
to the CL commitment. The first finalized Gloas block can still reference a Fulu
execution parent. In a fresh Hoodi bootstrap with no checkpoint, a correctly
hashed pre-fork header with *both* Gloas fields absent is remembered without
importing state. The same hash is not probed again, even if its beacon slot or
head hint changes. A later finalized anchor with a different hash can resume the
existing bootstrap. This single remembered hash is not persisted across process
restarts. Malformed, wrong-hash, partially Gloas or post-fork-timestamp headers
retain the existing rejection behavior. Existing checkpoints cannot use this
exception.

A Gloas parent starts the existing bounded SNAP process. No state view is
published until all account/storage/code work and authenticated state hashing
succeed. Native Reader's BAL/slot checks, exact-parent leases, rolling-bootstrap
rules and construction restrictions are unchanged. There is no pre-fork account
reuse, Fulu replay, synthetic BAL or fallback to latest/unverified state.

## Peer intake

The default discovery ENRs are the official Hoodi EL entrypoints from
[go-ethereum's bootnode data](https://github.com/ethereum/go-ethereum/blob/5dcdd05159ac162239e6c4ba2e7de03fc40b6581/params/bootnodes.go).
Discovery does not itself prove a useful ETH71/SNAP1 connection. Deployments may
provide a bounded one-time set of independently captured public peer ENRs using
`--bootnode`; those captures stay outside this repository. There is no runtime
Geth discovery, RPC or IPC dependency.

Hoodi requires a compatible ETH71 Status network/genesis/fork for the current
connection epoch before accepting peer ranges or public transactions. Fork-ID
compatibility uses the local header number/timestamp and the existing
EIP-2124/6122 filter. A malformed identity is disconnected without admitting its
range or public intake. Stale epochs cannot replace a newer admission. Peer
announcements still cannot authorize state: exact CL commitment and state proofs
remain required. Other network admission behavior is unchanged.

## Qualification and deployment limits

The tests cover exact genesis/fork checks, wrong network/genesis/fork/protocol,
no range/intake effects on rejected or stale connections, CL identity mismatch,
the fresh Fulu-parent wait, no repeated-hash retries, automatic Gloas bootstrap,
wrong-root rejection and unchanged existing-checkpoint denial. The process test
runs the actual executable against synthetic loopback CL metadata, checks idle
state and clean cancellation, and never opens another process's database:

```sh
zig build test test-shadow-state test-native-state zevm -Doptimize=safe
python3 test/hoodi_bootstrap_test.py --binary zig-out/bin/zevm --output /tmp/hoodi-bootstrap-results
```

Use the project's pinned Zig0.17 toolchain; Debug and ReleaseSafe are both
required for changed native state code. The process fixture is not an execution
or real-peer qualification. Full nonempty SNAP, actual ETH/SNAP handshakes,
resource use and complete canonical construction still require a separate live
shadow run after a post-Gloas finalized parent exists.

The proposed live observer is isolated on a fresh `/data2` database,2CPUs,
8GiB RAM and an explicit128GiB DB cap. These are resource ceilings, not measured
requirements or a readiness promise. The existing SNAP code reserves capacity
for20million code hashes and can retain substantial account/storage work. Disk
capacity, memory/OOM, state progress and native intake must be observed before
any client cutover. An empty retained-state list is unready even when the generic
`eth_syncing` response is false at genesis.
