# Recovering native outbound peers

The shadow node accepts `--peer-cache` alongside `--shadow-state`. It is off by default. Keep normal discovery enabled. The purpose is to reduce the time spent waiting for transaction feeds after a restart.

The node remembers at most 20 signed remote ENRs under `native-peers-v1` in its data directory, with at most one per IPv4 /24. Only outbound sessions that complete the encrypted handshake, report a compatible ETH status and remain connected for at least 10 seconds are eligible. Incoming peers are excluded. Publicly routable IPv4 addresses with a nonzero TCP port and an ETH fork entry qualify. The file contains peer endpoints and timestamps. Treat it as private operator data. It contains no local key, and enabling it leaves ephemeral local identity and advertisement settings unchanged.

A background task first snapshots sessions at 20 seconds, then every minute. It replaces the file atomically with mode 0600. The file is optional. Its absence, a parse failure or a write failure leaves ordinary discovery available. A clock change can discard entries. Disable the flag on restart to ignore the file.

The reader checks the version, size and genesis, verifies each ENR signature, discards entries older than 24 hours or in the future and applies the ordinary current-head fork filter. A cached address cannot skip the handshake, reserve a slot permanently or grant trust in messages or state. The remaining outbound capacity stays available for discovery. The startup log reports the number loaded before normal dial filtering. Compare this with connected ETH and snap peer counts and public transaction coverage. A loaded entry by itself says nothing about reachability.
