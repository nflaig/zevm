// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");

comptime {
    _ = @import("types.zig");
    _ = @import("evm/evm.zig");
    _ = @import("forks.zig");
    _ = @import("shadow_limits.zig");
    _ = @import("devp2p/peer_cache.zig");
    _ = @import("free_list.zig");
    _ = @import("trie/trie.zig");
    _ = @import("trie/range_proof.zig");
    _ = @import("evm/crypto/ripemd160.zig");
    _ = @import("devp2p/allocator.zig");
    _ = @import("devp2p/enode.zig");
    _ = @import("devp2p/enr.zig");
    _ = @import("devp2p/bootnodes.zig");
    _ = @import("devp2p/discv5.zig");
    _ = @import("devp2p/rlpx.zig");
    _ = @import("db/file.zig");
    _ = @import("db/eth.zig");
    _ = @import("db/snapshot.zig");
    _ = @import("rpc/shadow.zig");
    _ = @import("node/config.zig");
    _ = @import("node/downloader.zig");
    _ = @import("node/public_intake.zig");
    _ = @import("node/public_intake_peer.zig");
    _ = @import("prefix_cost_test.zig");
    _ = @import("node/engine.zig");
    _ = @import("rpc/jsonrpc.zig");
    _ = @import("rpc/http.zig");
    _ = @import("rpc/jwt.zig");
}
