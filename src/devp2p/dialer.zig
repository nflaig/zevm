// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const rlpx = @import("rlpx.zig");
const Signed = @import("peer_cache.zig").Signed;
const enr = @import("enr.zig");
const IdFilter = @import("../forks.zig").IdFilter;
const EthDb = @import("../db/eth.zig").Eth;

pub const Dialer = struct {
    server: *rlpx.Server,
    filter: *const IdFilter,
    eth_db: *EthDb,
    dials: std.Io.Group = .init,

    pub fn init(server: *rlpx.Server, filter: *const IdFilter, eth_db: *EthDb) Dialer {
        return .{
            .server = server,
            .filter = filter,
            .eth_db = eth_db,
        };
    }

    pub fn deinit(self: *Dialer, io: std.Io) void {
        self.dials.cancel(io);
    }

    pub fn dial(self: *Dialer, io: std.Io, record: enr.Record, raw: []const u8, cached: bool) void {
        const head = self.eth_db.headHeader() catch return;
        const remote = record.eth orelse return;
        if (record.tcpAddr() != null and
            self.filter.check(remote, head.number, head.timestamp) and
            self.server.candidatePeer(record))
        {
            // Discovery's scratch slice expires before the asynchronous dial.
            const signed = if (self.server.peer_cache != null) Signed.copy(raw) else null;
            if (cached) {
                // A stale seed must never force an inline connect during boot.
                self.dials.concurrent(io, dialTask, .{ self.server, record, signed }) catch return;
            } else self.dials.async(io, dialTask, .{ self.server, record, signed });
        }
    }

    fn dialTask(server: *rlpx.Server, record: enr.Record, signed: ?Signed) void {
        server.dial(record, signed) catch {};
    }
};
