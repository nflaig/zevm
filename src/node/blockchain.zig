// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const types = @import("../types.zig");
const forks = @import("../forks.zig");
const rlp = @import("rlp");
const EthDb = @import("../db/eth.zig").Eth;
const FileStorage = @import("../db/file.zig").Storage;
const branches = @import("../db/branches.zig");

pub const Config = struct {
    chain_id: u64,
    genesis_header: types.BlockHeader,
    fork_schedule: forks.Schedule,
};

pub const Blockchain = struct {
    const Self = @This();

    cfg: Config,

    io: std.Io,
    allocator: std.mem.Allocator,
    eth_db: *EthDb,
    file_storage: *FileStorage,
    shadow_branches: std.atomic.Value(bool) = .init(false),

    pub fn init(io: std.Io, allocator: std.mem.Allocator, cfg: Config, file_storage: *FileStorage, eth_db: *EthDb) !Self {
        var bc = Self{
            .file_storage = file_storage,
            .eth_db = eth_db,
            .cfg = cfg,
            .io = io,
            .allocator = allocator,
        };
        if (file_storage.ranges[@backingInt(FileStorage.Table.headers)] == null) {
            try bc.appendHeader(&cfg.genesis_header);
        }
        return bc;
    }

    pub fn chainId(self: *Self) u64 {
        return self.cfg.chain_id;
    }

    pub fn genesisHash(self: *Self) [32]u8 {
        return self.cfg.genesis_header.hash();
    }

    pub fn head(self: *Self) !struct { number: u64, hash: [32]u8 } {
        const header = try self.headHeader();
        return .{ .number = header.number, .hash = header.hash() };
    }

    pub fn headHeader(self: *Self) !types.BlockHeader {
        if (self.shadow_branches.load(.acquire)) {
            const txn = try self.eth_db.kv_store.transaction_ro();
            defer txn.abort() catch unreachable;
            return (try branches.state(self.eth_db.kv_store, txn) orelse return error.StateNotReady).head;
        }
        const range = self.file_storage.ranges[@backingInt(FileStorage.Table.headers)];
        return (try self.readHeader(range.?.head)).?;
    }

    pub fn readHeader(self: *Self, number: u64) !?types.BlockHeader {
        if (self.shadow_branches.load(.acquire)) {
            const txn = try self.eth_db.kv_store.transaction_ro();
            defer txn.abort() catch unreachable;
            const selected = try branches.state(self.eth_db.kv_store, txn) orelse return error.StateNotReady;
            if (number >= selected.base.number) return branches.read(self.eth_db.kv_store, txn, number);
        }
        if (try self.file_storage.get(self.io, self.allocator, .headers, number)) |header_rlp| {
            defer self.allocator.free(header_rlp);
            var header: types.BlockHeader = undefined;
            _ = try rlp.deserialize(types.BlockHeader, self.allocator, header_rlp, &header);
            return header;
        }
        return null;
    }

    pub fn appendHeader(self: *Self, header: *const types.BlockHeader) !void {
        try self.appendHeaders(&[_]types.BlockHeader{header.*});
    }

    pub fn appendHeaders(self: *Self, headers: []const types.BlockHeader) !void {
        const lists = try self.allocator.alloc(std.array_list.Managed(u8), headers.len);
        defer self.allocator.free(lists);

        var initialized: usize = 0;
        defer for (lists[0..initialized]) |*list| list.deinit();

        const data_list = try self.allocator.alloc([]const u8, headers.len);
        defer self.allocator.free(data_list);

        for (headers, 0..) |header, i| {
            lists[i] = std.array_list.Managed(u8).init(self.allocator);
            initialized = i + 1;
            _ = try rlp.serialize(types.BlockHeader, self.allocator, header, &lists[i]);
            data_list[i] = lists[i].items;
        }

        try self.file_storage.putMany(self.io, self.allocator, .headers, headers[0].number, data_list);
    }
};

pub const glamsterdam_devnet8_config: Config = .{
    .chain_id = 7091047534,
    .genesis_header = .{
        .parent_hash = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .ommers_hash = .{ 29, 204, 77, 232, 222, 199, 93, 122, 171, 133, 181, 103, 182, 204, 212, 26, 211, 18, 69, 27, 148, 138, 116, 19, 240, 161, 66, 253, 64, 212, 147, 71 },
        .beneficiary = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .state_root = .{ 154, 82, 122, 238, 93, 15, 107, 12, 115, 178, 64, 231, 124, 19, 76, 174, 31, 212, 124, 234, 169, 13, 178, 35, 237, 213, 152, 134, 110, 38, 156, 71 },
        .transactions_root = .{ 86, 232, 31, 23, 27, 204, 85, 166, 255, 131, 69, 230, 146, 192, 248, 110, 91, 72, 224, 27, 153, 108, 173, 192, 1, 98, 47, 181, 227, 99, 180, 33 },
        .receipts_root = .{ 86, 232, 31, 23, 27, 204, 85, 166, 255, 131, 69, 230, 146, 192, 248, 110, 91, 72, 224, 27, 153, 108, 173, 192, 1, 98, 47, 181, 227, 99, 180, 33 },
        .logs_bloom = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .difficulty = 0,
        .number = 0,
        .gas_limit = 60000000,
        .gas_used = 0,
        .timestamp = 1786622400,
        .extra_data = .{ .buf = .{ 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170 }, .len = 0 },
        .mix_hash = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .nonce = .{ 0, 0, 0, 0, 0, 0, 18, 52 },
        .base_fee_per_gas = 1000000000,
        .withdrawals_root = .{ 86, 232, 31, 23, 27, 204, 85, 166, 255, 131, 69, 230, 146, 192, 248, 110, 91, 72, 224, 27, 153, 108, 173, 192, 1, 98, 47, 181, 227, 99, 180, 33 },
        .blob_gas_used = 0,
        .excess_blob_gas = 0,
        .parent_beacon_block_root = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .requests_hash = .{ 227, 176, 196, 66, 152, 252, 28, 20, 154, 251, 244, 200, 153, 111, 185, 36, 39, 174, 65, 228, 100, 155, 147, 76, 164, 149, 153, 27, 120, 82, 184, 85 },
        .block_access_list_hash = null,
        .slot_number = null,
    },
    .fork_schedule = forks.glamsterdam_devnet8_schedule,
};

pub const mainnet_config: Config = .{
    .chain_id = 1,
    .genesis_header = .{
        .parent_hash = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .ommers_hash = .{ 29, 204, 77, 232, 222, 199, 93, 122, 171, 133, 181, 103, 182, 204, 212, 26, 211, 18, 69, 27, 148, 138, 116, 19, 240, 161, 66, 253, 64, 212, 147, 71 },
        .beneficiary = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .state_root = .{ 215, 248, 151, 79, 181, 172, 120, 217, 172, 9, 155, 154, 213, 1, 139, 237, 194, 206, 10, 114, 218, 209, 130, 122, 23, 9, 218, 48, 88, 15, 5, 68 },
        .transactions_root = .{ 86, 232, 31, 23, 27, 204, 85, 166, 255, 131, 69, 230, 146, 192, 248, 110, 91, 72, 224, 27, 153, 108, 173, 192, 1, 98, 47, 181, 227, 99, 180, 33 },
        .receipts_root = .{ 86, 232, 31, 23, 27, 204, 85, 166, 255, 131, 69, 230, 146, 192, 248, 110, 91, 72, 224, 27, 153, 108, 173, 192, 1, 98, 47, 181, 227, 99, 180, 33 },
        .logs_bloom = @splat(0),
        .difficulty = 17179869184,
        .number = 0,
        .gas_limit = 5000,
        .gas_used = 0,
        .timestamp = 0,
        .extra_data = .{ .buf = .{ 17, 187, 232, 219, 78, 52, 123, 78, 140, 147, 124, 28, 131, 112, 228, 181, 237, 51, 173, 179, 219, 105, 203, 219, 122, 56, 225, 229, 11, 27, 130, 250 }, .len = 32 },
        .mix_hash = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .nonce = .{ 0, 0, 0, 0, 0, 0, 0, 0x42 },
        .base_fee_per_gas = null,
        .withdrawals_root = null,
        .blob_gas_used = null,
        .excess_blob_gas = null,
        .parent_beacon_block_root = null,
        .requests_hash = null,
        .block_access_list_hash = null,
        .slot_number = null,
    },
    .fork_schedule = forks.mainnet_schedule,
};

test "mainnet genesis hash" {
    const expected: [32]u8 = .{ 0xd4, 0xe5, 0x67, 0x40, 0xf8, 0x76, 0xae, 0xf8, 0xc0, 0x10, 0xb8, 0x6a, 0x40, 0xd5, 0xf5, 0x67, 0x45, 0xa1, 0x18, 0xd0, 0x90, 0x6a, 0x34, 0xe6, 0x9a, 0xec, 0x8c, 0x0d, 0xb1, 0xcb, 0x8f, 0xa3 };
    try std.testing.expectEqual(expected, mainnet_config.genesis_header.hash());
}

pub const sepolia_config: Config = .{
    .chain_id = 11155111,
    .genesis_header = .{
        .parent_hash = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .ommers_hash = .{ 29, 204, 77, 232, 222, 199, 93, 122, 171, 133, 181, 103, 182, 204, 212, 26, 211, 18, 69, 27, 148, 138, 116, 19, 240, 161, 66, 253, 64, 212, 147, 71 },
        .beneficiary = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .state_root = .{ 94, 182, 227, 113, 166, 152, 184, 214, 143, 102, 81, 146, 53, 15, 252, 236, 187, 191, 50, 41, 22, 244, 181, 27, 215, 155, 182, 136, 125, 163, 244, 148 },
        .transactions_root = .{ 86, 232, 31, 23, 27, 204, 85, 166, 255, 131, 69, 230, 146, 192, 248, 110, 91, 72, 224, 27, 153, 108, 173, 192, 1, 98, 47, 181, 227, 99, 180, 33 },
        .receipts_root = .{ 86, 232, 31, 23, 27, 204, 85, 166, 255, 131, 69, 230, 146, 192, 248, 110, 91, 72, 224, 27, 153, 108, 173, 192, 1, 98, 47, 181, 227, 99, 180, 33 },
        .logs_bloom = @splat(0),
        .difficulty = 131072,
        .number = 0,
        .gas_limit = 30000000,
        .gas_used = 0,
        .timestamp = 1633267481,
        .extra_data = .{ .buf = .{ 83, 101, 112, 111, 108, 105, 97, 44, 32, 65, 116, 104, 101, 110, 115, 44, 32, 65, 116, 116, 105, 99, 97, 44, 32, 71, 114, 101, 101, 99, 101, 33 }, .len = 32 },
        .mix_hash = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .nonce = .{ 0, 0, 0, 0, 0, 0, 0, 0 },
        .base_fee_per_gas = 1000000000,
        .withdrawals_root = null,
        .blob_gas_used = null,
        .excess_blob_gas = null,
        .parent_beacon_block_root = null,
        .requests_hash = null,
        .block_access_list_hash = null,
        .slot_number = null,
    },
    .fork_schedule = forks.sepolia_schedule,
};

test "sepolia genesis hash" {
    const expected: [32]u8 = .{ 0x25, 0xa5, 0xcc, 0x10, 0x6e, 0xea, 0x71, 0x38, 0xac, 0xab, 0x33, 0x23, 0x1d, 0x71, 0x60, 0xd6, 0x9c, 0xb7, 0x77, 0xee, 0x0c, 0x2c, 0x55, 0x3f, 0xcd, 0xdf, 0x51, 0x38, 0x99, 0x3e, 0x6d, 0xd9 };
    try std.testing.expectEqual(expected, sepolia_config.genesis_header.hash());
}

// Hoodi genesis and schedule: eth-clients/hoodi@615af5e5c734f1515f1ee1b9f935220bb2601b50.
// The header preimage hashes to the official deposit-contract genesis block.
pub const hoodi_config: Config = .{
    .chain_id = 560048,
    .genesis_header = .{
        .parent_hash = @splat(0),
        .ommers_hash = .{ 0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47 },
        .beneficiary = @splat(0),
        .state_root = .{ 0xda, 0x87, 0xd7, 0xf5, 0xf9, 0x1c, 0x51, 0x50, 0x87, 0x91, 0xbb, 0xcb, 0xd4, 0xaa, 0x5b, 0xaf, 0x04, 0x91, 0x78, 0x30, 0xb8, 0x69, 0x85, 0xee, 0xb9, 0xad, 0x3d, 0x5b, 0xfb, 0x65, 0x75, 0x76 },
        .transactions_root = .{ 0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e, 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21 },
        .receipts_root = .{ 0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e, 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21 },
        .logs_bloom = @splat(0),
        .difficulty = 1,
        .number = 0,
        .gas_limit = 36000000,
        .gas_used = 0,
        .timestamp = 1742212800,
        .mix_hash = @splat(0),
        .nonce = .{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x34 },
        .base_fee_per_gas = 1000000000,
        .withdrawals_root = .{ 0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e, 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21 },
        .blob_gas_used = 0,
        .excess_blob_gas = 0,
        .parent_beacon_block_root = @splat(0),
        .extra_data = .{ .buf = @splat(0), .len = 0 },
        .requests_hash = null,
        .block_access_list_hash = null,
        .slot_number = null,
    },
    .fork_schedule = forks.hoodi_schedule,
};

test "Hoodi genesis binds the official chain and rescheduled fork" {
    const expected: [32]u8 = .{ 0xbb, 0xe3, 0x12, 0x86, 0x8b, 0x37, 0x6a, 0x30, 0x01, 0x69, 0x2a, 0x64, 0x6d, 0xd2, 0xd7, 0xd1, 0xe4, 0x40, 0x63, 0x80, 0xdf, 0xd8, 0x6b, 0x98, 0xaa, 0x8a, 0x34, 0xd1, 0x55, 0x7c, 0x97, 0x1b };
    try std.testing.expectEqual(@as(u64, 560048), hoodi_config.chain_id);
    try std.testing.expectEqual(expected, hoodi_config.genesis_header.hash());
    var wrong = hoodi_config.genesis_header;
    wrong.state_root[0] ^= 1;
    try std.testing.expect(!std.meta.eql(expected, wrong.hash()));
    try std.testing.expectEqual(@as(?u64, 1797361944), hoodi_config.fork_schedule.inner[@backingInt(forks.Fork.Amsterdam)]);
    try std.testing.expectEqual(null, hoodi_config.genesis_header.block_access_list_hash);
    try std.testing.expectEqual(null, hoodi_config.genesis_header.slot_number);
}
