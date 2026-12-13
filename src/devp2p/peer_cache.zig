// Copyright (c) 2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A short-lived outbound hint, never a trusted or reserved peer set. Only
//! the original remote signed ENR is retained. Local identity remains ephemeral.
const std = @import("std");
const enr = @import("enr.zig");

const limit = 20;
const ttl_s = 86400;
const filename = "native-peers-v1";
const magic = "ZEVMPR01";
const header = magic.len + 32;
const max_len = header + limit * (10 + enr.max_record_len);

pub const Signed = struct {
    bytes: [enr.max_record_len]u8 = undefined,
    len: u16,

    pub fn copy(src: []const u8) ?Signed {
        if (src.len == 0 or src.len > enr.max_record_len) return null;
        var s: Signed = .{ .len = @intCast(src.len) };
        @memcpy(s.bytes[0..src.len], src);
        return s;
    }

    pub fn slice(self: *const Signed) []const u8 {
        return self.bytes[0..self.len];
    }
};

fn eligible(r: enr.Record) bool {
    const a = r.ip4 orelse return false;
    if (r.eth == null or (r.tcp orelse 0) == 0) return false;
    return switch (a[0]) {
        0, 10, 127, 224...255 => false,
        100 => a[1] < 64 or a[1] >= 128,
        169 => a[1] != 254,
        172 => a[1] < 16 or a[1] >= 32,
        192 => a[1] != 168 and a[1] != 0 and a[1] != 88,
        198 => a[1] != 18 and a[1] != 19 and !(a[1] == 51 and a[2] == 100),
        203 => a[1] != 0 or a[2] != 113,
        else => true,
    };
}

const Entry = struct { raw: Signed, record: enr.Record, at: i64 };
const Session = struct { raw: Signed, epoch: usize, since: ?i64 = null };

pub const Seeds = struct {
    entries: [limit]Entry = undefined,
    count: usize = 0,

    fn add(self: *Seeds, raw: Signed, at: i64, now: i64) void {
        if (self.count == limit or at <= 0 or at > now or now - at > ttl_s) return;
        const rec = enr.decodeAndVerify(raw.slice()) catch return;
        if (!eligible(rec)) return;
        for (self.entries[0..self.count]) |*old| {
            if (std.meta.eql(old.record.pubkey, rec.pubkey) or
                std.mem.eql(u8, old.record.ip4.?[0..3], rec.ip4.?[0..3])) return;
        }
        self.entries[self.count] = .{ .raw = raw, .record = rec, .at = at };
        self.count += 1;
    }

    fn decode(genesis: [32]u8, data: []const u8, now: i64) !Seeds {
        if (data.len > max_len or data.len < header or !std.mem.startsWith(u8, data, magic) or
            !std.mem.eql(u8, data[magic.len..header], &genesis)) return error.InvalidPeerCache;
        var result: Seeds = .{};
        var remaining = data[header..];
        var n: usize = 0;
        while (remaining.len != 0) : (n += 1) {
            if (n == limit or remaining.len < 10) return error.InvalidPeerCache;
            const at = std.mem.readInt(i64, remaining[0..8], .little);
            const len = std.mem.readInt(u16, remaining[8..10], .little);
            remaining = remaining[10..];
            if (remaining.len < len) return error.InvalidPeerCache;
            const raw = Signed.copy(remaining[0..len]) orelse return error.InvalidPeerCache;
            result.add(raw, at, now);
            remaining = remaining[len..];
        }
        return result;
    }

    fn encode(self: *const Seeds, genesis: [32]u8, buf: *[max_len]u8) []const u8 {
        @memcpy(buf[0..magic.len], magic);
        @memcpy(buf[magic.len..header], &genesis);
        var i: usize = header;
        for (self.entries[0..self.count]) |*e| {
            std.mem.writeInt(i64, buf[i..][0..8], e.at, .little);
            std.mem.writeInt(u16, buf[i + 8 ..][0..2], e.raw.len, .little);
            i += 10;
            @memcpy(buf[i..][0..e.raw.len], e.raw.slice());
            i += e.raw.len;
        }
        return buf[0..i];
    }
};

pub const Cache = struct {
    io: std.Io,
    dir: std.Io.Dir,
    genesis: [32]u8,
    mutex: std.Io.Mutex = .init,
    live: [50]?Session = @splat(null),
    seeds: Seeds = .{},

    pub fn load(self: *Cache) !void {
        const f = self.dir.openFile(self.io, filename, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        defer f.close(self.io);
        var buf: [max_len + 1]u8 = undefined;
        const n = try f.readPositionalAll(self.io, &buf, 0);
        self.seeds = try Seeds.decode(self.genesis, buf[0..n], std.Io.Timestamp.now(self.io, .real).toSeconds());
    }

    pub fn connected(self: *Cache, idx: usize, epoch: usize, raw: Signed) void {
        if (idx >= self.live.len) return;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.live[idx] = .{ .raw = raw, .epoch = epoch };
    }

    pub fn confirmed(self: *Cache, idx: usize, epoch: usize) void {
        if (idx >= self.live.len) return;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.live[idx]) |*s| {
            if (s.epoch == epoch and s.since == null)
                s.since = std.Io.Timestamp.now(self.io, .awake).toMilliseconds();
        }
    }

    pub fn disconnected(self: *Cache, idx: usize, epoch: usize) void {
        if (idx >= self.live.len) return;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.live[idx]) |s| {
            if (s.epoch == epoch) self.live[idx] = null;
        }
    }

    // Only the background task accesses seeds after initial dial scheduling.
    // No disk access, crypto or allocations on the connection or intake paths.
    fn save(self: *Cache, mono_ms: i64, wall_s: i64) !void {
        self.mutex.lockUncancelable(self.io);
        const snapshot = self.live;
        self.mutex.unlock(self.io);
        var next: Seeds = .{};
        for (&snapshot) |*maybe| {
            const s = maybe.* orelse continue;
            const start = s.since orelse continue;
            if (mono_ms - start >= 10_000) next.add(s.raw, wall_s, wall_s);
        }
        if (next.count == 0) return;
        for (self.seeds.entries[0..self.seeds.count]) |*e| next.add(e.raw, e.at, wall_s);
        var buf: [max_len]u8 = undefined;
        var out = try self.dir.createFileAtomic(self.io, filename, .{ .replace = true, .permissions = .fromMode(0o600) });
        defer out.deinit(self.io);
        try out.file.writeStreamingAll(self.io, next.encode(self.genesis, &buf));
        try out.replace(self.io);
        self.seeds = next;
    }

    pub fn run(self: *Cache) void {
        var delay: i64 = 20;
        while (true) {
            std.Io.sleep(self.io, .fromSeconds(delay), .awake) catch return;
            self.save(std.Io.Timestamp.now(self.io, .awake).toMilliseconds(), std.Io.Timestamp.now(self.io, .real).toSeconds()) catch |err| {
                if (err == error.Canceled) return;
                std.log.warn("peer cache write skipped: {s}", .{@errorName(err)});
            };
            delay = 60;
        }
    }
};

fn fixture(key: u8, ip: [4]u8) !Signed {
    var buf: [enr.max_record_len]u8 = undefined;
    return Signed.copy(try enr.encodeWithFork(&buf, @splat(key), 3, ip, 30303, 30303, .{ .hash = @splat(1), .next = 0 })).?;
}

test "peer-cache checks network, time, signature, uniqueness and bounds" {
    const now = 200000;
    const genesis: [32]u8 = @splat(1);
    const a = try fixture(1, .{ 8, 8, 8, 8 });
    var s: Seeds = .{};
    s.add(a, now, now);
    s.add(try fixture(2, .{ 8, 8, 8, 1 }), now, now);
    s.add(try fixture(1, .{ 1, 1, 1, 1 }), now, now);
    s.add(try fixture(3, .{ 192, 168, 0, 1 }), now, now);
    s.add(try fixture(4, .{ 169, 254, 0, 1 }), now, now);
    try std.testing.expectEqual(1, s.count);
    var buf: [max_len]u8 = undefined;
    const bytes = s.encode(genesis, &buf);
    try std.testing.expectEqual(1, (try Seeds.decode(genesis, bytes, now)).count);
    try std.testing.expectError(error.InvalidPeerCache, Seeds.decode(@splat(2), bytes, now));
    try std.testing.expectError(error.InvalidPeerCache, Seeds.decode(genesis, bytes[0 .. bytes.len - 1], now));
    try std.testing.expectEqual(0, (try Seeds.decode(genesis, bytes, now - 1)).count);
    try std.testing.expectEqual(0, (try Seeds.decode(genesis, bytes, now + ttl_s + 1)).count);
    buf[header + 20] ^= 1;
    try std.testing.expectEqual(0, (try Seeds.decode(genesis, bytes, now)).count);
    for (1..limit + 4) |i| s.add(try fixture(@intCast(i + 1), .{ 9, 8, @intCast(i), 1 }), now, now);
    try std.testing.expectEqual(limit, s.count);
    try std.testing.expectEqual(limit, (try Seeds.decode(genesis, s.encode(genesis, &buf), now)).count);
}

test "peer-cache persists only live, stable ETH sessions and fences stale peer epochs" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    var c: Cache = .{ .io = io, .dir = tmp.dir, .genesis = @splat(1) };
    try c.load();
    const now = std.Io.Timestamp.now(io, .real).toSeconds();
    const a = try fixture(5, .{ 8, 8, 4, 4 });
    c.connected(0, 1, a);
    c.confirmed(0, 0);
    try c.save(12000, now);
    try std.testing.expectEqual(0, c.seeds.count);
    c.confirmed(0, 1);
    const start = c.live[0].?.since.?;
    try c.save(start + 9999, now);
    try std.testing.expectEqual(0, c.seeds.count);
    c.disconnected(0, 0);
    try c.save(start + 10000, now);
    c.disconnected(0, 1);
    try std.testing.expect(c.live[0] == null);
    c.connected(0, 2, try fixture(6, .{ 8, 8, 3, 3 }));
    c.confirmed(0, 2);
    try c.save(c.live[0].?.since.? + 10000, now);
    var fresh: Cache = .{ .io = io, .dir = tmp.dir, .genesis = c.genesis };
    try fresh.load();
    try std.testing.expectEqual(2, fresh.seeds.count);
    try std.testing.expectEqualSlices(u8, a.slice(), fresh.seeds.entries[1].raw.slice());
}
