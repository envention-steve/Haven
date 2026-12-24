'use strict';

// Bans, IP bans and a member's sessions through the real server, on SQLite
// and on PostgreSQL (src/socketHandlers/bans.js).
//
//   node --test test/bans.integration.test.js

const assert = require('node:assert/strict');
const { setTimeout: wait } = require('node:timers/promises');
const { io } = require('socket.io-client');
const { onBothServers, packet, emit } = require('./bothServers');

const from = address => ({ extraHeaders: { 'x-forwarded-for': address } });
// A web request with this person's token. The server remembers for a few
// seconds that a token was good, unless told to forget.
const page = async (client, person) => (await fetch(client.io.uri + '/api/personas', { headers: { authorization: 'Bearer ' + person.token } })).status;
const ask = (client, event, data) => client.timeout(10000).emitWithAck(event, data);

function helpers({ kind, db, account, connect, drain }) {
  // Someone holding a role of this level with these permissions.
  async function staff(username, level, permissions) {
    const person = await account(username);
    const role = await db.prepare("INSERT INTO roles (name, level, scope) VALUES (?, ?, 'server') RETURNING id").get('Role ' + username, level);
    for (const permission of permissions) await db.prepare('INSERT INTO role_permissions (role_id, permission, allowed) VALUES (?, ?, 1)').run(role.id, permission);
    await db.prepare('INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)').run(person.id, role.id);
    return person;
  }
  // Everything this socket hears as `event` while the server handles `work`.
  async function heard(client, event, work) {
    const got = [];
    const listen = data => got.push(data);
    client.on(event, listen);
    await work();
    await drain(client);
    client.off(event, listen);
    return got;
  }
  // A connection that is expected to be turned away. Resolves to why.
  async function turnedAway(client, token, options = {}) {
    const socket = io(client.io.uri, { auth: { token }, transports: ['websocket'], forceNew: true, reconnection: false, ...options });
    try {
      return await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('Neither connected nor refused')), 15000);
        const end = value => { clearTimeout(timer); resolve(value); };
        socket.on('session-info', () => end('connected'));
        socket.on('connect_error', err => end(err.message));
        socket.on('disconnect', () => end('cut off'));
      });
    } finally { socket.disconnect(); }
  }
  // Runs `work` while every insert into, or delete from, the table fails.
  async function failing(table, operation, work) {
    if (kind === 'sqlite') await db.exec(`CREATE TRIGGER broken BEFORE ${operation} ON ${table} BEGIN SELECT RAISE(ABORT, 'broken'); END`);
    else {
      await db.exec("CREATE OR REPLACE FUNCTION broken() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'broken'; END $$ LANGUAGE plpgsql");
      await db.exec(`CREATE TRIGGER broken BEFORE ${operation} ON ${table} FOR EACH ROW EXECUTE FUNCTION broken()`);
    }
    try { return await work(); } finally { await db.exec(kind === 'sqlite' ? 'DROP TRIGGER broken' : `DROP TRIGGER broken ON ${table}`); }
  }
  // PostgreSQL: starts a request while `held` keeps rows locked, waits until
  // the request is stuck behind them, then runs `change` and commits.
  async function during(held, request, change = async () => {}) {
    const { answer } = await db.withTransaction(async tx => {
      const { pid } = await tx.prepare('SELECT pg_backend_pid() AS pid').get();
      await held(tx);
      const started = { answer: request() };
      started.answer.catch(() => { /* reported by the caller */ });
      for (let i = 0; ; i++) {
        if (await db.prepare('SELECT 1 FROM pg_stat_activity WHERE CAST(? AS integer) = ANY(pg_blocking_pids(pid))').get(pid)) break;
        if (i === 100) throw new Error('The request did not wait for the locked rows');
        await wait(50);
      }
      await change(tx);
      return started;
    });
    return answer;
  }
  const ban = id => db.prepare('SELECT banned_by, reason FROM bans WHERE user_id = ?').get(id);
  const ipBan = ip => db.prepare('SELECT banned_by, reason FROM ip_bans WHERE ip = ?').get(ip);
  const used = (person, ip) => db.prepare('INSERT INTO user_ips (user_id, ip) VALUES (?, ?)').run(person.id, ip);
  const audits = async (action, target) => (await db.prepare('SELECT actor_id, target_name, details FROM audit_log WHERE action = ? AND (target_id = ? OR target_name = ?) ORDER BY id').all(action, Number.isInteger(target) ? target : null, String(target)))
    .map(row => ({ by: row.actor_id, name: row.target_name, ...JSON.parse(row.details || '{}') }));
  // Something expected later. If the test fails first, that failure is the one shown.
  const later = promise => { promise.catch(() => { /* reported by the await */ }); return promise; };
  const gone = client => later(new Promise((resolve, reject) => {
    if (!client.connected) return resolve();
    const timer = setTimeout(() => reject(new Error('Still connected')), 10000);
    client.once('disconnect', () => { clearTimeout(timer); resolve(); });
  }));
  return { staff, heard, turnedAway, failing, during, ban, ipBan, used, audits, later, gone };
}

onBothServers('banning a member', async (t, server) => {
  const { kind, db, account, connect, channelWith, drain } = server;
  const { staff, heard, turnedAway, failing, during, ban, ipBan, used, audits, later, gone } = helpers(server);
  const boss = await account('Boss', { isAdmin: true }), other = await account('OtherBoss', { isAdmin: true });
  const mod = await staff('Mod', 50, ['ban_user']), peer = await staff('Peer', 50, ['ban_user']);
  const junior = await staff('Junior', 20, ['ban_user']), both = await staff('Both', 50, ['ban_user', 'ban_ip']);
  const plain = await account('Plain');
  const admin = await connect(boss.token, from('198.18.0.1')), M = await connect(mod.token, from('198.18.0.2'));
  const J = await connect(junior.token, from('198.18.0.3')), P = await connect(plain.token, from('198.18.0.4'));
  const B = await connect(both.token, from('198.18.0.5'));
  let count = 0;
  const member = () => account('Member' + ++count);
  // The app reads the toast and a bot the answer: both say the same.
  const refused = async (client, data, message) => {
    let answer;
    const toasts = await heard(client, 'error-msg', async () => { answer = await ask(client, 'ban-user', data); });
    assert.deepEqual([answer, toasts], [{ error: message }, [message]]);
  };

  await t.test('who may ban whom', async () => {
    const target = await member();
    await refused(P, { userId: target.id }, "You don't have permission to ban users");
    await refused(M, { userId: mod.id }, "You can't ban yourself");
    await refused(admin, { userId: boss.id }, "You can't ban yourself");
    await refused(M, { userId: boss.id }, 'You cannot ban an admin');
    await refused(M, { userId: peer.id }, "You can't ban a user with equal or higher rank");
    await refused(J, { userId: mod.id }, "You can't ban a user with equal or higher rank");
    await refused(M, { userId: 999999 }, 'User not found');
    for (const data of [null, 'x', {}, { userId: String(target.id) }]) {
      assert.deepEqual(await heard(M, 'error-msg', async () => assert.deepEqual(await ask(M, 'ban-user', data), { error: 'Invalid request' })), []);
    }
    assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM bans').get()).n, 0);
    assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'user_ban'").get()).n, 0);
    // An admin may ban another admin.
    assert.deepEqual(await ask(admin, 'ban-user', { userId: other.id }), { success: true, ipBanned: 0 });
    assert.ok(await ban(other.id));
  });

  await t.test('a ban cuts off every device, keeps them out and is recorded', async () => {
    const target = await member();
    const { channel, clients: [phone, watcher] } = await channelWith([target, plain], 'Banned from', 'c0051001');
    const laptop = await connect(target.token);
    assert.equal(await page(admin, target), 200);
    const notices = later(Promise.all([phone, laptop].map(client => packet(client, 'banned'))));
    const closed = later(Promise.all([phone, laptop].map(gone)));
    const without = list => !list.some(person => person.id === target.id);
    const names = later(packet(watcher, 'channel-members', data => data.channelCode === channel.code && without(data.members)));
    const online = later(packet(watcher, 'online-users', data => data.channelCode === channel.code && without(data.users)));
    const toasts = await heard(M, 'error-msg', async () => {
      assert.deepEqual(await ask(M, 'ban-user', { userId: target.id, reason: ' ' + 'r'.repeat(210) }), { success: true, ipBanned: 0 });
    });
    const reason = 'r'.repeat(200);
    assert.deepEqual(toasts, ['Banned ' + target.username]);
    assert.deepEqual(await notices, [{ reason }, { reason }]);
    await closed;
    assert.ok((await names).members.some(person => person.id === plain.id));
    await online;
    assert.equal(await turnedAway(admin, target.token), 'You have been banned from this server');
    assert.ok([401, 403].includes(await page(admin, target)));
    assert.deepEqual({ ...await ban(target.id) }, { banned_by: mod.id, reason });
    const [entry] = await audits('user_ban', target.id);
    assert.deepEqual([entry.by, entry.name, entry.reason, entry.scrubMessages, entry.purgeMessages, entry.banIp], [mod.id, target.username, reason, false, false, false]);
    assert.ok(await db.prepare("SELECT 1 FROM mod_cases WHERE user_id = ? AND type = 'ban'").get(target.id));
  });

  await t.test('banning again takes the ban over, unless it stands above you', async () => {
    const target = await member();
    await ask(M, 'ban-user', { userId: target.id, reason: 'first' });
    await refused(J, { userId: target.id }, 'That ban was placed by an admin or by someone of equal or higher rank');
    await refused(B, { userId: target.id }, 'That ban was placed by an admin or by someone of equal or higher rank');
    assert.ok((await ask(M, 'ban-user', { userId: target.id, reason: 'second' })).success);
    assert.equal((await ban(target.id)).reason, 'second');
    assert.ok((await ask(admin, 'ban-user', { userId: target.id, reason: 'third' })).success);
    await refused(M, { userId: target.id }, 'That ban was placed by an admin or by someone of equal or higher rank');
    assert.deepEqual({ ...await ban(target.id) }, { banned_by: boss.id, reason: 'third' });
  });

  await t.test('their addresses are banned with them', async () => {
    const target = await member(), shared = '203.0.113.20';
    await connect(target.token, from('203.0.113.10'));
    await connect(target.token, from('203.0.113.11'));
    for (const ip of ['::ffff:203.0.113.11', shared, '127.0.0.1']) await used(target, ip);
    await used(peer, shared);
    const toasts = await heard(M, 'error-msg', async () => {
      assert.deepEqual(await ask(M, 'ban-user', { userId: target.id, banIp: true }),
        { success: true, ipBanned: 0, warning: "IP ban skipped: you don't have ban_ip permission" });
    });
    assert.deepEqual(toasts, ['Banned ' + target.username, "IP ban skipped: you don't have ban_ip permission"]);
    assert.equal(await ipBan('203.0.113.10'), undefined);
    await db.prepare('DELETE FROM bans WHERE user_id = ?').run(target.id);

    const linked = await heard(B, 'error-msg', async () => {
      assert.deepEqual(await ask(B, 'ban-user', { userId: target.id, reason: 'spam', banIp: true }), { success: true, ipBanned: 2 });
    });
    assert.deepEqual(linked, ['Banned ' + target.username, `Also banned 2 IPs linked to ${target.username}`]);
    for (const ip of ['203.0.113.10', '203.0.113.11']) {
      assert.deepEqual({ ...await ipBan(ip) }, { banned_by: both.id, reason: `[Linked to ${target.username}] spam` });
      assert.equal(await turnedAway(admin, plain.token, from(ip)), 'Your IP has been banned from this server');
    }
    // Shared with someone of equal rank, and this machine.
    assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM ip_bans').get()).n, 2);
    assert.deepEqual(await audits('ip_ban_bulk', target.id), [{ by: both.id, name: target.username, count: 2, reason: `[Linked to ${target.username}] spam` }]);

    // An address whose ban stands above the moderator is left as it is.
    const next = await member();
    await db.prepare('UPDATE ip_bans SET banned_by = ? WHERE ip = ?').run(boss.id, '203.0.113.10');
    await used(next, '203.0.113.10');
    assert.deepEqual(await ask(B, 'ban-user', { userId: next.id, banIp: true }),
      { success: true, ipBanned: 0, warning: `No recorded IPs to ban for ${next.username}` });
    assert.equal((await ipBan('203.0.113.10')).banned_by, boss.id);
  });

  await t.test('a failure is reported, and leaves no half ban', async () => {
    const target = await member();
    await used(target, '203.0.113.30');
    await failing('bans', 'INSERT', () => refused(B, { userId: target.id }, 'Failed to ban user'));
    assert.equal(await ban(target.id), undefined);
    await failing('ip_bans', 'INSERT', async () => assert.deepEqual(await ask(B, 'ban-user', { userId: target.id, banIp: true }),
      { success: true, ipBanned: 0, warning: 'Failed to ban linked IPs' }));
    assert.ok(await ban(target.id));
  });

  await t.test('removing messages with a ban', async () => {
    const target = await member(), writer = await member();
    const { channel, clients: [, reader] } = await channelWith([target, writer], 'Messages', 'c0051002');
    const post = (person, content) => db.prepare('INSERT INTO messages (channel_id, user_id, content) VALUES (?, ?, ?) RETURNING id').get(channel.id, person.id, content);
    const kept = await post(writer, 'stays'), own = await post(target, 'spam');
    const text = async row => (await db.prepare('SELECT content FROM messages WHERE id = ?').get(row.id))?.content;
    if (kind === 'postgres') {
      // Nothing there can do it yet, so nobody is told it was done.
      for (const option of ['scrubMessages', 'purgeMessages']) {
        await refused(M, { userId: target.id, [option]: true }, "A ban can't remove messages on this server yet. Ban without that option.");
      }
      await refused(P, { userId: target.id, scrubMessages: true }, "You don't have permission to ban users");
      assert.equal(await ban(target.id), undefined);
      assert.deepEqual([await text(own), await text(kept)], ['spam', 'stays']);
      return;
    }
    const purged = packet(reader, 'user-messages-purged');
    assert.ok((await ask(M, 'ban-user', { userId: target.id, purgeMessages: true, purgeMessage: 'gone' })).success);
    assert.deepEqual(await purged, { channelCode: channel.code, userId: target.id, placeholder: 'gone' });
    assert.deepEqual([await text(own), await text(kept)], ['gone', 'stays']);
    const scrubbed = packet(reader, 'messages-purged');
    assert.ok((await ask(M, 'ban-user', { userId: target.id, scrubMessages: true })).success);
    assert.deepEqual(await scrubbed, { channelCode: channel.code, userId: target.id });
    assert.deepEqual([await text(own), await text(kept)], [undefined, 'stays']);
  });

  await t.test('two admins banning each other at once', async () => {
    const pairs = await Promise.all([1, 2, 3, 4].map(async n => {
      const people = [await account(`Left${n}`, { isAdmin: true }), await account(`Right${n}`, { isAdmin: true })];
      return { people, clients: await Promise.all(people.map((p, i) => connect(p.token, from(`198.18.1.${n * 2 + i}`)))) };
    }));
    for (const { people: [left, right], clients: [L, R] } of pairs) {
      const closed = later(Promise.race([gone(L), gone(R)]));
      L.emit('ban-user', { userId: right.id });
      R.emit('ban-user', { userId: left.id });
      await closed;
      await wait(200);
      assert.equal([await ban(left.id), await ban(right.id)].filter(Boolean).length, 1);
    }
  });

  if (kind !== 'postgres') return;

  await t.test('a rank change under way decides the ban', async () => {
    const target = await member();
    const makeAdmin = tx => tx.prepare('UPDATE users SET is_admin = 1 WHERE id = ?').run(target.id);
    assert.deepEqual(await during(makeAdmin, () => ask(M, 'ban-user', { userId: target.id })), { error: 'You cannot ban an admin' });
    const acting = await account('Acting', { isAdmin: true });
    const A = await connect(acting.token, from('198.18.0.9'));
    const demote = tx => tx.prepare('UPDATE users SET is_admin = 0 WHERE id = ?').run(acting.id);
    assert.deepEqual(await during(demote, () => ask(A, 'ban-user', { userId: mod.id })), { error: "You don't have permission to ban users" });
    assert.equal(await ban(target.id) || await ban(mod.id), undefined);
  });

  await t.test('a connection under way is held to the ban', async () => {
    for (const [change, address] of [
      [(tx, person) => tx.prepare('INSERT INTO bans (user_id, banned_by) VALUES (?, ?)').run(person.id, boss.id), '203.0.113.40'],
      [(tx, person) => tx.prepare('UPDATE users SET password_version = 2 WHERE id = ?').run(person.id), '203.0.113.41'],
      [async () => assert.equal(await emit(admin, 'ban-ip', 'error-msg', { ip: '203.0.113.42' }), 'Banned IP 203.0.113.42'), '203.0.113.42'],
    ]) {
      // Coming back from away writes to the account, which holds the
      // connection up after its checks and before it is let in.
      const person = await member();
      await db.prepare("UPDATE users SET status = 'away' WHERE id = ?").run(person.id);
      const lock = tx => tx.prepare('SELECT 1 FROM users WHERE id = ? FOR UPDATE').get(person.id);
      assert.equal(await during(lock, () => turnedAway(admin, person.token, from(address)), tx => change(tx, person)), 'cut off');
    }
  });
});

onBothServers('banning an address', async (t, server) => {
  const { kind, db, account, connect, drain } = server;
  const { staff, heard, turnedAway, failing, during, ipBan, used, audits, later, gone } = helpers(server);
  const boss = await account('Boss', { isAdmin: true }), other = await account('OtherBoss', { isAdmin: true });
  const mod = await staff('Mod', 50, ['ban_ip']), peer = await staff('Peer', 50, ['ban_ip']), low = await staff('Low', 20, ['ban_ip']);
  const plain = await staff('Plain', 60, ['ban_user']);
  const [admin, M, L, P] = [await connect(boss.token, from('198.18.0.1')), await connect(mod.token, from('198.18.0.2')),
    await connect(low.token, from('198.18.0.3')), await connect(plain.token, from('198.18.0.4'))];
  const banIp = (client, ip, reason) => emit(client, 'ban-ip', 'error-msg', { ip, reason });
  const unbanIp = (client, ip) => emit(client, 'unban-ip', 'error-msg', { ip });
  const total = async () => (await db.prepare('SELECT COUNT(*) AS n FROM ip_bans').get()).n;

  await t.test('what may not be banned', async () => {
    await used(other, '198.51.100.7');
    await used(peer, '198.51.100.8');
    await used(mod, '198.51.100.9');
    assert.equal(await banIp(P, '203.0.113.1'), "You don't have permission to ban IPs");
    for (const ip of ['', 'x', '1.2.3.4/33', null]) assert.equal(await banIp(M, ip), 'Invalid IP address or CIDR range');
    assert.equal(await banIp(M, '203.0.0.0/15'), 'That range is too wide. The widest you can ban is /16.');
    assert.equal(await banIp(M, '2001:db8::/47'), 'That range is too wide. The widest you can ban is /48.');
    assert.equal(await banIp(admin, '203.0.0.0/7'), 'That range is too wide. The widest you can ban is /8.');
    assert.equal(await banIp(admin, '2001:db8::/31'), 'That range is too wide. The widest you can ban is /32.');
    assert.equal(await banIp(admin, '127.0.0.0/8'), "That would ban the server's own machine.");
    assert.equal(await banIp(admin, '198.18.0.1'), 'That would ban your own address.');
    assert.equal(await banIp(M, '198.51.100.9'), 'That would ban an address you use.');
    assert.equal(await banIp(M, '198.51.100.7'), 'That address is used by the admin.');
    assert.equal(await banIp(M, '198.51.100.8'), 'That address is used by someone of equal or higher rank.');
    assert.deepEqual(await heard(M, 'error-msg', async () => M.emit('ban-ip', null)), []);
    assert.equal(await total(), 0);
    assert.equal(await banIp(admin, '198.51.100.7'), 'Banned IP 198.51.100.7', 'the admin may ban one another admin used');
    assert.equal(await unbanIp(admin, '198.51.100.7'), 'Unbanned IP 198.51.100.7');
  });

  await t.test('a connection leaves its address for the check', async () => {
    assert.equal(await banIp(M, '198.18.0.4'), 'That address is used by someone of equal or higher rank.');
    const roamer = await account('Roamer');
    for (let n = 1; n <= 6; n++) {
      await db.prepare("UPDATE user_ips SET last_seen = ? WHERE user_id = ? AND ip = ?").run(`2020-01-01 00:00:0${n}`, roamer.id, `192.0.2.${n - 1}`);
      (await connect(roamer.token, from(`192.0.2.${n}`))).disconnect();
    }
    const kept = (await db.prepare('SELECT ip FROM user_ips WHERE user_id = ? ORDER BY ip').all(roamer.id)).map(row => row.ip);
    assert.deepEqual(kept, [2, 3, 4, 5, 6].map(n => `192.0.2.${n}`), 'the latest five');
  });

  await t.test('a range is cut off and kept out at once, on every way in', async () => {
    const inside = await account('Inside'), outside = await account('Outside');
    const near = await connect(inside.token, from('203.0.113.77')), far = await connect(outside.token, from('203.0.114.77'));
    const notice = later(packet(near, 'banned')), closed = gone(near);
    assert.equal(await banIp(M, '::ffff:203.0.113.77', 'x'), 'Banned IP 203.0.113.77');
    assert.deepEqual(await notice, { reason: 'x' });
    await closed;
    assert.equal(await banIp(M, ' 203.0.113.0/24 ', ' ' + 'r'.repeat(210)), 'Banned IP 203.0.113.0/24');
    const visit = address => fetch(admin.io.uri + '/api/health', { headers: { 'x-forwarded-for': address } });
    assert.equal((await visit('203.0.113.78')).status, 403);
    assert.equal((await visit('203.0.114.77')).status, 200);
    assert.equal(await turnedAway(admin, inside.token, from('203.0.113.79')), 'Your IP has been banned from this server');
    await drain(far);
    assert.ok(far.connected);
    assert.deepEqual({ ...await ipBan('203.0.113.0/24') }, { banned_by: mod.id, reason: 'r'.repeat(200) });
    assert.deepEqual(await audits('ip_ban', '203.0.113.0/24'), [{ by: mod.id, name: '203.0.113.0/24', reason: 'r'.repeat(200) }]);
  });

  await t.test('a ban from above stands', async () => {
    assert.equal(await banIp(admin, '192.0.2.50'), 'Banned IP 192.0.2.50');
    const above = 'That IP ban was placed by an admin or by someone of equal or higher rank';
    assert.equal(await banIp(M, '192.0.2.50'), above);
    assert.equal(await banIp(L, '203.0.113.0/24'), above);
    assert.equal(await unbanIp(M, '192.0.2.50'), "You can't undo an IP ban placed by an admin");
    assert.equal(await unbanIp(L, '203.0.113.0/24'), "You can't undo an IP ban placed by someone of equal or higher rank");
    assert.equal(await unbanIp(P, '203.0.113.0/24'), "You don't have permission to unban IPs");
    assert.deepEqual([(await ipBan('192.0.2.50')).banned_by, (await ipBan('203.0.113.0/24')).banned_by], [boss.id, mod.id]);
  });

  await t.test('the list goes to those who may ban addresses', async () => {
    const list = await emit(L, 'get-ip-bans', 'ip-ban-list');
    const row = list.find(entry => entry.ip === '203.0.113.0/24');
    assert.deepEqual(Object.keys(row).sort(), ['banned_by_name', 'created_at', 'ip', 'reason']);
    assert.equal(row.banned_by_name, 'Mod');
    assert.match(row.created_at, /Z$/);
    assert.equal(list.length, await total());
    assert.deepEqual(await emit(P, 'get-ip-bans', 'ip-ban-list'), []);
  });

  await t.test('lifting a ban lets the address back in at once', async () => {
    const lists = await heard(M, 'ip-ban-list', async () => assert.equal(await unbanIp(M, '203.0.113.0/24'), 'Unbanned IP 203.0.113.0/24'));
    assert.equal(lists.length, 1);
    assert.ok(!lists[0].some(entry => entry.ip === '203.0.113.0/24'));
    assert.equal((await fetch(admin.io.uri + '/api/health', { headers: { 'x-forwarded-for': '203.0.113.78' } })).status, 200);
    assert.deepEqual(await audits('ip_unban', '203.0.113.0/24'), [{ by: mod.id, name: '203.0.113.0/24' }]);
    // One saved in an older form.
    await db.prepare('INSERT INTO ip_bans (ip, banned_by) VALUES (?, ?)').run('::ffff:192.0.2.60', mod.id);
    assert.equal(await unbanIp(M, '::ffff:192.0.2.60'), 'Unbanned IP 192.0.2.60');
    assert.equal(await ipBan('::ffff:192.0.2.60'), undefined);
    await drain(M);
    // Nothing to lift: only the list comes back. No address: nothing at all.
    for (const [data, answers] of [[{ ip: '192.0.2.61' }, 1], [{ ip: ' ' }, 0], [null, 0]]) {
      const got = [];
      const toasts = await heard(M, 'error-msg', async () => got.push(...await heard(M, 'ip-ban-list', async () => M.emit('unban-ip', data))));
      assert.deepEqual([toasts, got.length], [[], answers]);
    }
  });

  await t.test('a failure is reported', async () => {
    await failing('ip_bans', 'INSERT', async () => assert.equal(await banIp(M, '203.0.113.5'), 'Failed to ban IP'));
    assert.equal(await banIp(M, '203.0.113.5'), 'Banned IP 203.0.113.5');
    await failing('ip_bans', 'DELETE', async () => assert.equal(await unbanIp(M, '203.0.113.5'), 'Failed to unban IP'));
    assert.ok(await ipBan('203.0.113.5'));
  });

  if (kind !== 'postgres') return;
  await t.test('an admin losing that rank meanwhile changes nothing', async () => {
    for (const [event, ip, error] of [['ban-ip', '203.0.113.6', 'ban'], ['unban-ip', '203.0.113.5', 'unban']]) {
      const acting = await account('Acting ' + event, { isAdmin: true });
      const A = await connect(acting.token);
      const demote = tx => tx.prepare('UPDATE users SET is_admin = 0 WHERE id = ?').run(acting.id);
      assert.equal(await during(demote, () => emit(A, event, 'error-msg', { ip })), `You don't have permission to ${error} IPs`);
    }
    assert.ok(await ipBan('203.0.113.5'));
    assert.equal(await ipBan('203.0.113.6'), undefined);
  });
});

onBothServers("a member's sessions", async (t, server) => {
  const { kind, db, account, connect, drain } = server;
  const { staff, turnedAway, failing, during, audits, later, gone } = helpers(server);
  const boss = await account('Boss', { isAdmin: true });
  const mod = await staff('Mod', 50, ['ban_user']), peer = await staff('Peer', 50, ['ban_user']), member = await account('Member');
  const robot = await account('Robot');
  await db.prepare('UPDATE users SET is_bot = 1 WHERE id = ?').run(robot.id);
  await db.prepare("UPDATE users SET display_name = 'Some One' WHERE id = ?").run(member.id);
  const admin = await connect(boss.token), M = await connect(mod.token);
  const agent = (address, name) => ({ extraHeaders: { 'x-forwarded-for': address, 'user-agent': name } });
  const phone = await connect(member.token, agent('203.0.113.1', 'Mozilla/5.0 (Linux; Android 14) Chrome/120.0 Mobile Safari/537.36'));
  const laptop = await connect(member.token, agent('203.0.113.2', 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/121.0'));

  await t.test('who may see or end them', async () => {
    for (const event of ['get-member-sessions', 'revoke-member-sessions']) {
      const refused = async (client, data, error) => assert.deepEqual(await ask(client, event, data), { error });
      for (const data of [null, 'x', {}, { userId: String(member.id) }]) await refused(admin, data, 'Invalid request');
      await refused(phone, { userId: mod.id }, "You don't have permission to manage sessions");
      await refused(M, { userId: mod.id }, 'Use Settings > Sessions for your own sessions');
      await refused(admin, { userId: 999999 }, 'User not found');
      await refused(admin, { userId: robot.id }, 'Bots have no sessions');
      for (const { id } of [boss, peer]) await refused(M, { userId: id }, "You can't do that to someone of equal or higher rank");
      M.emit(event, { userId: member.id }); // without a callback nothing happens
    }
    await drain(M);
    await drain(phone);
    assert.ok(phone.connected && laptop.connected && admin.connected);
    assert.equal((await db.prepare('SELECT password_version AS v FROM users WHERE id = ?').get(member.id)).v, 1);
  });

  await t.test('they are listed without addresses', async () => {
    for (const client of [admin, M]) {
      const { sessions } = await ask(client, 'get-member-sessions', { userId: member.id });
      assert.deepEqual(sessions.map(s => [s.id, s.device, s.current]), [[phone.id, 'Chrome on Android', false], [laptop.id, 'Firefox on Linux', false]]);
      for (const session of sessions) {
        assert.deepEqual(Object.keys(session).sort(), ['current', 'device', 'id', 'since']);
        assert.ok(Math.abs(Date.now() - session.since) < 60000);
      }
    }
  });

  await t.test('ending them signs every device out, and the old token stops working', async () => {
    assert.equal(await page(admin, member), 200);
    const told = later(Promise.all([phone, laptop].map(client => packet(client, 'force-logout'))));
    const closed = later(Promise.all([phone, laptop].map(gone)));
    assert.deepEqual(await ask(M, 'revoke-member-sessions', { userId: member.id }), { ok: true, closed: 2 });
    assert.deepEqual(await told, [{ reason: 'sessions_revoked' }, { reason: 'sessions_revoked' }]);
    await closed;
    assert.equal(await turnedAway(admin, member.token), 'Invalid token');
    assert.equal(await page(admin, member), 401);
    const [entry] = await audits('user_sessions_revoke', member.id);
    assert.deepEqual([entry.by, entry.sessions], [mod.id, 2]);
  });

  if (kind !== 'postgres') return;
  await t.test('a failure is reported', () => failing('users', 'UPDATE', async () => {
    assert.deepEqual(await ask(M, 'revoke-member-sessions', { userId: member.id }), { error: 'Failed to end their sessions' });
  }));
  await t.test('a rank change under way decides', async () => {
    const promote = tx => tx.prepare('UPDATE users SET is_admin = 1 WHERE id = ?').run(member.id);
    assert.deepEqual(await during(promote, () => ask(M, 'revoke-member-sessions', { userId: member.id })), { error: "You can't do that to someone of equal or higher rank" });
    const acting = await account('Acting', { isAdmin: true });
    const A = await connect(acting.token);
    const demote = tx => tx.prepare('UPDATE users SET is_admin = 0 WHERE id = ?').run(acting.id);
    assert.deepEqual(await during(demote, () => ask(A, 'revoke-member-sessions', { userId: peer.id })), { error: "You don't have permission to manage sessions" });
  });
});
