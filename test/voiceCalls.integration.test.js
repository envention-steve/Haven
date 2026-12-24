'use strict';

/**
 * Voice calls on SQLite and PostgreSQL: who may join, who hears the
 * signalling, who may remove whom, and when someone's place in a call ends.
 *
 *   node --test test/voiceCalls.integration.test.js
 */

const assert = require('node:assert/strict');
const { setTimeout: wait } = require('node:timers/promises');
const { onBothServers, packet, emit } = require('./bothServers');

const ROOM = 'aaaa1111';
const OTHER = 'bbbb2222';

const join = (socket, code = ROOM) => emit(socket, 'voice-join', 'voice-existing-users', { code });
const refused = (socket, data = { code: ROOM }, event = 'voice-join') => emit(socket, event, 'error-msg', data);
// The next list of who is in the call that names exactly these people.
const roster = (socket, people, code = ROOM) => packet(socket, 'voice-users-update', data => data.channelCode === code &&
  data.users.map(u => u.id).sort().join() === people.map(p => p.id).sort().join());

function record(socket) {
  const heard = [];
  socket.onAny((event, data) => heard.push({ event, data }));
  heard.of = event => heard.filter(e => e.event === event).map(e => e.data);
  return heard;
}
// Everything these sockets sent has been handled, and what it set off has arrived.
async function settle(server, ...sockets) {
  for (const socket of sockets) await server.drain(socket);
  await wait(200);
}
async function role(db, name, level, permissions = []) {
  const { id } = await db.prepare("INSERT INTO roles (name, level, scope) VALUES (?, ?, 'server') RETURNING id").get(name, level);
  for (const permission of permissions) await db.prepare('INSERT INTO role_permissions (role_id, permission, allowed) VALUES (?, ?, 1)').run(id, permission);
  return id;
}
const give = (db, person, roleId) => db.prepare('INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)').run(person.id, roleId);
async function speakers(server, ...names) {
  const voice = await role(server.db, 'Speaker', 5, ['use_voice']);
  const people = [];
  for (const name of names) {
    const person = await server.account(name);
    await give(server.db, person, voice);
    people.push(person);
  }
  return people;
}
async function room(db, people, code, fields = {}) {
  const names = ['name', 'code', ...Object.keys(fields)];
  const channel = await db.prepare(`INSERT INTO channels (${names.join(', ')}) VALUES (${names.map(() => '?').join(', ')}) RETURNING id, code`)
    .get('room ' + code, code, ...Object.values(fields));
  for (const person of people) await db.prepare('INSERT INTO channel_members (channel_id, user_id) VALUES (?, ?)').run(channel.id, person.id);
  return channel;
}
const change = (db, code, fields) => db.prepare(`UPDATE channels SET ${Object.keys(fields).map(k => k + ' = ?').join(', ')} WHERE code = ?`)
  .run(...Object.values(fields), code);
const setting = (db, key, value) => db.prepare('INSERT INTO server_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value').run(key, value);

// PostgreSQL reads the permission to talk after the membership. Hold that
// read so something else can happen between a check and the joining itself.
// SQLite checks and joins in one turn: there is no such moment.
async function whileChecking(server, start, meanwhile = () => {}, joining = 1) {
  if (server.kind === 'sqlite') { start(); return meanwhile(); }
  await server.db.withTransaction(async tx => {
    await tx.exec('LOCK TABLE user_role_perms IN ACCESS EXCLUSIVE MODE');
    start();
    for (let i = 0; ; i++) {
      const { n } = await server.db.prepare(`SELECT COUNT(*) AS n FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
        WHERE NOT l.granted AND c.relname = 'user_role_perms' AND c.relnamespace = current_schema()::regnamespace`).get();
      if (Number(n) === joining) break;
      assert.ok(i < 100, 'the check never reached the permission');
      await wait(50);
    }
    await meanwhile();
  });
}

onBothServers('people in a call hear each other come, mute, talk and go; others see only the list', async (t, server) => {
  const [ann, ben, cat] = await speakers(server, 'ann', 'ben', 'cat');
  const { clients: [a, b, c] } = await server.channelWith([ann, ben, cat], 'lounge', ROOM, { voice_bitrate: 64 });
  assert.deepEqual(await join(a), { channelCode: ROOM, users: [], voiceBitrate: 64, transport: 'direct' });
  const [heardA, heardC] = [record(a), record(c)];
  const both = roster(c, [ann, ben]);
  const count = packet(c, 'voice-count-update', d => d.code === ROOM && d.count === 2);
  const existing = await join(b);
  assert.deepEqual(existing.users.map(u => [u.id, u.username, u.isMuted]), [[ann.id, 'ann', false]]);
  const listed = (await both).users.find(u => u.id === ben.id);
  assert.equal(listed.roleName, 'Speaker');
  assert.deepEqual(listed.roles.map(r => r.name), ['Speaker']);
  await count;
  assert.deepEqual(heardA.of('voice-user-joined').map(d => [d.channelCode, d.user.id]), [[ROOM, ben.id]]);

  const flag = (key, value) => packet(c, 'voice-users-update', d => d.users.some(u => u.id === ben.id && u[key] === value));
  for (const [event, sent, key] of [['voice-mute-state', 'muted', 'isMuted'], ['voice-deafen-state', 'deafened', 'isDeafened']]) {
    for (const value of [true, false]) {
      const seen = flag(key, value);
      b.emit(event, { code: ROOM, [sent]: value });
      await seen;
    }
  }
  b.emit('voice-speaking', { speaking: true });
  // Someone outside the call can neither talk in it nor change its list.
  c.emit('voice-speaking', { speaking: true });
  c.emit('voice-mute-state', { code: ROOM, muted: true });
  c.emit('voice-deafen-state', { code: ROOM, deafened: true });
  await settle(server, b, c);
  assert.deepEqual(heardA.of('voice-speaking'), [{ userId: ben.id, speaking: true }]);
  assert.deepEqual(heardC.of('voice-speaking'), []);
  assert.deepEqual(heardC.of('voice-user-joined'), []);
  assert.deepEqual(heardC.of('error-msg'), []);

  const alone = roster(c, [ann]);
  assert.deepEqual(await b.timeout(5000).emitWithAck('voice-leave', { code: ROOM }), { ok: true });
  const [last] = (await alone).users;
  assert.deepEqual([last.isMuted, last.isDeafened], [false, false]);
  assert.deepEqual(heardA.of('voice-user-left').map(d => d.user.id), [ben.id]);
  const heardB = record(b);
  b.emit('voice-speaking', { speaking: true });
  a.emit('voice-speaking', { speaking: true });
  await settle(server, a, b);
  assert.deepEqual(heardA.of('voice-speaking').map(d => d.userId), [ben.id, ann.id]);
  assert.deepEqual(heardB.of('voice-speaking'), []);
});

onBothServers('each check on joining a call refuses, on a rejoin too', async (t, server) => {
  const { db } = server;
  const [ann, ben] = await speakers(server, 'ann', 'ben');
  const mute = await server.account('mute');
  const outsider = await server.account('outsider');
  const boss = await server.account('admin', { isAdmin: true });
  const guest = await server.account('guest');
  await db.prepare('UPDATE users SET is_guest = 1 WHERE id = ?').run(guest.id);
  const key = await role(db, 'Key', 1);
  const { clients: [a, b, m, g] } = await server.channelWith([ann, ben, mute, guest], 'lounge', ROOM);
  const [o, admin] = [await server.connect(outsider.token), await server.connect(boss.token)];
  const goneAfter = async (socket, data) => {
    const told = packet(socket, 'voice-channel-gone', d => d.code === data.code);
    socket.emit('voice-rejoin', data);
    await told;
  };
  // A rejoin that is refused also tells the app its call is over. A join
  // does so only where voice was switched off.
  const both = async (socket, text, joining = 0) => {
    const heard = record(socket);
    assert.equal(await refused(socket), text);
    await settle(server, socket);
    assert.equal(heard.of('voice-channel-gone').length, joining);
    assert.equal(await refused(socket, { code: ROOM }, 'voice-rejoin'), text);
    await settle(server, socket);
    assert.equal(heard.of('voice-channel-gone').length, joining + 1);
    assert.deepEqual(heard.of('voice-existing-users'), []);
    socket.offAny();
  };

  // Members only, the server admin included.
  for (const socket of [o, admin]) {
    assert.equal(await refused(socket), 'Not a member of this channel');
    await goneAfter(socket, { code: ROOM });
  }
  // Codes that are no code, or no channel, are not answered; a rejoin is told the channel went.
  const heard = record(o);
  for (const data of [null, 'x', {}, { code: 5 }, { code: 'nope' }, { code: 'cccc3333' }]) o.emit('voice-join', data);
  for (const data of [null, 'x', {}, { code: 5 }, { code: 'nope' }]) o.emit('voice-rejoin', data);
  await settle(server, o);
  assert.deepEqual(heard.filter(e => e.event.startsWith('voice') || e.event === 'error-msg'), []);
  await goneAfter(o, { code: 'cccc3333' });

  await both(m, "You don't have permission to use voice chat");
  await change(db, ROOM, { role_gate: JSON.stringify({ mode: 'any', roles: [key] }) });
  await both(a, 'This channel needs a role you do not hold');
  await db.prepare('INSERT INTO channel_members (channel_id, user_id) SELECT id, ? FROM channels WHERE code = ?').run(boss.id, ROOM);
  await join(admin); // the admin passes the gate, and holds no role
  await admin.timeout(5000).emitWithAck('voice-leave', { code: ROOM });
  await change(db, ROOM, { role_gate: null, voice_enabled: 0 });
  await both(a, 'Voice is disabled in this channel', 1);
  await change(db, ROOM, { voice_enabled: 1 });

  await setting(db, 'guests_allow_voice', 'false');
  await both(g, 'Guests cannot join voice on this server');
  await setting(db, 'guests_allow_voice', 'true');
  await join(g); // without holding a role
  await change(db, ROOM, { voice_user_limit: 1 });
  await both(a, 'Voice is full (1/1)');
  // The one inside may come back to their own place.
  g.emit('voice-rejoin', { code: ROOM });
  assert.equal((await packet(g, 'voice-existing-users')).rejoin, true);
  await change(db, ROOM, { voice_user_limit: 2 });
  await join(a);
  await both(b, 'Voice is full (2/2)');
});

onBothServers('two people cannot both take the last place in a call', async (t, server) => {
  const people = await speakers(server, 'ann', 'ben', 'cat', 'dan');
  const { clients } = await server.channelWith(people, 'lounge', ROOM, { voice_user_limit: 1 });
  const heard = clients.map(record);
  await whileChecking(server, () => clients.forEach(socket => socket.emit('voice-join', { code: ROOM })), undefined, 4);
  await settle(server, ...clients);
  assert.equal(heard.flatMap(h => h.of('voice-existing-users')).length, 1);
  assert.deepEqual(heard.flatMap(h => h.of('error-msg')), Array(3).fill('Voice is full (1/1)'));
});

onBothServers('signalling goes from one person in a call to another in it, and nowhere else', async (t, server) => {
  const [ann, ben, cat, dan] = await speakers(server, 'ann', 'ben', 'cat', 'dan');
  await room(server.db, [dan], OTHER);
  const { clients: [a, b, c, d] } = await server.channelWith([ann, ben, cat, dan], 'lounge', ROOM);
  await join(a); await join(b); await join(d, OTHER);
  const from = { id: ann.id, username: 'ann' };
  const signals = [
    ['voice-offer', { offer: { type: 'offer', sdp: 'x' }, offerId: 'o1' }, { from }],
    ['voice-answer', { answer: { type: 'answer', sdp: 'y' }, offerId: 'o1' }, { from }],
    ['voice-ice-candidate', { candidate: { candidate: 'z' } }, { from }],
    ['voice-link-state', { down: true }, { from: { id: ann.id } }],
  ];
  for (const [event, body, sender] of signals) {
    const got = packet(b, event);
    a.emit(event, { code: ROOM, targetUserId: ben.id, ...body });
    assert.deepEqual(await got, { ...body, ...sender, channelCode: ROOM });
  }

  // Joining a big call sends more of these than other requests are allowed.
  let arrived = 0;
  const all = new Promise(resolve => b.on('voice-ice-candidate', () => { if (++arrived === 450) resolve(); }));
  for (let i = 0; i < 450; i++) a.emit('voice-ice-candidate', { code: ROOM, targetUserId: ben.id, candidate: { candidate: 'z' } });
  await all;
  await settle(server, a);

  const heard = [a, b, c, d].map(record);
  for (const [event, body] of signals) {
    // From someone outside the call, to someone outside it, or across calls.
    c.emit(event, { code: ROOM, targetUserId: ben.id, ...body });
    d.emit(event, { code: ROOM, targetUserId: ben.id, ...body });
    for (const target of [cat, dan]) a.emit(event, { code: ROOM, targetUserId: target.id, ...body });
    a.emit(event, { code: OTHER, targetUserId: dan.id, ...body });
    // Not what the event is made of.
    for (const bad of [null, 'x', { ...body, targetUserId: ben.id }, { code: ROOM, ...body }, { code: ROOM, targetUserId: String(ben.id), ...body }]) a.emit(event, bad);
  }
  const to = { code: ROOM, targetUserId: ben.id };
  const sdp = 'x'.repeat(49152);
  for (const [event, key] of [['voice-offer', 'offer'], ['voice-answer', 'answer']]) {
    for (const value of [undefined, 'text', { sdp }]) a.emit(event, { ...to, [key]: value });
    for (const offerId of [7, 'x'.repeat(97)]) a.emit(event, { ...to, [key]: { sdp: 'x' }, offerId });
  }
  for (const candidate of ['text', { candidate: 'x'.repeat(2048) }]) a.emit('voice-ice-candidate', { ...to, candidate });
  a.emit('voice-link-state', { ...to, down: 'yes' });
  await settle(server, a, c, d);
  for (const list of heard) assert.deepEqual(list.filter(e => signals.some(([event]) => event === e.event)), []);
});

onBothServers('a member is removed from a call only by someone in it, allowed to, above them', async (t, server) => {
  const { db } = server;
  const [ann, ben, cat, dan] = await speakers(server, 'ann', 'ben', 'cat', 'dan');
  const mod = await role(db, 'Mod', 50, ['kick_user']);
  for (const person of [ann, cat, dan]) await give(db, person, mod);
  const { clients: [a, b, c, d] } = await server.channelWith([ann, ben, cat, dan], 'lounge', ROOM);
  for (const socket of [a, b, c]) await join(socket);
  const heard = [b, c, d, a].map(record);
  const kick = (socket, target, code = ROOM) => refused(socket, { code, userId: target.id }, 'voice-kick');

  d.emit('voice-kick', { code: ROOM, userId: ben.id }); // a moderator, but not in the call
  for (const data of [null, 'x', { userId: ben.id }, { code: ROOM }, { code: ROOM, userId: 'x' }, { code: ROOM, userId: ann.id }]) a.emit('voice-kick', data);
  await settle(server, a, d);
  for (const list of heard) assert.deepEqual(list.of('error-msg'), []);
  assert.equal(await kick(b, ann), "You don't have permission to kick users from voice");
  assert.equal(await kick(a, cat), "You can't kick a user with equal or higher rank");
  assert.equal(await kick(a, dan), 'User is not in voice');
  await settle(server, a, b);
  for (const list of heard) assert.deepEqual(list.of('voice-kicked'), []);

  const without = roster(d, [ann, cat]);
  const kicked = packet(b, 'voice-kicked');
  assert.equal(await kick(a, ben), 'Kicked ben from voice');
  assert.deepEqual(await kicked, { channelCode: ROOM, kickedBy: 'ann' });
  await without;
  assert.deepEqual(heard[1].of('voice-user-left').map(x => x.user), [{ id: ben.id, username: 'ben' }]);
  let entry;
  for (let i = 0; i < 40 && !entry; i++) { entry = await db.prepare("SELECT * FROM audit_log WHERE action = 'voice_kick'").get(); await wait(50); }
  assert.deepEqual([entry.actor_id, entry.target_id, JSON.parse(entry.details).channel], [ann.id, ben.id, 'lounge']);
  // Out of the call: nothing of it reaches them any more.
  heard[0].length = 0;
  c.emit('voice-speaking', { speaking: true });
  c.emit('voice-offer', { code: ROOM, targetUserId: ben.id, offer: { sdp: 'x' } });
  await settle(server, c);
  assert.deepEqual([...heard[0].of('voice-speaking'), ...heard[0].of('voice-offer')], []);
});

onBothServers('one place per person: another device, another call and a reconnect', async (t, server) => {
  const [ann, ben] = await speakers(server, 'ann', 'ben');
  await room(server.db, [ben], OTHER);
  const { clients: [a, b] } = await server.channelWith([ann, ben], 'lounge', ROOM);
  await join(a); await join(b);
  await settle(server, a, b);
  const heard = record(a);
  // The same device asking again changes nothing for the others.
  b.emit('voice-rejoin', { code: ROOM });
  assert.equal((await packet(b, 'voice-existing-users')).skipRenegotiate, true);
  await settle(server, b);
  assert.deepEqual([...heard.of('voice-user-left'), ...heard.of('voice-user-joined')], []);

  const phone = await server.connect(ben.token);
  const replaced = packet(b, 'voice-kicked');
  await join(phone);
  assert.deepEqual(await replaced, { channelCode: ROOM, reason: 'Joined from another client' });
  assert.equal(heard.of('voice-user-left').length, 1);
  // The device that lost its place cannot give up the new one.
  b.emit('voice-leave', { code: ROOM });
  await settle(server, b);
  assert.equal(heard.of('voice-user-left').length, 1);

  // Back within seconds, still muted, and nobody was told they left.
  phone.emit('voice-mute-state', { code: ROOM, muted: true });
  await settle(server, phone);
  phone.disconnect();
  const back = await server.connect(ben.token);
  const muted = packet(a, 'voice-users-update', d => d.users.some(u => u.id === ben.id && u.isMuted));
  back.emit('voice-rejoin', { code: ROOM });
  assert.equal((await packet(back, 'voice-existing-users')).skipRenegotiate, true);
  await muted;
  await wait(4500);
  assert.equal(heard.of('voice-user-left').length, 1);
  a.emit('voice-offer', { code: ROOM, targetUserId: ben.id, offer: { sdp: 'x' } });
  await packet(back, 'voice-offer');

  // Joining another call leaves this one first.
  const alone = roster(a, [ann]);
  await join(back, OTHER);
  await alone;
});

onBothServers('who loses a channel, or their connection, leaves its call', async (t, server) => {
  const { db } = server;
  const [ann, ben, cat] = await speakers(server, 'ann', 'ben', 'cat');
  const boss = await server.account('admin', { isAdmin: true });
  const { clients: [a, b, c] } = await server.channelWith([ann, ben, cat], 'crew', ROOM, { is_dm: 1, created_by: ann.id });
  await change(db, ROOM, { is_group: 1 });
  await join(a); await join(b); await join(c);
  const heard = record(a);

  const out = packet(b, 'voice-kicked');
  a.emit('remove-group-member', { code: ROOM, userId: ben.id });
  assert.deepEqual(await out, { channelCode: ROOM, reason: 'You are no longer in this group' });
  assert.deepEqual(heard.of('voice-user-left').map(d => d.user.id), [ben.id]);
  const signals = record(b);
  a.emit('voice-offer', { code: ROOM, targetUserId: ben.id, offer: { sdp: 'x' } });
  a.emit('voice-speaking', { speaking: true });
  b.emit('voice-offer', { code: ROOM, targetUserId: ann.id, offer: { sdp: 'x' } });
  await settle(server, a, b);
  assert.deepEqual([...signals.of('voice-offer'), ...signals.of('voice-speaking'), ...heard.of('voice-offer')], []);

  c.disconnect();
  await packet(a, 'voice-user-left', d => d.user.id === cat.id);

  // The whole channel going ends the call in it.
  const admin = await server.connect(boss.token);
  await room(db, [ann, boss], OTHER);
  await emit(a, 'get-channels', 'channels-list');
  await join(a, OTHER);
  await emit(admin, 'enter-channel', 'online-users', { code: OTHER });
  const over = packet(a, 'channel-deleted', d => d.code === OTHER);
  admin.emit('delete-channel', { code: OTHER });
  await over;
  await settle(server, admin);
  heard.length = 0;
  a.emit('voice-speaking', { speaking: true });
  a.emit('voice-mute-state', { code: OTHER, muted: true });
  await settle(server, a);
  assert.deepEqual([...heard.of('voice-speaking'), ...heard.of('voice-users-update')], []);
});

onBothServers('access lost while a join is being checked keeps the person out', async (t, server) => {
  const [ann, ben, cat] = await speakers(server, 'ann', 'ben', 'cat');
  const { clients: [a, b, c] } = await server.channelWith([ann, ben, cat], 'crew', ROOM, { is_dm: 1, created_by: ann.id });
  await change(server.db, ROOM, { is_group: 1 });
  await whileChecking(server, () => b.emit('voice-join', { code: ROOM }), async () => {
    const removed = packet(b, 'kicked');
    a.emit('remove-group-member', { code: ROOM, userId: ben.id });
    await removed;
  });
  await settle(server, b, a);
  // Someone who hung up meanwhile is not put in the call either.
  await whileChecking(server, () => c.emit('voice-join', { code: ROOM }), async () => {
    c.disconnect();
    await wait(300);
  });
  if (server.kind === 'sqlite') await wait(4500); // it did join, then its connection ended
  await wait(300);
  assert.deepEqual((await join(a)).users, []);
});

onBothServers('a DM call rings the others, who can answer or decline it', async (t, server) => {
  const { db } = server;
  const [ann, ben, cat] = await speakers(server, 'ann', 'ben', 'cat');
  await room(db, [ann, cat], OTHER, { is_dm: 1 });
  const { clients: [a, b] } = await server.channelWith([ann, ben], 'dm', ROOM, { is_dm: 1 });
  const c = await server.connect(cat.token);
  const heard = record(c);
  const ring = packet(b, 'dm-call-ring');
  await join(a);
  const { callerId, isGroup } = await ring;
  assert.deepEqual([callerId, isGroup], [ann.id, false]);

  // A device that connects meanwhile learns of the call; other people do not.
  const phone = await server.connect(ben.token);
  const known = packet(phone, 'dm-call-state');
  phone.emit('get-channels');
  assert.deepEqual((await known).calls.map(x => [x.code, x.ringing]), [[ROOM, true]]);
  const none = packet(c, 'dm-call-state');
  c.emit('get-channels');
  assert.deepEqual((await none).calls, []);
  assert.equal(await refused(c), 'Not a member of this channel');

  // Only someone it rings for can decline.
  const caller = record(a);
  for (const data of [null, { code: 5 }, { code: ROOM }]) c.emit('dm-call-decline', data);
  await settle(server, c);
  assert.deepEqual(caller.of('dm-call-declined'), []);
  const stopped = packet(phone, 'dm-call-ring-stop');
  const alone = packet(a, 'dm-call-unanswered');
  b.emit('dm-call-decline', { code: ROOM });
  assert.deepEqual(await stopped, { code: ROOM, reason: 'declined' });
  assert.deepEqual(await alone, { code: ROOM, reason: 'declined' });
  assert.deepEqual(caller.of('dm-call-declined').map(d => d.userId), [ben.id]);

  // Hanging up before anyone answered leaves a missed call behind.
  const [again, missed] = [packet(c, 'dm-call-ring'), packet(a, 'new-message', d => d.channelCode === OTHER)];
  a.emit('get-channels'); // in every DM room
  await packet(a, 'channels-list');
  await join(a, OTHER);
  await again;
  a.emit('voice-leave', { code: OTHER });
  assert.equal((await missed).message.content, 'Missed call from ann');
  await settle(server, a);
  assert.deepEqual(heard.of('dm-call-ring-stop').map(d => d.reason), ['ended']);
  const saved = await db.prepare("SELECT user_id, type FROM messages WHERE type = 'missed_call'").all();
  assert.deepEqual(saved.map(m => [m.user_id, m.type]), [[ann.id, 'missed_call']]);
});

onBothServers('the list of who is in a call is for the members of its channel', async (t, server) => {
  const { db } = server;
  const [ann, ben, cat] = await speakers(server, 'ann', 'ben', 'cat');
  const { clients: [a, b, c] } = await server.channelWith([ann, ben, cat], 'lounge', ROOM);
  await join(a);
  const list = await emit(b, 'request-voice-users', 'voice-users-update', { code: ROOM });
  assert.deepEqual(list.users.map(u => u.id), [ann.id]);
  const count = await emit(b, 'get-voice-counts', 'voice-count-update');
  assert.deepEqual([count.code, count.count, count.users[0].id], [ROOM, 1, ann.id]);
  const key = await role(db, 'Key', 1);
  await settle(server, a, b);
  await change(db, ROOM, { role_gate: JSON.stringify({ mode: 'any', roles: [key] }) });
  const heard = record(b);
  b.emit('request-voice-users', { code: ROOM });
  b.emit('get-voice-counts');
  await settle(server, b);
  // The server admin is not a member of this one either.
  const admin = await server.connect((await server.account('admin', { isAdmin: true })).token);
  const seenByAdmin = record(admin);
  admin.emit('request-voice-users', { code: ROOM });
  admin.emit('get-voice-counts');
  await settle(server, admin);
  assert.deepEqual(seenByAdmin.filter(e => /^voice-(users|count)/.test(e.event)), []);
  assert.deepEqual(heard.filter(e => /^voice-(users|count)/.test(e.event)), []);
  if (server.kind === 'sqlite') return;
  // PostgreSQL checks again on every change, for a socket still subscribed.
  await change(db, ROOM, { role_gate: null });
  await db.prepare('DELETE FROM channel_members WHERE user_id = ?').run(ben.id);
  const seen = packet(c, 'voice-users-update', d => d.users[0]?.isMuted);
  a.emit('voice-mute-state', { code: ROOM, muted: true });
  await seen;
  await settle(server, a);
  assert.deepEqual(heard.filter(e => /^voice-(users|count)/.test(e.event)), []);
});

onBothServers('talking brings someone back from away', async (t, server) => {
  const [ann] = await speakers(server, 'ann');
  const { clients: [a] } = await server.channelWith([ann], 'lounge', ROOM);
  await join(a);
  await emit(a, 'set-status', 'status-updated', { status: 'away', statusText: 'tea' });
  assert.deepEqual(await emit(a, 'voice-activity', 'status-updated'), { status: 'online', statusText: 'tea' });
  assert.equal((await server.db.prepare('SELECT status FROM users WHERE id = ?').get(ann.id)).status, 'online');
  await emit(a, 'set-status', 'status-updated', { status: 'dnd', statusText: '' });
  const heard = record(a);
  a.emit('voice-activity');
  await settle(server, a);
  assert.deepEqual(heard.of('status-updated'), []);
});

onBothServers('screens, cameras and music still answer that they are not available on PostgreSQL', async (t, server) => {
  if (server.kind === 'sqlite') return;
  const [ann] = await speakers(server, 'ann');
  const { clients: [a] } = await server.channelWith([ann], 'lounge', ROOM);
  await a.timeout(5000).emitWithAck('voice-leave', { code: ROOM });
  for (const event of ['screen-share-started', 'screen-share-stopped', 'request-screen-renegotiate', 'request-video-keyframe',
    'webcam-started', 'webcam-stopped', 'stream-watch', 'stream-unwatch', 'music-share']) {
    assert.match(await refused(a, { code: ROOM }, event), /not available on this server yet/, event);
  }
});

onBothServers('a session that is no longer valid is out of its call with its next request', async (t, server) => {
  if (server.kind === 'sqlite') return; // a ban there ends the call itself
  const [ann, ben] = await speakers(server, 'ann', 'ben');
  const { clients: [a, b] } = await server.channelWith([ann, ben], 'lounge', ROOM);
  await join(a); await join(b);
  await server.db.prepare("INSERT INTO bans (user_id, banned_by, reason) VALUES (?, ?, '')").run(ann.id, ben.id);
  const left = packet(b, 'voice-user-left');
  const at = Date.now();
  a.emit('voice-speaking', { speaking: true });
  assert.equal((await left).user.id, ann.id);
  assert.ok(Date.now() - at < 2000, 'without the seconds a dropped connection gets');
});

onBothServers('idle people leave voice by the rule of their channel or its parent', async (t, { db }) => {
  const { afkRules, leaveIdleVoice } = require('../src/voiceAfk');
  const { runAsync } = require('../src/db/transactionSteps');
  await room(db, [], ROOM, { afk_sub_code: OTHER, afk_timeout_minutes: 5 });
  const { id } = await db.prepare('SELECT id FROM channels WHERE code = ?').get(ROOM);
  await room(db, [], OTHER, { parent_channel_id: id });
  await room(db, [], 'dddd4444', { parent_channel_id: id });
  await room(db, [], 'eeee5555', { afk_sub_code: '__leave__', afk_timeout_minutes: 1 });
  await room(db, [], 'ffff6666', { afk_sub_code: '__leave__', afk_timeout_minutes: 0 });
  const rules = await runAsync(afkRules(db));
  assert.deepEqual([...rules].map(([code, rule]) => [code, rule.afkSubCode, rule.timeout]).sort(), [
    [ROOM, OTHER, 5], ['dddd4444', OTHER, 5], ['eeee5555', '__leave__', 1]]);

  const minutes = { 1: 6, 2: 4, 3: 2, 4: 60 };
  const calls = { [ROOM]: [1, 2], eeee5555: [3], [OTHER]: [4] };
  const [sent, left] = [[], []];
  leaveIdleVoice({
    io: { sockets: { sockets: new Map([1, 2, 3, 4].map(n => ['s' + n, { id: n, emit: (event, data) => sent.push([n, event, data]) }])) } },
    handleVoiceLeave: (socket, code) => left.push([socket.id, code]),
    state: {
      voiceUsers: new Map(Object.entries(calls).map(([code, ids]) => [code, new Map(ids.map(n => [n, { id: n, socketId: 's' + n }]))])),
      voiceLastActivity: new Map(Object.entries(minutes).map(([n, idle]) => [Number(n), Date.now() - idle * 60000])),
    },
  }, rules);
  assert.deepEqual(left, [[1, ROOM], [3, 'eeee5555']]);
  assert.deepEqual(sent, [[1, 'voice-afk-move', { channelCode: OTHER }], [3, 'voice-afk-leave', { channelCode: 'eeee5555', minutes: 1 }]]);
});

onBothServers('a new name shows in the call at once', async (t, server) => {
  const [ann, ben] = await speakers(server, 'ann', 'ben');
  const { clients: [a, b] } = await server.channelWith([ann, ben], 'lounge', ROOM);
  await join(a);
  const seen = packet(b, 'voice-users-update', d => d.users[0]?.username === 'Annie');
  a.emit('rename-user', { username: 'Annie' });
  await seen;
});
