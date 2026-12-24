'use strict';

// Banning a member or an address, and ending a member's sessions, on SQLite
// and PostgreSQL. Lifting a member's ban is in moderationReview.js.

const { utcStamp, isInt } = require('./helpers');
const { forgetSession } = require('../auth');
const { normalizeIp, ipMatches, isValidIpOrCidr, socketClientIp, isIPv4 } = require('../clientIp');
const { ipBanSteps } = require('../ipBanGuard');
const { deletableSql } = require('../protectedMessages');
const { scrubUserMessages } = require('../scrubMessages');
const { listUserSessions } = require('../userSessions');
const createModerationEvents = require('./moderationEvents');

// A purge leaves protected messages, and thread heads holding one, as they
// are (src/protectedMessages.js).
const SCRUBBABLE = deletableSql('m');

// PostgreSQL: the request was let in before this transaction began. Keep both
// accounts as they are until it ends, so a rank or admin change cannot pass
// it, and stop if the person asking was banned or signed out since.
function* hold(tx, user, targetId = user.id) {
  if (tx.kind !== 'postgres') return true;
  yield tx.prepare(`SELECT id FROM users WHERE id IN (?, ?) ORDER BY id${tx.sql.lock('noKeyUpdate')}`).all(user.id, targetId);
  return !!(yield tx.prepare(`SELECT 1 FROM users u WHERE u.id = ? AND COALESCE(u.password_version, 1) = ?
    AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.user_id = u.id)`).get(user.id, user.pwv || 1));
}

// Why this person may not undo a ban placed by that one: 'admin' or 'rank',
// or null when they may. The same rule as unban-user and the HTTP routes
// (modMayUndo in server.js). Placing a ban again takes it over, so one they
// could not lift is not theirs to place again either.
function* heldBy(tx, access, userId, placedBy) {
  if (access.isAdmin || !placedBy || placedBy === userId) return null;
  if ((yield tx.prepare('SELECT is_admin FROM users WHERE id = ?').get(placedBy))?.is_admin) return 'admin';
  return (yield access.level(placedBy)) >= (yield access.level(userId)) ? 'rank' : null;
}

// Why an IP ban may not go in, or null. A ban that covers this machine, the
// person placing it, or anyone ranked at or above them locks out the people
// who would have to lift it, and one wide enough (0.0.0.0/0) locked out the
// whole server, the admin included. The widest range is /16 (IPv4) or /48
// (IPv6) for a moderator and /8 or /32 for the admin.
function* ipRefusal(tx, access, socket, entry) {
  const slash = entry.indexOf('/');
  if (slash !== -1) {
    const v4 = isIPv4(entry.slice(0, slash));
    const widest = access.isAdmin ? (v4 ? 8 : 32) : (v4 ? 16 : 48);
    if (parseInt(entry.slice(slash + 1), 10) < widest) return `That range is too wide. The widest you can ban is /${widest}.`;
  }
  // Staff who have used an address in the range. The admin may ban anyone
  // but themselves; a moderator nobody at or above their own rank.
  const refusal = yield* ipBanSteps(tx, entry, {
    getUserEffectiveLevel: access.level,
    actorId: socket.user.id,
    actorIp: socketClientIp(socket),
    protectAdmins: !access.isAdmin,
    protectLevel: access.isAdmin ? Infinity : yield access.level(socket.user.id),
  });
  if (refusal) return refusal;
  const prior = yield tx.prepare('SELECT banned_by FROM ip_bans WHERE ip = ?').get(entry);
  return prior && (yield* heldBy(tx, access, socket.user.id, prior.banned_by))
    ? 'That IP ban was placed by an admin or by someone of equal or higher rank' : null;
}

// Keeps the prefix of a range; only the address half is normalised.
function canonicalEntry(raw) {
  const slash = raw.indexOf('/');
  if (slash === -1) return normalizeIp(raw);
  return normalizeIp(raw.slice(0, slash)) + '/' + parseInt(raw.slice(slash + 1), 10);
}

const saveIpBan = (tx, ip, by, reason) => tx.prepare(`INSERT INTO ip_bans (ip, banned_by, reason, created_at) VALUES (?, ?, ?, ${tx.sql.now()})
  ON CONFLICT(ip) DO UPDATE SET banned_by = excluded.banned_by, reason = excluded.reason, created_at = excluded.created_at`).run(ip, by, reason);

function* ipBanList(tx) {
  const rows = yield tx.prepare(`
    SELECT b.ip, b.reason, b.created_at, COALESCE(u.display_name, u.username) AS banned_by_name
    FROM ip_bans b LEFT JOIN users u ON b.banned_by = u.id ORDER BY b.created_at DESC
  `).all();
  for (const row of rows) row.created_at = utcStamp(row.created_at);
  return rows;
}

// SQLite only. Replaces what they wrote with a placeholder rather than
// deleting it, for a visible "this user was banned" marker in the history.
function replaceMessages({ io, db, messageLog }, by, userId, placeholder) {
  const channels = db.prepare(
    `SELECT DISTINCT c.code FROM messages m JOIN channels c ON c.id = m.channel_id
     WHERE m.user_id = ? AND ${SCRUBBABLE} AND c.is_dm = 0`
  ).all(userId);
  // Reactions no longer make sense with the placeholder body.
  db.prepare(
    `DELETE FROM reactions WHERE message_id IN (SELECT m.id FROM messages m WHERE m.user_id = ? AND ${SCRUBBABLE} AND m.channel_id IN (SELECT id FROM channels WHERE is_dm = 0))`
  ).run(userId);
  // What they said is kept for moderators as if it had been deleted.
  // capture() also takes the replies under each message. Those belong to
  // other members and stay as they are, so they are not logged as deleted.
  const snapshot = messageLog?.capture(null, db.prepare(`SELECT m.id FROM messages m WHERE m.user_id = ? AND ${SCRUBBABLE}`).all(userId).map(r => r.id));
  const groups = (snapshot?.groups || [])
    .map(g => ({ ...g, rows: g.rows.filter(r => r.user_id === userId) }))
    .filter(g => g.rows.length);
  // The file name goes too, so attachments aren't shown. edited_at gets set
  // so the "edited" tag conveys the change.
  db.prepare(
    `UPDATE messages SET content = ?, original_name = NULL, edited_at = datetime('now')
     WHERE id IN (SELECT m.id FROM messages m WHERE m.user_id = ? AND ${SCRUBBABLE} AND m.channel_id IN (SELECT id FROM channels WHERE is_dm = 0))`
  ).run(placeholder, userId);
  messageLog?.deleted(groups.length ? { groups } : null, by, 'scrub');
  for (const { code } of channels) io.to(`channel:${code}`).emit('user-messages-purged', { channelCode: code, userId, placeholder });
}

module.exports = function registerBans(socket, ctx, on = socket.on.bind(socket)) {
  const { event, audit } = createModerationEvents(socket, ctx, on);
  // The sessions panel always asks for an answer. Without one, do nothing.
  const { event: answered } = createModerationEvents(socket, ctx, (name, handler) =>
    on(name, (data, cb) => { if (typeof cb === 'function') return handler(data, cb); }));
  const { io } = ctx;
  const toast = text => socket.emit('error-msg', text);
  const message = text => () => toast(text);
  const reasonIn = data => typeof data.reason === 'string' ? data.reason.trim().slice(0, 200) : '';

  // Close every connection that matches, telling it why.
  function cutOff(matches, name, body) {
    for (const peer of io.sockets.sockets.values()) {
      try {
        if (matches(peer)) { peer.emit(name, body); peer.disconnect(true); }
      } catch (err) {
        // Keep sweeping the rest. This client may stay connected until it
        // reloads; its next connection is refused.
        console.warn('[bans] could not check or disconnect a socket:', err.message);
      }
    }
  }
  // Then `next`, once the gates know the new list of banned addresses: at
  // once on SQLite, after reading it on PostgreSQL.
  function withNewIpBans(next) {
    const reading = ctx.invalidateIpBanCache?.();
    return reading ? reading.then(next) : next();
  }

  // ── Sessions ────────────────────────────────────────────
  function* sessionsTarget(tx, access, data, changing = false) {
    if (!data || typeof data !== 'object' || !isInt(data.userId)) return { error: 'Invalid request' };
    if (!(yield* access.can('ban_user'))) return { error: "You don't have permission to manage sessions" };
    if (data.userId === socket.user.id) return { error: 'Use Settings > Sessions for your own sessions' };
    if (changing && !(yield* hold(tx, socket.user, data.userId))) return { error: 'Invalid request' };
    const target = yield tx.prepare('SELECT id, COALESCE(display_name, username) AS name, is_admin, is_bot FROM users WHERE id = ?').get(data.userId);
    if (!target) return { error: 'User not found' };
    if (target.is_bot) return { error: 'Bots have no sessions' };
    if (!access.isAdmin && (target.is_admin || (yield access.level(target.id)) >= (yield access.level(socket.user.id)))) {
      return { error: "You can't do that to someone of equal or higher rank" };
    }
    return { target };
  }

  answered('get-member-sessions', function* (tx, access, data, reply) {
    const { error, target } = yield* sessionsTarget(tx, access, data);
    if (error) return reply({ error });
    // Their addresses stay on the server.
    return reply({ sessions: listUserSessions(io, target.id).map(({ ip, ...rest }) => rest) });
  }, { readOnly: true, onError: done => done({ error: 'Failed to load their sessions' }) });

  answered('revoke-member-sessions', function* (tx, access, data, reply) {
    const { error, target } = yield* sessionsTarget(tx, access, data, true);
    if (error) return reply({ error });
    const open = listUserSessions(io, target.id).length;
    yield tx.prepare('UPDATE users SET password_version = COALESCE(password_version, 1) + 1 WHERE id = ?').run(target.id);
    yield audit(tx, { action: 'user_sessions_revoke', target_id: target.id, target_name: target.name, details: { sessions: open } });
    return () => {
      forgetSession(target.id);
      cutOff(peer => peer.user?.id === target.id, 'force-logout', { reason: 'sessions_revoked' });
      reply({ ok: true, closed: open })();
    };
  }, { onError: done => done({ error: 'Failed to end their sessions' }) });

  // ── Ban user ────────────────────────────────────────────
  // Their recently seen addresses. A failure here leaves the ban itself.
  function* banAddresses(tx, access, userId, username, reason) {
    if (!(yield* access.can('ban_ip'))) return { count: 0, warning: "IP ban skipped: you don't have ban_ip permission" };
    const ipReason = reason ? `[Linked to ${username}] ${reason}` : `Linked to ${username}`;
    yield tx.exec('SAVEPOINT linked_ips');
    try {
      const rows = yield tx.prepare('SELECT ip FROM user_ips WHERE user_id = ? ORDER BY last_seen DESC LIMIT 5').all(userId);
      let count = 0;
      // Rows written before v3.42.0 may still hold "::ffff:1.2.3.4".
      for (const ip of new Set(rows.map(row => normalizeIp(row.ip)).filter(Boolean))) {
        // An address the target shares with staff, or with this machine,
        // stays open: banning it would lock out more than the target.
        if (yield* ipRefusal(tx, access, socket, ip)) continue;
        yield saveIpBan(tx, ip, socket.user.id, ipReason.slice(0, 200));
        count++;
      }
      if (count) yield audit(tx, { action: 'ip_ban_bulk', target_id: userId, target_name: username, details: { count, reason: ipReason } });
      return count ? { count } : { count, warning: `No recorded IPs to ban for ${username}` };
    } catch (err) {
      yield tx.exec('ROLLBACK TO SAVEPOINT linked_ips');
      if (err.code === '40001' || err.code === '40P01') throw err; // the whole ban runs again
      console.error('Bulk IP ban error:', err.message);
      return { count: 0, warning: 'Failed to ban linked IPs' };
    } finally {
      yield tx.exec('RELEASE SAVEPOINT linked_ips');
    }
  }

  // The callback is optional: the app reads the error-msg toasts, and a bot
  // gets { success, ipBanned, warning? } or { error } back.
  event('ban-user', function* (tx, access, data, reply) {
    const refuse = error => () => { toast(error); reply({ error })(); };
    if (!data || typeof data !== 'object') return reply({ error: 'Invalid request' });
    const { userId } = data;
    if (!(yield* access.can('ban_user'))) return refuse("You don't have permission to ban users");
    if (!isInt(userId)) return reply({ error: 'Invalid request' });
    if (userId === socket.user.id) return refuse("You can't ban yourself");
    if (!(yield* hold(tx, socket.user, userId))) return;
    const target = yield tx.prepare('SELECT is_admin, COALESCE(display_name, username) AS username FROM users WHERE id = ?').get(userId);
    if (!access.isAdmin) {
      if (target?.is_admin) return refuse('You cannot ban an admin');
      if ((yield access.level(userId)) >= (yield access.level(socket.user.id))) return refuse("You can't ban a user with equal or higher rank");
    }
    if (!target) return refuse('User not found');
    const prior = yield tx.prepare('SELECT banned_by FROM bans WHERE user_id = ?').get(userId);
    if (prior && (yield* heldBy(tx, access, socket.user.id, prior.banned_by))) {
      return refuse('That ban was placed by an admin or by someone of equal or higher rank');
    }
    const { scrubMessages, purgeMessages, banIp } = data;
    // Said before the ban, so that nobody thinks the messages went with it.
    if (tx.kind === 'postgres' && (scrubMessages || purgeMessages)) {
      return refuse("A ban can't remove messages on this server yet. Ban without that option.");
    }

    const reason = reasonIn(data);
    yield tx.prepare(`INSERT INTO bans (user_id, banned_by, reason, created_at) VALUES (?, ?, ?, ${tx.sql.now()})
      ON CONFLICT(user_id) DO UPDATE SET banned_by = excluded.banned_by, reason = excluded.reason, created_at = excluded.created_at`)
      .run(userId, socket.user.id, reason);
    yield audit(tx, { action: 'user_ban', target_id: userId, target_name: target.username,
      details: { reason, scrubMessages: !!scrubMessages, purgeMessages: !!purgeMessages, banIp: !!banIp } });
    const linked = banIp ? yield* banAddresses(tx, access, userId, target.username, reason) : null;

    return () => {
      forgetSession(userId); // web requests stop with it, at once
      cutOff(peer => peer.user?.id === userId, 'banned', { reason });
      const refreshed = ctx.memberBanned?.(userId);
      if (scrubMessages || purgeMessages) removeMessages(userId, data);
      const finish = () => {
        toast(`Banned ${target.username}`);
        if (linked?.count) toast(`Also banned ${linked.count} IP${linked.count === 1 ? '' : 's'} linked to ${target.username}`);
        if (linked?.warning) toast(linked.warning);
        reply({ success: true, ipBanned: linked?.count || 0, ...(linked?.warning && { warning: linked.warning }) })();
        return refreshed;
      };
      return linked?.count ? withNewIpBans(finish) : finish();
    };
  }, { onError: done => { toast('Failed to ban user'); done({ error: 'Failed to ban user' }); } });

  // A ban clears what they said in the server's channels. Their DMs and group
  // DMs belong to the people they talked with, and stay.
  function removeMessages(userId, { scrubMessages, purgeMessage }) {
    const failed = err => {
      console.error('Ban scrub failed:', err);
      toast('Banned, but their messages could not all be removed');
    };
    // The rows go before this returns; the files and the notices follow.
    if (scrubMessages) return void scrubUserMessages(ctx, userId, { by: socket.user }).catch(failed);
    const placeholder = typeof purgeMessage === 'string' ? purgeMessage.trim().slice(0, 200) : '';
    try { replaceMessages(ctx, socket.user, userId, placeholder || 'User banned.'); } catch (err) { failed(err); }
  }

  // ── IP bans (v3.20.0) ───────────────────────────────────
  // Gated on the separate `ban_ip` permission (admins always have it).
  event('ban-ip', function* (tx, access, data) {
    if (!data || typeof data !== 'object') return;
    if (!(yield* access.can('ban_ip'))) return message("You don't have permission to ban IPs");
    if (!(yield* hold(tx, socket.user))) return;
    const input = typeof data.ip === 'string' ? data.ip.trim() : '';
    if (!isValidIpOrCidr(input)) return message('Invalid IP address or CIDR range');
    const ip = canonicalEntry(input);
    const refusal = yield* ipRefusal(tx, access, socket, ip);
    if (refusal) return message(refusal);
    const reason = reasonIn(data);
    yield saveIpBan(tx, ip, socket.user.id, reason);
    yield audit(tx, { action: 'ip_ban', target_type: 'ip', target_id: null, target_name: ip, details: { reason } });
    // Compared through ipMatches so that a /64 ban sweeps everyone inside it,
    // and a ban on "1.2.3.4" matches "::ffff:1.2.3.4". The gates learn of the
    // ban first: whoever connects meanwhile is either refused or swept.
    return () => withNewIpBans(() => {
      cutOff(peer => ipMatches(socketClientIp(peer), ip), 'banned', { reason });
      toast(`Banned IP ${ip}`);
    });
  }, { onError: message('Failed to ban IP') });

  event('unban-ip', function* (tx, access, data) {
    if (!data || typeof data !== 'object') return;
    if (!(yield* access.can('ban_ip'))) return message("You don't have permission to unban IPs");
    if (!(yield* hold(tx, socket.user))) return;
    const raw = typeof data.ip === 'string' ? data.ip.trim() : '';
    if (!raw) return;
    // The canonical form first, then the literal string, so entries stored
    // before addresses were normalised can still be lifted.
    const ip = canonicalEntry(raw);
    const find = entry => tx.prepare('SELECT ip, banned_by FROM ip_bans WHERE ip = ?').get(entry);
    const placed = (yield find(ip)) || (yield find(raw));
    if (placed) {
      const held = yield* heldBy(tx, access, socket.user.id, placed.banned_by);
      if (held === 'admin') return message("You can't undo an IP ban placed by an admin");
      if (held) return message("You can't undo an IP ban placed by someone of equal or higher rank");
      yield tx.prepare('DELETE FROM ip_bans WHERE ip = ?').run(placed.ip);
      yield audit(tx, { action: 'ip_unban', target_type: 'ip', target_id: null, target_name: ip });
    }
    const list = yield* ipBanList(tx);
    return () => withNewIpBans(() => {
      if (placed) toast(`Unbanned IP ${ip}`);
      socket.emit('ip-ban-list', list);
    });
  }, { onError: message('Failed to unban IP') });

  event('get-ip-bans', function* (tx, access) {
    const list = (yield* access.can('ban_ip')) ? yield* ipBanList(tx) : [];
    return () => socket.emit('ip-ban-list', list);
  }, { readOnly: true, onError: () => socket.emit('ip-ban-list', []) });
};
