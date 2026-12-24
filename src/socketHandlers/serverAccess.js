'use strict';

// Who can get into the server, for both backends:
//
//   get-whitelist, whitelist-add { username }, whitelist-remove { username },
//   whitelist-toggle { enabled }
//   generate-server-code, clear-server-code
//   generate-registration-token, clear-registration-token
//   create-invite-code { maxUses, code?, label?, channels?, expiresInHours? }
//   update-invite-code { id, ...any of the above, enabled? }
//   delete-invite-code { id }
//
// All of it takes Manage Server, except that invite_users lets a trusted
// member hand out invite links. (#5470) Redeeming a link only ever joins
// public, top-level channels, so a link cannot reach a private one whatever
// ids it names. What still needs bounding is other people's links: they see
// and change only their own. ctx.sendInviteCodes sends the list again.
//
// PostgreSQL runs each change as a serializable transaction, so two at once
// cannot take the same code or pass the limit on links together.

const crypto = require('node:crypto');
const createPermissions = require('./asyncPermissions');
const { utcStamp } = require('./helpers');
const { deliverSteps, serializableSteps } = require('../db/transactionSteps');

const OWN_LINKS_MAX = 25;
const USES_MAX = 100000;

// True if `code` already names a channel, the server code, the legacy vanity
// code, or another invite link: anything join-channel could ambiguously
// resolve. Invite codes are checked first at join time, so a collision would
// silently shadow a real channel; reject up front instead.
function* codeTaken(tx, code) {
  if (yield tx.prepare('SELECT 1 FROM channels WHERE code = ?').get(code)) return true;
  if (yield tx.prepare("SELECT 1 FROM server_settings WHERE key IN ('server_code', 'vanity_code') AND value = ?").get(code)) return true;
  return !!(yield tx.prepare('SELECT 1 FROM invite_codes WHERE code = ?').get(code));
}

function saveSetting(tx, key, value) {
  return tx.prepare('INSERT INTO server_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
}

function* whitelist(db) {
  const rows = yield db.prepare('SELECT id, username, created_at FROM whitelist ORDER BY LOWER(username)').all();
  for (const row of rows) row.created_at = utcStamp(row.created_at);
  return rows;
}

// A channel list as stored: JSON of positive ids, [] for every public
// channel, or null when the list is not valid.
function inviteChannels(channels) {
  if (channels == null) return '[]';
  if (!Array.isArray(channels)) return null;
  const ids = [...new Set(channels.map(n => parseInt(n, 10)).filter(n => Number.isSafeInteger(n) && n > 0))];
  return ids.length > 500 ? null : JSON.stringify(ids);
}

// Zero hours or fewer, or more than ten years, never expires (null). A UTC
// string that sorts as stored timestamps do.
function inviteExpiry(value) {
  const hours = Number(value);
  if (!Number.isFinite(hours) || hours <= 0 || hours > 24 * 365 * 10) return null;
  return new Date(Date.now() + hours * 3600 * 1000).toISOString().slice(0, 19).replace('T', ' ');
}

const inviteLabel = label => label.trim().slice(0, 60);

module.exports = function register(socket, ctx, on = socket.on.bind(socket)) {
  const { io, db } = ctx;
  const pg = db.kind === 'postgres';
  const tell = text => socket.emit('error-msg', text);
  const refuse = text => () => tell(text);

  const may = (perms, permission) => socket.user.isAdmin || perms.userHasPermission(socket.user.id, permission);

  // A code like a channel's that nothing uses yet.
  function* newCode(tx) {
    if (!pg) return ctx.generateUniqueSharedCode();
    for (let attempt = 0; attempt < 64; attempt++) {
      const code = ctx.generateChannelCode();
      if (!(yield* codeTaken(tx, code))) return code;
    }
    throw new Error('Unable to generate a unique code');
  }

  // update() makes the change and answers with a refusal to run, with
  // nothing, or with what to record and then do: { audit, then }.
  function action(event, failure, update) {
    on(event, data => deliverSteps(db, function* (tx) {
      const change = yield* update(tx, data, pg ? createPermissions(tx) : ctx);
      if (!change || typeof change === 'function') return change;
      return async () => {
        // SQLite must not wait here: everything goes out in this turn.
        const audited = change.audit && ctx.logAudit?.({ actor: socket.user, ...change.audit });
        if (pg) await audited;
        return change.then();
      };
    }, err => {
      console.error(failure + ':', err);
      tell(failure);
    }, serializableSteps));
  }

  // ── Whitelist ───────────────────────────────────────────
  // Someone who may not see it is not told so.
  function whitelistAction(event, failure, update) {
    action(event, failure, function* (tx, data, perms) {
      if (!(yield may(perms, 'manage_server')) || !data || typeof data !== 'object') return;
      return yield* update(tx, data);
    });
  }

  action('get-whitelist', 'Failed to load the whitelist', function* (tx, _data, perms) {
    if (!(yield may(perms, 'manage_server'))) return;
    const rows = yield* whitelist(tx);
    return () => socket.emit('whitelist-list', rows);
  });

  whitelistAction('whitelist-add', 'Failed to add to whitelist', function* (tx, data) {
    const username = typeof data.username === 'string' ? data.username.trim() : '';
    if (username.length < 3 || username.length > 20) return refuse('Username must be 3-20 characters');
    if (!/^[a-zA-Z0-9_]+$/.test(username)) return refuse('Invalid username format');
    yield tx.prepare('INSERT INTO whitelist (username, added_by) VALUES (?, ?) ON CONFLICT DO NOTHING').run(username, socket.user.id);
    const rows = yield* whitelist(tx);
    return {
      audit: { action: 'whitelist_add', target_name: username },
      then() { tell(`Added "${username}" to whitelist`); socket.emit('whitelist-list', rows); },
    };
  });

  whitelistAction('whitelist-remove', 'Failed to remove from whitelist', function* (tx, data) {
    const username = typeof data.username === 'string' ? data.username.trim() : '';
    if (!username) return;
    yield tx.prepare(`DELETE FROM whitelist WHERE ${tx.sql.caseInsensitiveEqual('username')}`).run(username);
    const rows = yield* whitelist(tx);
    return {
      audit: { action: 'whitelist_remove', target_name: username },
      then() { tell(`Removed "${username}" from whitelist`); socket.emit('whitelist-list', rows); },
    };
  });

  whitelistAction('whitelist-toggle', 'Failed to change the whitelist', function* (tx, data) {
    const value = data.enabled === true ? 'true' : 'false';
    yield saveSetting(tx, 'whitelist_enabled', value);
    return {
      audit: { action: 'server_setting_update', target_name: 'whitelist_enabled', details: { key: 'whitelist_enabled', value } },
      then: () => tell(`Whitelist ${value === 'true' ? 'enabled' : 'disabled'}`),
    };
  });

  // ── Server code and registration token (#5344) ──────────
  // Both are secrets: other admins see the new value, and nobody else.
  // SQLite keeps an 'admins' room; PostgreSQL asks who is one now.
  function* tellAdmins(tx, key, value) {
    if (!pg) return () => ctx.emitSettingChanged(key, value);
    const rows = yield tx.prepare(`SELECT id, password_version FROM users u WHERE is_admin = 1
      AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.user_id = u.id)`).all();
    const versions = new Map(rows.map(row => [row.id, row.password_version || 1]));
    return () => {
      for (const s of io.sockets.sockets.values()) {
        if (s.user && versions.get(s.user.id) === s.user.pwv) s.emit('server-setting-changed', { key, value });
      }
    };
  }

  function secret(event, { key, what, log, said }, make) {
    action(event, `Failed to change the ${what}`, function* (tx, _data, perms) {
      if (!(yield may(perms, 'manage_server'))) return refuse(`Only admins can manage ${key === 'server_code' ? 'server codes' : 'the registration token'}`);
      const value = yield* make(tx);
      yield saveSetting(tx, key, value);
      const announce = yield* tellAdmins(tx, key, value);
      return { audit: { action: log }, then() { announce(); tell(said + value); } };
    });
  }

  const nothing = function* () { return ''; };
  const code = { key: 'server_code', what: 'server code' };
  const token = { key: 'registration_token', what: 'registration token' };
  secret('generate-server-code', { ...code, log: 'server_code_new', said: 'Server invite code generated: ' }, newCode);
  secret('clear-server-code', { ...code, log: 'server_code_clear', said: 'Server invite code cleared' }, nothing);
  // Independent of the whitelist: an admin can use either, both, or neither.
  // The admin passes the token on, and new people enter it when signing up.
  secret('generate-registration-token', { ...token, log: 'registration_token_new', said: 'Registration token generated: ' },
    function* () { return crypto.randomBytes(8).toString('hex'); });
  secret('clear-registration-token', { ...token, log: 'registration_token_clear', said: 'Registration token cleared' }, nothing);

  // ── Invite links ────────────────────────────────────────
  // `all` is true for the people who own the invite system as a whole,
  // rather than just their own links.
  function inviteAction(event, failure, update) {
    action(event, failure, function* (tx, data, perms) {
      const all = !!(yield may(perms, 'manage_server'));
      if (!all && !(yield may(perms, 'invite_users'))) return refuse('You don\'t have permission to manage invite links');
      if (!data || typeof data !== 'object') return;
      return yield* update(tx, data, all);
    });
  }

  // The link, but only if this person may touch it.
  function* ownedInvite(tx, data, all) {
    const id = parseInt(data.id, 10);
    if (!Number.isSafeInteger(id)) return {};
    const row = yield tx.prepare('SELECT * FROM invite_codes WHERE id = ?').get(id);
    return { id, row: row && (all || row.created_by === socket.user.id) ? row : null };
  }

  // Why a link may not have this many uses, or null. 0 is unlimited, so a
  // missing or broken value must not pass for it. max_invite_uses caps what
  // someone with only invite_users may give.
  function* usesRefusal(tx, raw, all) {
    const uses = Number(raw);
    if (raw === null || raw === '' || !Number.isInteger(uses) || uses < 0) return 'maxUses invalid or not defined';
    if (!all) {
      const row = yield tx.prepare("SELECT value FROM server_settings WHERE key = 'max_invite_uses'").get();
      const cap = parseInt(row?.value, 10) || 0;
      if (cap > 0 && (uses > cap || uses <= 0)) return `Invite links are limited to ${cap} uses.`;
    }
    return uses > USES_MAX ? `maxUses value must be <= ${USES_MAX}.` : null;
  }

  const inviteChanged = (name, action_, details, message) => ({
    audit: { action: action_, target_type: 'invite_code', target_name: name, details },
    then() {
      socket.emit('toast', { message, type: 'success' });
      return ctx.sendInviteCodes();
    },
  });

  inviteAction('create-invite-code', 'Failed to create invite link', function* (tx, data, all) {
    // Someone trusted with invites should not be able to fill the table.
    if (!all && (yield tx.prepare('SELECT COUNT(*) AS n FROM invite_codes WHERE created_by = ?').get(socket.user.id)).n >= OWN_LINKS_MAX) {
      return refuse(`You already have ${OWN_LINKS_MAX} invite links. Delete one before making another.`);
    }
    const refusal = yield* usesRefusal(tx, data.maxUses, all);
    if (refusal) return refuse(refusal);
    const maxUses = Number(data.maxUses);
    const label = typeof data.label === 'string' ? inviteLabel(data.label) : '';
    const channels = inviteChannels(data.channels);
    if (channels === null) return refuse('Invalid channel selection');
    const expiresAt = inviteExpiry(data.expiresInHours);

    // A code of their own, or one like a channel's.
    let name = typeof data.code === 'string' ? data.code.trim() : '';
    if (!name) name = yield* newCode(tx);
    else if (!/^[a-zA-Z0-9_-]{3,32}$/.test(name)) return refuse('Custom code must be 3-32 chars (letters, numbers, - and _)');
    else if (yield* codeTaken(tx, name)) return refuse('That code is already in use. Pick another.');

    yield tx.prepare('INSERT INTO invite_codes (code, label, channels, enabled, max_uses, expires_at, created_by) VALUES (?, ?, ?, 1, ?, ?, ?)')
      .run(name, label, channels, maxUses, expiresAt, socket.user.id);
    return inviteChanged(name, 'invite_code_create', { label, maxUses, expiresAt, channels }, `Invite link created: ${name}`);
  });

  inviteAction('update-invite-code', 'Failed to update invite link', function* (tx, data, all) {
    const { id, row } = yield* ownedInvite(tx, data, all);
    if (id === undefined) return;
    if (!row) return refuse('Invite link not found');
    const values = {};
    if (typeof data.label === 'string') values.label = inviteLabel(data.label);
    if ('channels' in data) {
      values.channels = inviteChannels(data.channels);
      if (values.channels === null) return refuse('Invalid channel selection');
    }
    if ('maxUses' in data) {
      const refusal = yield* usesRefusal(tx, data.maxUses, all);
      if (refusal) return refuse(refusal);
      values.max_uses = Number(data.maxUses);
    }
    if ('expiresInHours' in data) values.expires_at = inviteExpiry(data.expiresInHours);
    if ('enabled' in data) values.enabled = data.enabled ? 1 : 0;
    const columns = Object.keys(values);
    if (!columns.length) return;
    yield tx.prepare(`UPDATE invite_codes SET ${columns.map(column => column + ' = ?').join(', ')} WHERE id = ?`).run(...Object.values(values), id);
    return inviteChanged(row.code, 'invite_code_update', values, 'Invite link updated');
  });

  inviteAction('delete-invite-code', 'Failed to delete invite link', function* (tx, data, all) {
    const { id, row } = yield* ownedInvite(tx, data, all);
    if (!row) return;
    yield tx.prepare('DELETE FROM invite_codes WHERE id = ?').run(id);
    return inviteChanged(row.code, 'invite_code_delete', {}, `Invite link ${row.code} deleted`);
  });
};
