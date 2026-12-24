'use strict';

// Bot accounts: a member account that a program signs in to with a token
// instead of a password. Unlike a webhook it is a real member, so roles,
// channels and every member feature apply to it as they would to a person.
//
// Who may do what with a bot. Bot Manager is the role permission; a bot's
// Bot Creators are the people on its own list, plus whoever made it.
//   make one                    the admin, or Bot Manager
//   token, name, picture,       the admin, Bot Manager, and the bot's
//   enable or disable           Bot Creators
//   change its Bot Creators     the admin, or Bot Manager
//   delete it                   Bot Manager while it has never posted; once
//                               it has, only the admin, and its messages go
// Its roles and channels are not a Bot Creator's to change: those go through
// role management and Manage members, with the usual rules.

// The *Steps functions run on either database (src/db/transactionSteps.js);
// the ones named without it answer in the same turn, on SQLite only.

const { nameRefusal } = require('./blockedNames');
const { runSync } = require('./db/transactionSteps');
const createPermissions = require('./socketHandlers/permissions');

const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || 'admin').toLowerCase();

// Never a bcrypt hash, so no password can ever match it.
const NO_PASSWORD = '!bot-no-password';

function ensureTable(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS bot_creators (
      bot_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      PRIMARY KEY (bot_id, user_id)
    );
  `);
}

// lock: a row lock from db.sql.lock, for whoever is about to change the bot.
function getBot(db, botId, lock = '') {
  return db.prepare(`SELECT id, username, display_name, avatar, bot_disabled, bot_created_by, bot_audit_stream, is_admin FROM users WHERE id = ? AND is_bot = 1${lock}`).get(botId);
}

// Whether a bot may hear audit log entries and message changes as they
// happen: it can read the audit log and its "Stream audit log events" switch
// is on. Gives why not, or null when it may.
function* streamRefusalSteps(db, userHasPermission, userId) {
  const row = yield db.prepare('SELECT is_admin, bot_audit_stream FROM users WHERE id = ? AND is_bot = 1').get(userId);
  if (!row) return 'Only bot accounts can follow the audit log';
  if (!row.is_admin && !(yield userHasPermission(userId, 'view_audit_log'))) return 'This bot no longer has View Audit Log';
  if (!row.bot_audit_stream) return 'Stream audit log events is off for this bot. Someone who can edit it turns it on under Settings, Bots & data.';
  return null;
}
const streamRefusal = (db, userHasPermission, userId) => runSync(streamRefusalSteps(db, userHasPermission, userId));

// What this person may do with the bot: { bot, full }, where full means
// the admin or Bot Manager, or null when they may do nothing with it.
function* accessSteps(db, actor, botId, perms, lock) {
  const bot = Number.isInteger(botId) ? yield getBot(db, botId, lock) : null;
  if (!bot || !actor) return null;
  const full = !!actor.isAdmin || !!(yield perms.userHasPermission(actor.id, 'manage_bots'));
  if (!full && !(yield* isCreatorOf(db, bot, actor.id))) return null;
  // Whoever holds a bot's token acts with the bot's roles. So nobody but
  // the admin manages a bot that outranks them, or one that is the admin:
  // a new token would hand them that rank.
  if (!actor.isAdmin) {
    if (bot.is_admin) return null;
    if ((yield perms.getUserEffectiveLevel(bot.id)) > (yield perms.getUserEffectiveLevel(actor.id))) return null;
  }
  return { bot, full };
}
function access(db, actor, botId, userHasPermission) {
  const { getUserEffectiveLevel } = createPermissions(db);
  return runSync(accessSteps(db, actor, botId, { userHasPermission, getUserEffectiveLevel }));
}

function* isCreatorOf(db, bot, userId) {
  return bot.bot_created_by === userId
    || !!(yield db.prepare('SELECT 1 FROM bot_creators WHERE bot_id = ? AND user_id = ?').get(bot.id, userId));
}

// Whether this person is a Bot Creator of any bot, for showing them the
// Bots page in Admin settings.
function* isBotCreatorSteps(db, userId) {
  return !!(yield db.prepare(`
    SELECT 1 FROM users u WHERE u.is_bot = 1 AND (u.bot_created_by = ?
      OR EXISTS (SELECT 1 FROM bot_creators c WHERE c.bot_id = u.id AND c.user_id = ?)) LIMIT 1
  `).get(userId, userId));
}
const isBotCreator = (db, userId) => runSync(isBotCreatorSteps(db, userId));

// A bot's name follows the rules for usernames, and like a username
// it must be free. Returns { name } or { error }.
function* checkNameSteps(db, raw, botId = null) {
  const name = typeof raw === 'string' ? raw.trim() : '';
  if (name.length < 3 || name.length > 20) return { error: 'A bot name must be 3 to 20 characters' };
  if (!/^[a-zA-Z0-9_]+$/.test(name)) return { error: 'A bot name may use letters, numbers and underscores only' };
  // The ADMIN_USERNAME name is what admin recovery and first-run setup
  // trust, so no bot takes it (registration refuses it the same way).
  if (name.toLowerCase() === ADMIN_USERNAME) return { error: 'That name is already taken on this server' };
  const blocked = yield nameRefusal(db, name);
  if (blocked) return { error: blocked };
  const taken = yield db.prepare(`
    SELECT id FROM users WHERE id != ? AND (LOWER(username) = LOWER(?) OR LOWER(COALESCE(display_name, '')) = LOWER(?)) LIMIT 1
  `).get(botId || 0, name, name);
  if (taken) return { error: 'That name is already taken on this server' };
  return { name };
}
const checkName = (db, raw, botId) => runSync(checkNameSteps(db, raw, botId));

// Which of these authors are bots, for the BOT tag in history.
function botIds(db, userIds) {
  const ids = [...new Set(userIds.filter(Number.isInteger))];
  if (!ids.length) return new Set();
  const ph = ids.map(() => '?').join(',');
  return new Set(db.prepare(`SELECT id FROM users WHERE is_bot = 1 AND id IN (${ph})`).all(...ids).map(r => r.id));
}

function* hasPosted(db, botId) {
  return !!(yield db.prepare('SELECT 1 FROM messages WHERE user_id = ? LIMIT 1').get(botId));
}

module.exports = {
  NO_PASSWORD, botIds, ensureTable, getBot, access, accessSteps, isBotCreator, isBotCreatorSteps,
  checkName, checkNameSteps, hasPosted, streamRefusal, streamRefusalSteps,
};
