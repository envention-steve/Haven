'use strict';

// Deleting a bot account on PostgreSQL, inside the caller's transaction. Most
// of its rows go with it by foreign key; what it did for others stays, in the
// name of whoever deletes it or of nobody. SQLite deletes bots and people the
// same way, with removeAccount in socketHandlers/moderation.js.

const { deletableSql } = require('../protectedMessages');

const DELETABLE = `SELECT m.id FROM messages m WHERE m.user_id = ? AND ${deletableSql('m')}`;

function* removeBot(tx, bot, actorId, reason) {
  for (const [sql, ...args] of [
    // Its messages go, with the replies, pins and reactions under them.
    // A protected one stays, without an author.
    [`DELETE FROM messages WHERE id IN (${DELETABLE})`, bot.id],
    ['UPDATE messages SET user_id = NULL WHERE user_id = ?', bot.id],
    ['UPDATE pinned_messages SET pinned_by = ? WHERE pinned_by = ?', actorId, bot.id],
    ['UPDATE channels SET created_by = NULL WHERE created_by = ?', bot.id],
    ['UPDATE bans SET banned_by = ? WHERE banned_by = ?', actorId, bot.id],
    ['UPDATE mutes SET muted_by = ? WHERE muted_by = ?', actorId, bot.id],
    ['UPDATE user_roles SET granted_by = NULL WHERE granted_by = ?', bot.id],
    ['UPDATE whitelist SET added_by = NULL WHERE added_by = ?', bot.id],
    ['UPDATE deleted_users SET deleted_by = NULL WHERE deleted_by = ?', bot.id],
    ['DELETE FROM users WHERE id = ?', bot.id],
    ['INSERT INTO deleted_users (username, display_name, reason, deleted_by) VALUES (?, ?, ?, ?)', bot.username, bot.display_name, reason, actorId],
  ]) yield tx.prepare(sql).run(...args);
}

module.exports = removeBot;
