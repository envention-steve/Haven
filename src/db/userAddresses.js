'use strict';

const KEPT = 5;

// Remember where an account connected from, for "ban IP" and for keeping IP
// bans off addresses staff use. Only the latest few are kept. Steps for
// either backend (transactionSteps.js).
module.exports = function* recordAddress(db, userId, ip) {
  yield db.prepare(`INSERT INTO user_ips (user_id, ip, last_seen) VALUES (?, ?, ${db.sql.now()})
    ON CONFLICT(user_id, ip) DO UPDATE SET last_seen = excluded.last_seen`).run(userId, ip);
  yield db.prepare(`DELETE FROM user_ips WHERE user_id = ? AND ip NOT IN (
    SELECT ip FROM user_ips WHERE user_id = ? ORDER BY last_seen DESC LIMIT ${KEPT})`).run(userId, userId);
};
