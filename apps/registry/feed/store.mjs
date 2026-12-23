// SPDX-License-Identifier: MIT
// Storage adapter for one scoped SQLite Durable Object. No public RPC or
// credentials. The embedding class supplies trusted synchronous decisions.
// A thrown exception (including uncertain completion) is never an acknowledgement.
const limit = 24 * 1024 * 1024;
const requireTrue = (value, reason) => {
  if (value !== true) throw new Error(reason);
};
const bounded = (s, max) => typeof s === 'string' && s.length > 0 &&
  s.length <= max && new TextEncoder().encode(s).length <= max;
const exact = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
async function digest(bytes) {
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
}

export class FeedStore {
  #storage;
  #bucket;
  #checks;
  #sql;
  constructor(storage, bucket, checks) {
    this.#storage = storage;
    this.#bucket = bucket;
    this.#checks = checks;
    this.#sql = (stmt, ...args) => storage.sql.exec(stmt, ...args);
    requireTrue(bounded(checks.scope, 512) && Number.isSafeInteger(checks.attempts) &&
      checks.attempts > 0 && checks.attempts <= 16, 'configuration');
    const sql = this.#sql;
    storage.transactionSync(() => {
      sql('CREATE TABLE IF NOT EXISTS feed(id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL)');
      sql('INSERT OR IGNORE INTO feed VALUES(1,?)', checks.scope);
      requireTrue(sql('SELECT scope FROM feed WHERE id=1').one().scope === checks.scope, 'scope');
      sql('CREATE TABLE IF NOT EXISTS staging(digest TEXT PRIMARY KEY, bytes INTEGER NOT NULL CHECK(bytes BETWEEN 1 AND 25165824))');
      sql('CREATE TABLE IF NOT EXISTS entries(pos INTEGER PRIMARY KEY CHECK(pos BETWEEN 0 AND 127), package TEXT NOT NULL UNIQUE, digest TEXT NOT NULL UNIQUE, bytes INTEGER NOT NULL CHECK(bytes BETWEEN 1 AND 25165824), epoch TEXT NOT NULL)');
      sql('CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY CHECK(id=1), pos INTEGER NOT NULL UNIQUE REFERENCES entries(pos), tries INTEGER NOT NULL DEFAULT 0)');
      sql('CREATE TABLE IF NOT EXISTS receipts(pos INTEGER PRIMARY KEY REFERENCES entries(pos), material TEXT NOT NULL)');
    });
  }

  // Private orphan inventory. Never expose to clients or delete on a timer.
  staged() {
    return this.#sql('SELECT digest,bytes FROM staging ORDER BY digest LIMIT 16').toArray();
  }

  #state() {
    const rows = this.#sql('SELECT e.*,r.material,p.tries FROM entries e LEFT JOIN receipts r USING(pos) LEFT JOIN pending p USING(pos) ORDER BY pos LIMIT 129').toArray();
    requireTrue(rows.length <= 128 && rows.every((r,i) => r.pos === i &&
      ((r.material !== null && r.tries === null) ||
       (i === rows.length-1 && r.material === null && r.tries !== null))), 'corrupt');
    // The host verifies signed history and its external anchor on reconstruction.
    requireTrue(this.#checks.history(rows), 'history');
    return rows;
  }

  async #read(hash, size) {
    const obj = await this.#bucket.get(hash);
    requireTrue(obj !== null, 'unavailable');
    requireTrue(obj.size === size && size <= limit, 'size');
    const raw = new Uint8Array(await obj.arrayBuffer());
    requireTrue(raw.length === size && await digest(raw) === hash, 'integrity');
    return raw;
  }

  // Only an authorised host may trigger recovery. Never accept an object
  // name from a notification. Read the exact bytes named by the durable job,
  // then pass through all the same admission checks as a client retry.
  async resume() {
    const job = this.#state().at(-1);
    if (!job || job.material !== null) return null;
    requireTrue(job.tries < this.#checks.attempts, 'exhausted');
    requireTrue(/^[0-9a-f]{64}$/.test(job.digest), 'corrupt');
    const raw = await this.#read(job.digest, job.bytes);
    return this.#publish(raw, job);
  }

  async publish(packet) {
    return this.#publish(packet, null);
  }

  async #publish(packet, jobPin) {
    requireTrue(packet instanceof Uint8Array && packet.length > 0 && packet.length <= limit, 'size');
    const bytes = packet.slice();
    const checks = this.#checks;
    const sql = this.#sql;
    // The host authenticates and bounds traffic before entering the object.
    const admit = () => {
      const facts = checks.admit(bytes);
      requireTrue(typeof facts?.package === 'string' && /^umx:1:package:sha256:[a-f0-9]{64}$/.test(facts.package)
        && bounded(facts.epoch, 256), 'authority');
      return facts;
    };
    const initial = admit();
    const current = () => {
      const facts = admit();
      requireTrue(facts.package === initial.package && facts.epoch === initial.epoch, 'changed');
    };
    const hash = await digest(bytes);
    if (jobPin) requireTrue(jobPin.package === initial.package && jobPin.epoch === initial.epoch && jobPin.digest === hash, 'stale');
    const known = this.#storage.transactionSync(() => {
      current();
      const rows = this.#state();
      const existing = rows.find(r => r.package === initial.package);
      if (jobPin) requireTrue(existing?.pos === jobPin.pos && existing.epoch === jobPin.epoch, 'stale');
      if (existing) {
        requireTrue(existing.digest === hash, 'conflict');
        return true;
      }
      requireTrue(rows.length < 128 && rows.at(-1)?.material !== null, 'busy');
      sql('INSERT OR IGNORE INTO staging VALUES(?,?)', hash, bytes.length);
      requireTrue(sql('SELECT count(*) AS n FROM staging').one().n <= 16, 'staging quota');
      return false;
    });
    if (!known) {
      await this.#storage.sync();
      current();
      await this.#bucket.put(hash, bytes, {onlyIf:{etagDoesNotMatch:'*'}, sha256:hash});
    }
    const retained = await this.#read(hash, bytes.length);
    requireTrue(exact(retained, bytes), 'conflict');
    const checkRetention = () => {
      current();
      requireTrue(checks.retained(hash, retained), 'retention');
    };
    const reservation = this.#storage.transactionSync(() => {
      checkRetention();
      const rows = this.#state();
      let item = rows.find(r => r.package === initial.package);
      if (item) {
        requireTrue(item.digest === hash, 'conflict');
        if (item.material !== null) return item;
        requireTrue(item.epoch === initial.epoch, 'changed');
      } else {
        requireTrue(!known && rows.length < 128 && rows.at(-1)?.material !== null, 'busy');
        requireTrue(checks.reserve(rows, retained), 'parent');
        sql('INSERT INTO entries VALUES(?,?,?,?,?)', rows.length, initial.package, hash, bytes.length, initial.epoch);
        sql('INSERT INTO pending(id,pos) VALUES(1,?)', rows.length);
        sql('DELETE FROM staging WHERE digest=?', hash);
        item = this.#state().at(-1);
      }
      return item;
    });
    await this.#storage.sync();
    const pos = reservation.pos;
    if (reservation.material === null) {
      const job = this.#storage.transactionSync(() => {
        checkRetention();
        const rows = this.#state();
        const item = rows[pos];
        requireTrue(item?.digest === hash && item.epoch === initial.epoch, 'stale');
        if (item.material !== null) return null;
        requireTrue(item.tries < checks.attempts, 'exhausted');
        sql('UPDATE pending SET tries=tries+1 WHERE pos=?', pos);
        return rows;
      });
      if (job) {
        await this.#storage.sync();
        checkRetention();
        // No network I/O inside either SQLite transaction.
        const material = await checks.sign(job);
        requireTrue(bounded(material, 256*1024), 'checkpoint');
        const reloaded = await this.#read(hash, bytes.length);
        requireTrue(exact(reloaded, bytes), 'integrity');
        this.#storage.transactionSync(() => {
          checkRetention();
          const rows = this.#state();
          const item = rows[pos];
          requireTrue(item?.digest === hash && item.epoch === initial.epoch, 'stale');
          if (item.material !== null) return; // Another retry already committed.
          requireTrue(rows.length === pos+1 && checks.finalize(rows, material) === true, 'checkpoint');
          sql('INSERT INTO receipts VALUES(?,?)', pos, material);
          sql('DELETE FROM pending WHERE pos=?', pos);
          this.#state();
        });
      }
    }
    await this.#storage.sync();
    checkRetention();
    const item = this.#state()[pos];
    requireTrue(item?.digest === hash && item.material !== null, 'incomplete');
    return item.material;
  }
}
