import { DatabaseSync } from 'node:sqlite';
import { randomBytes, scrypt, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';

const derive = promisify(scrypt);
const hash = (password,salt) => derive(password,salt,64,{N:32768,r:8,p:3,maxmem:64*1024*1024});
const digest = value => createHash('sha256').update(value).digest('hex');
const token = () => randomBytes(32).toString('hex');
export const validUser = s => typeof s === 'string' && /^[a-zA-Z0-9_]{4,32}$/.test(s);
const validEmail = s => typeof s === 'string' && s.length <= 254 &&
  /^[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(s);
const validPassword = s => typeof s === 'string' && s.length >= 12 && s.length <= 128;

export function createVault(path=':memory:', now=Date.now) {
  const db=new DatabaseSync(path);
  db.exec(`PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS Users(
      UserID INTEGER PRIMARY KEY,
      Username TEXT UNIQUE COLLATE NOCASE NOT NULL,
      Email TEXT UNIQUE COLLATE NOCASE NOT NULL,
      Salt TEXT NOT NULL, PasswordHash BLOB NOT NULL,
      Role TEXT NOT NULL DEFAULT 'User' CHECK(Role IN ('User','Admin')));
    CREATE TABLE IF NOT EXISTS Sessions(
      Digest TEXT PRIMARY KEY, UserID INTEGER REFERENCES Users ON DELETE CASCADE,
      Expires INTEGER NOT NULL);`);
  const lookup=db.prepare('SELECT * FROM Users WHERE Username=?');
  const dummy = randomBytes(64);
  return {
    async register({username,email,password}) {
      if(!validUser(username)||!validEmail(email)||!validPassword(password))return false;
      const salt=token(), derived=await hash(password,salt);
      return db.prepare('INSERT INTO Users(Username,Email,Salt,PasswordHash) VALUES(?,?,?,?) ON CONFLICT DO NOTHING')
        .run(username,email,salt,derived).changes===1;
    },
    async login({username,password}) {
      if(!validUser(username)||!validPassword(password))return null;
      const row=lookup.get(username);
      const candidate=await hash(password,row?.Salt??token());
      if(!timingSafeEqual(candidate,row?.PasswordHash??dummy)||!row)return null;
      const raw=token();
      db.prepare('DELETE FROM Sessions WHERE Expires<=?').run(now());
      db.prepare('INSERT INTO Sessions VALUES(?,?,?)').run(digest(raw),row.UserID,now()+900000);
      return raw;
    },
    current(raw) {
      if(!raw)return null;
      return db.prepare(`SELECT Username,Email,Role FROM Users JOIN Sessions USING(UserID)
        WHERE Digest=? AND Expires>?`).get(digest(raw),now())??null;
    },
    logout(raw) { if(raw) db.prepare('DELETE FROM Sessions WHERE Digest=?').run(digest(raw)); },
    list(actor) {
      if(this.current(actor)?.Role!=='Admin')return null;
      return db.prepare('SELECT Username,Role FROM Users ORDER BY Username').all();
    },
    promote(name) {
      if(!validUser(name))return false;
      db.exec('BEGIN IMMEDIATE');
      try {
        const count=db.prepare("UPDATE Users SET Role='Admin' WHERE Username=?").run(name).changes;
        db.prepare('DELETE FROM Sessions WHERE UserID=(SELECT UserID FROM Users WHERE Username=?)').run(name);
        db.exec('COMMIT');
        return count===1;
      } catch(e){ db.exec('ROLLBACK'); throw e; }
    },
    close(){db.close();}
  };
}
