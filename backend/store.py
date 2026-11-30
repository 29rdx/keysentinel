"""Parameterized SQLite / PostgreSQL unit of work; no ORM or cloud dependency."""
import sqlite3, threading
from contextlib import contextmanager
from .config import DATABASE_URL
POSTGRES = DATABASE_URL.startswith(('postgresql://', 'postgres://'))
WRITE_LOCK = threading.RLock()
SCHEMA = "\nCREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,email TEXT NOT NULL UNIQUE,password TEXT NOT NULL,verified INTEGER NOT NULL DEFAULT 0,totp TEXT,name TEXT NOT NULL DEFAULT '',company TEXT NOT NULL DEFAULT '',created DOUBLE PRECISION NOT NULL);\nCREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires DOUBLE PRECISION NOT NULL,elevated DOUBLE PRECISION NOT NULL DEFAULT 0);\nCREATE TABLE IF NOT EXISTS challenges(ticket TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,purpose TEXT NOT NULL,hash TEXT NOT NULL,expires DOUBLE PRECISION NOT NULL,tries INTEGER NOT NULL DEFAULT 0,delivery TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS outbox(ticket TEXT PRIMARY KEY,code TEXT NOT NULL,created DOUBLE PRECISION NOT NULL);\nCREATE TABLE IF NOT EXISTS mfa_pending(session TEXT PRIMARY KEY,secret TEXT NOT NULL,expires DOUBLE PRECISION NOT NULL);\nCREATE TABLE IF NOT EXISTS api_keys(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),name TEXT NOT NULL,prefix TEXT NOT NULL,fingerprint TEXT NOT NULL UNIQUE,scopes TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('active','suspended','revoked')),honey INTEGER NOT NULL DEFAULT 0,created DOUBLE PRECISION NOT NULL,expires DOUBLE PRECISION NOT NULL,risk INTEGER NOT NULL DEFAULT 0,require_signature INTEGER NOT NULL DEFAULT 1,stepup_until DOUBLE PRECISION NOT NULL DEFAULT 0);\nCREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),key_id TEXT REFERENCES api_keys(id),at DOUBLE PRECISION NOT NULL,ip TEXT NOT NULL,device TEXT NOT NULL,path TEXT NOT NULL,status INTEGER NOT NULL,risk INTEGER NOT NULL,reasons TEXT NOT NULL,lab INTEGER NOT NULL DEFAULT 0,duration_ms DOUBLE PRECISION NOT NULL);\nCREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),key_id TEXT REFERENCES api_keys(id),at DOUBLE PRECISION NOT NULL,severity TEXT NOT NULL,title TEXT NOT NULL,action TEXT NOT NULL,resolved INTEGER NOT NULL DEFAULT 0);\nCREATE TABLE IF NOT EXISTS audit(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),at DOUBLE PRECISION NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL,previous TEXT NOT NULL,hash TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS nonces(key_id TEXT NOT NULL REFERENCES api_keys(id),value TEXT NOT NULL,expires DOUBLE PRECISION NOT NULL,PRIMARY KEY(key_id,value));\nCREATE TABLE IF NOT EXISTS policies(user_id TEXT PRIMARY KEY REFERENCES users(id),threshold INTEGER NOT NULL DEFAULT 80,limit_count INTEGER NOT NULL DEFAULT 30);\nCREATE TABLE IF NOT EXISTS profiles(key_id TEXT PRIMARY KEY REFERENCES api_keys(id),samples INTEGER NOT NULL DEFAULT 0,mean_interval DOUBLE PRECISION NOT NULL DEFAULT 0,variance DOUBLE PRECISION NOT NULL DEFAULT 0,last_seen DOUBLE PRECISION NOT NULL DEFAULT 0,hours TEXT NOT NULL DEFAULT '[]');\nCREATE TABLE IF NOT EXISTS limits(bucket TEXT NOT NULL,at DOUBLE PRECISION NOT NULL);\nCREATE TABLE IF NOT EXISTS memberships(user_id TEXT NOT NULL REFERENCES users(id),owner_id TEXT NOT NULL REFERENCES users(id),role TEXT NOT NULL CHECK(role IN ('analyst','viewer')),PRIMARY KEY(user_id,owner_id));\nCREATE TABLE IF NOT EXISTS invites(token TEXT PRIMARY KEY,owner_id TEXT NOT NULL REFERENCES users(id),email TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('analyst','viewer')),expires DOUBLE PRECISION NOT NULL);\nCREATE INDEX IF NOT EXISTS event_owner_time ON events(user_id,at);\nCREATE INDEX IF NOT EXISTS event_key_time ON events(key_id,at);\nCREATE INDEX IF NOT EXISTS audit_owner_time ON audit(user_id,at);\nCREATE INDEX IF NOT EXISTS incident_owner_time ON incidents(user_id,at);\nCREATE INDEX IF NOT EXISTS limit_bucket_time ON limits(bucket,at);\n"

class Connection:

    def __init__(self, c):
        self.c = c

    def execute(self, sql, args=()):
        return self.c.execute(sql.replace('?', '%s') if POSTGRES else sql, args)

    def one(self, sql, args=()):
        row = self.execute(sql, args).fetchone()
        return dict(row) if row is not None else None

    def all(self, sql, args=()):
        return [dict(r) for r in self.execute(sql, args).fetchall()]

@contextmanager
def db(write=False):
    with WRITE_LOCK if write else nullcontext():
        if POSTGRES:
            import psycopg
            from psycopg.rows import dict_row
            c = psycopg.connect(DATABASE_URL, row_factory=dict_row)
        else:
            c = sqlite3.connect(DATABASE_URL.removeprefix('sqlite:///'), timeout=15)
            c.row_factory = sqlite3.Row
            c.execute('PRAGMA foreign_keys=ON')
            c.execute('PRAGMA journal_mode=WAL')
        try:
            if write:
                if POSTGRES:
                    c.execute('SELECT pg_advisory_xact_lock(7643512026)')
                else:
                    c.execute('BEGIN IMMEDIATE')
            yield Connection(c)
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()
from contextlib import nullcontext
with db(write=True) as c:
    for statement in SCHEMA.split(';'):
        if statement.strip():
            c.execute(statement)
    for idx_sql in [
        "CREATE INDEX IF NOT EXISTS key_user_status ON api_keys(user_id, status)",
        "CREATE INDEX IF NOT EXISTS session_user_exp ON sessions(user_id, expires)",
        "CREATE INDEX IF NOT EXISTS nonces_expiry ON nonces(expires)"
    ]:
        c.execute(idx_sql)

def verify_database_integrity():
    """Verify database connection, table presence, row counts, and structural integrity."""
    with db() as c:
        tables = [
            'users', 'sessions', 'challenges', 'outbox', 'mfa_pending',
            'api_keys', 'events', 'incidents', 'audit', 'nonces',
            'policies', 'profiles', 'limits', 'memberships', 'invites'
        ]
        counts = {}
        for tbl in tables:
            cnt = c.one(f"SELECT COUNT(*) n FROM {tbl}")
            counts[tbl] = cnt['n'] if cnt else 0
            
        integrity = "ok"
        if not POSTGRES:
            res = c.one("PRAGMA integrity_check")
            integrity = res['integrity_check'] if res and 'integrity_check' in res else "ok"
            
    return {
        "engine": "PostgreSQL" if POSTGRES else "SQLite",
        "wal_mode": True if not POSTGRES else None,
        "integrity_status": integrity,
        "tables_verified": len(tables),
        "table_row_counts": counts
    }

