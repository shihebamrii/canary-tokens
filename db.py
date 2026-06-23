import sqlite3
import os
import json
from datetime import datetime

DB_PATH = os.environ.get("CANARY_DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "canary.db"))

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initializes the canary database schema."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Tokens definition table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tokens (
            id TEXT PRIMARY KEY,
            name TEXT,
            type TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            webhook_url TEXT,
            payload_data TEXT
        )
    ''')
    
    # Token hits / triggers log table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS hits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token_id TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            ip TEXT,
            user_agent TEXT,
            country TEXT,
            city TEXT,
            isp TEXT,
            raw_headers TEXT,
            FOREIGN KEY (token_id) REFERENCES tokens (id) ON DELETE CASCADE
        )
    ''')
    
    conn.commit()
    conn.close()

def create_token(token_id: str, name: str, token_type: str, webhook_url: str = None, payload_data: dict = None) -> bool:
    """Inserts a new canary token configuration."""
    conn = get_db_connection()
    cursor = conn.cursor()
    payload_str = json.dumps(payload_data) if payload_data else None
    try:
        cursor.execute(
            "INSERT INTO tokens (id, name, type, webhook_url, payload_data) VALUES (?, ?, ?, ?, ?)",
            (token_id, name, token_type, webhook_url, payload_str)
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()

def get_token(token_id: str):
    """Retrieves a token by ID."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM tokens WHERE id = ?", (token_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def get_all_tokens():
    """Retrieves all tokens."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM tokens ORDER BY created_at DESC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def delete_token(token_id: str) -> bool:
    """Deletes a token."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM tokens WHERE id = ?", (token_id,))
    affected = cursor.rowcount
    conn.commit()
    conn.close()
    return affected > 0

def log_hit(token_id: str, ip: str, user_agent: str, country: str, city: str, isp: str, raw_headers: dict):
    """Logs a trigger/hit event."""
    conn = get_db_connection()
    cursor = conn.cursor()
    headers_str = json.dumps(raw_headers)
    cursor.execute(
        """INSERT INTO hits (token_id, ip, user_agent, country, city, isp, raw_headers) 
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (token_id, ip, user_agent, country, city, isp, headers_str)
    )
    conn.commit()
    conn.close()

def get_all_hits(limit=100):
    """Retrieves trigger logs linked with token info."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT h.*, t.name as token_name, t.type as token_type 
        FROM hits h 
        JOIN tokens t ON h.token_id = t.id 
        ORDER BY h.timestamp DESC 
        LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def get_stats():
    """Aggregates dashboard stats."""
    conn = get_db_connection()
    cursor = conn.cursor()
    stats = {}
    
    cursor.execute("SELECT COUNT(*) FROM tokens")
    stats["total_tokens"] = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM hits")
    stats["total_hits"] = cursor.fetchone()[0]
    
    # Hits per type
    cursor.execute("""
        SELECT t.type, COUNT(h.id) as count 
        FROM hits h JOIN tokens t ON h.token_id = t.id 
        GROUP BY t.type
    """)
    stats["hits_by_type"] = {row[0]: row[1] for row in cursor.fetchall()}
    
    # Hits by country
    cursor.execute("""
        SELECT country, COUNT(*) as count 
        FROM hits 
        WHERE country IS NOT NULL AND country != 'Unknown' 
        GROUP BY country 
        ORDER BY count DESC 
        LIMIT 5
    """)
    stats["top_countries"] = [dict(row) for row in cursor.fetchall()]
    
    # Recent triggers
    cursor.execute("""
        SELECT h.timestamp, t.name, h.ip, h.country 
        FROM hits h JOIN tokens t ON h.token_id = t.id 
        ORDER BY h.timestamp DESC 
        LIMIT 5
    """)
    stats["recent_activity"] = [dict(row) for row in cursor.fetchall()]
    
    conn.close()
    return stats
