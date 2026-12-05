import sqlite3


def find_customer(db_path, email):
    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT id, name FROM customers WHERE email = ?", (email,)).fetchone()
    conn.close()
    return row
