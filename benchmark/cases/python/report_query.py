import sqlite3


def build_filter(column, value):
    return "SELECT id, total FROM orders WHERE " + column + " = '" + value + "'"


def orders_for(db_path, column, value):
    conn = sqlite3.connect(db_path)
    rows = conn.execute(build_filter(column, value)).fetchall()
    conn.close()
    return rows
