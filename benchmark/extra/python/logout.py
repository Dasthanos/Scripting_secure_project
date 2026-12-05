def logout(cursor, user):
    cursor.execute("DELETE FROM sessions WHERE user = '%s'" % user)
