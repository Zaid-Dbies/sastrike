from flask import request

def query(cursor):
    uid = request.form.get('id')
    # ruleid: sastrike.python.sqli.cursor-execute-fstring
    cursor.execute(f"select * from users where id = {uid}")

def safe_query(cursor):
    # ok: sastrike.python.sqli.cursor-execute-fstring
    uid = request.form.get('id')
    cursor.execute("select * from users where id = %s", (uid,))
