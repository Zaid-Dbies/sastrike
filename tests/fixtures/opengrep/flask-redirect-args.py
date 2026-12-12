from flask import request, redirect

def go():
    next_url = request.args.get('next')
    # ruleid: sastrike.python.open-redirect.flask-redirect-args
    return redirect(next_url)

def safe_go():
    # ok: sastrike.python.open-redirect.flask-redirect-args
    return redirect('/dashboard')
