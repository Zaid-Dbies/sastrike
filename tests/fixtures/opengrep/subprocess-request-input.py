from flask import request
import subprocess

def run_cmd():
    name = request.args.get('name')
    # ruleid: sastrike.python.command-injection.subprocess-request-input
    subprocess.run('echo ' + name, shell=True)

def safe_cmd():
    # ok: sastrike.python.command-injection.subprocess-request-input
    subprocess.run(['echo', 'hello'], shell=False)
