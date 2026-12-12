from flask import request, render_template_string

def render():
    tpl = request.args.get('tpl')
    # ruleid: sastrike.python.ssti.render-template-string-request
    return render_template_string(tpl)

def safe_render():
    # ok: sastrike.python.ssti.render-template-string-request
    name = request.args.get('name')
    return render_template_string("Hello {{ name }}", name=name)
