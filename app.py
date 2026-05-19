import os
import sys
import json
import uuid
import time
import threading
import subprocess
import zipfile
import shutil
import io
import signal
from datetime import datetime
from pathlib import Path
from functools import wraps

from flask import (Flask, request, jsonify, render_template,
                   send_file, Response, stream_with_context)
from werkzeug.utils import secure_filename
import jwt
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

# --- Configuration ---
BASE_DIR = Path(__file__).parent
SERVERS_DIR = BASE_DIR / "servers"
CONFIG_FILE = BASE_DIR / "config.json"

SERVERS_DIR.mkdir(exist_ok=True)

DEFAULT_CONFIG = {
    "site_name": "NOTHING",
    "logo_url": "",
    "login_password": "admin",
    "admin_code": "60",
    "auto_login": False,
    "jwt_secret": "change_this_secret_key_in_production"
}

def load_config():
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, 'r') as f:
                data = json.load(f)
                # Ensure all keys exist
                for k, v in DEFAULT_CONFIG.items():
                    if k not in data:
                        data[k] = v
                return data
        except Exception:
            pass
    return DEFAULT_CONFIG.copy()

def save_config(data):
    with open(CONFIG_FILE, 'w') as f:
        json.dump(data, f, indent=2)

config = load_config()
save_config(config)

# --- Process Management ---
# Structure: { server_id: { 'process': Popen, 'logs': [], 'status': 'running'/'stopped' } }
server_processes = {}

# --- Auth Helpers ---
def generate_token(password):
    secret = config.get('jwt_secret', 'secret')
    return jwt.encode({'pw': password, 'exp': datetime.utcnow().timestamp() + 86400*30}, secret, algorithm='HS256')

def verify_token(token):
    secret = config.get('jwt_secret', 'secret')
    try:
        data = jwt.decode(token, secret, algorithms=['HS256'])
        return data.get('pw') == config.get('login_password')
    except Exception:
        return False

def check_auth():
    token = request.cookies.get('auth_token') or request.headers.get('Authorization', '').replace('Bearer ', '')
    return verify_token(token)

# --- Background Log Reader ---
def read_output(sid):
    while sid in server_processes:
        proc_info = server_processes[sid]
        proc = proc_info.get('process')
        if not proc:
            break
        try:
            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    proc_info['status'] = 'stopped'
                    proc_info['logs'].append(f"[SYSTEM] Process exited with code {proc.returncode}")
                    break
                continue
            log_line = line.strip()
            proc_info['logs'].append(log_line)
            if len(proc_info['logs']) > 1000:
                proc_info['logs'] = proc_info['logs'][-500:]
        except Exception:
            break

# --- Routes: Pages ---
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login')
def login_page():
    return render_template('login.html')

# --- Routes: Auth API ---
@app.route('/api/login', methods=['POST'])
def api_login():
    data = request.get_json(silent=True) or {}
    pw = data.get('password', '')
    if pw == config.get('login_password'):
        token = generate_token(pw)
        resp = jsonify({'success': True})
        if config.get('auto_login'):
            resp.set_cookie('auth_token', token, max_age=86400*30, samesite='Lax')
        return resp
    return jsonify({'success': False, 'error': 'Invalid password'}), 401

@app.route('/api/check-auth', methods=['GET'])
def api_check_auth():
    if check_auth():
        return jsonify({'authenticated': True, 'auto_login': config.get('auto_login', False)})
    return jsonify({'authenticated': False})

@app.route('/api/logout', methods=['POST'])
def api_logout():
    resp = jsonify({'success': True})
    resp.delete_cookie('auth_token')
    return resp

# --- Routes: Server API ---
@app.route('/api/servers')
def api_servers():
    servers_list = []
    for d in SERVERS_DIR.iterdir():
        if d.is_dir():
            meta_file = d / 'metadata.json'
            meta = {}
            if meta_file.exists():
                try:
                    meta = json.load(open(meta_file))
                except: pass
            
            # Check status
            sid = d.name
            status = 'stopped'
            if sid in server_processes and server_processes[sid].get('process'):
                if server_processes[sid]['process'].poll() is None:
                    status = 'running'
            
            servers_list.append({
                'id': sid,
                'name': meta.get('name', sid),
                'command': meta.get('command', 'python main.py'),
                'port': meta.get('port', 'N/A'),
                'status': status,
                'created': meta.get('created', 'Unknown'),
                'password': meta.get('password', ''),
                'has_files': any(True for _ in d.iterdir() if _.name != 'metadata.json')
            })
    return jsonify(servers_list)

@app.route('/api/create-server', methods=['POST'])
def api_create_server():
    if not check_auth(): return jsonify({'error': 'Unauthorized'}), 401
    
    name = request.form.get('name', 'New Server')
    command = request.form.get('command', 'python main.py')
    port = request.form.get('port', '')
    srv_password = request.form.get('password', '')
    
    sid = uuid.uuid4().hex[:8]
    srv_dir = SERVERS_DIR / sid
    srv_dir.mkdir(exist_ok=True)
    
    # Handle file upload
    if 'file' in request.files:
        f = request.files['file']
        if f.filename:
            fname = secure_filename(f.filename)
            fpath = srv_dir / fname
            f.save(str(fpath))
            if fname.endswith('.zip'):
                try:
                    with zipfile.ZipFile(str(fpath), 'r') as z:
                        z.extractall(str(srv_dir))
                    os.remove(str(fpath))
                except: pass
    
    # Save metadata
    meta = {
        'id': sid,
        'name': name,
        'command': command,
        'port': port,
        'password': srv_password,
        'created': datetime.now().strftime('%Y-%m-%d %H:%M')
    }
    with open(srv_dir / 'metadata.json', 'w') as f:
        json.dump(meta, f)
        
    return jsonify({'success': True, 'id': sid})

@app.route('/api/server/<sid>/upload-more', methods=['POST'])
def api_upload_more(sid):
    if not check_auth(): return jsonify({'error': 'Unauthorized'}), 401
    srv_dir = SERVERS_DIR / sid
    if not srv_dir.exists(): return jsonify({'error': 'Not found'}), 404
    
    if 'file' in request.files:
        f = request.files['file']
        if f.filename:
            fname = secure_filename(f.filename)
            fpath = srv_dir / fname
            f.save(str(fpath))
            if fname.endswith('.zip'):
                try:
                    with zipfile.ZipFile(str(fpath), 'r') as z:
                        z.extractall(str(srv_dir))
                    os.remove(str(fpath))
                except: pass
    return jsonify({'success': True})

@app.route('/api/server/<sid>/start', methods=['POST'])
def api_start(sid):
    if not check_auth(): return jsonify({'error': 'Unauthorized'}), 401
    srv_dir = SERVERS_DIR / sid
    meta = {}
    meta_path = srv_dir / 'metadata.json'
    if meta_path.exists():
        meta = json.load(open(meta_path))
    
    cmd = meta.get('command', 'python main.py')
    
    # Check password if needed
    # (Password check logic can be added here for protected servers)
    
    try:
        # Use shell=True for complex commands or spaces in paths, but careful with security
        # Here we use list split for better control
        # However, if command is complex string, shell=True might be needed.
        # Using shell=True for simplicity with 'python main.py' style commands
        proc = subprocess.Popen(
            cmd.split(),
            cwd=str(srv_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )
        
        server_processes[sid] = {
            'process': proc,
            'logs': [],
            'status': 'running'
        }
        
        # Start log reader thread
        t = threading.Thread(target=read_output, args=(sid,), daemon=True)
        t.start()
        
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/server/<sid>/stop', methods=['POST'])
def api_stop(sid):
    if not check_auth(): return jsonify({'error': 'Unauthorized'}), 401
    if sid in server_processes and server_processes[sid]['process']:
        try:
            server_processes[sid]['process'].terminate()
            server_processes[sid]['process'].wait(timeout=5)
        except:
            server_processes[sid]['process'].kill()
        server_processes[sid]['status'] = 'stopped'
    return jsonify({'success': True})

@app.route('/api/server/<sid>/restart', methods=['POST'])
def api_restart(sid):
    api_stop(sid)
    time.sleep(1)
    return api_start(sid)

@app.route('/api/server/<sid>/logs')
def api_logs(sid):
    def gen():
        last_idx = 0
        while True:
            if sid in server_processes:
                logs = server_processes[sid]['logs']
                while last_idx < len(logs):
                    yield f"data: {json.dumps(logs[last_idx])}\n\n"
                    last_idx += 1
            time.sleep(0.5)
    return Response(stream_with_context(gen()), mimetype='text/event-stream')

@app.route('/api/server/<sid>/command', methods=['POST'])
def api_cmd(sid):
    data = request.get_json(silent=True) or {}
    cmd = data.get('cmd', '')
    srv_dir = SERVERS_DIR / sid
    
    # Run command and capture output
    try:
        proc = subprocess.Popen(
            cmd.split(),
            cwd=str(srv_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        out, err = proc.communicate(timeout=30)
        if out and sid in server_processes:
            server_processes[sid]['logs'].append(f"> {cmd}\n{out}")
        return jsonify({'output': out or err})
    except Exception as e:
        return jsonify({'output': str(e)})

@app.route('/api/server/<sid>/delete', methods=['POST'])
def api_delete(sid):
    if not check_auth(): return jsonify({'error': 'Unauthorized'}), 401
    # Stop first
    if sid in server_processes:
        try: server_processes[sid]['process'].kill()
        except: pass
        del server_processes[sid]
    
    srv_dir = SERVERS_DIR / sid
    if srv_dir.exists():
        shutil.rmtree(str(srv_dir))
    return jsonify({'success': True})

# --- File Operations ---
@app.route('/api/server/<sid>/files')
def api_files(sid):
    srv_dir = SERVERS_DIR / sid
    files = []
    for f in srv_dir.iterdir():
        if f.name == 'metadata.json': continue
        files.append({
            'name': f.name,
            'size': f.stat().st_size,
            'modified': datetime.fromtimestamp(f.stat().st_mtime).strftime('%Y-%m-%d %H:%M')
        })
    return jsonify(files)

@app.route('/api/server/<sid>/files/read')
def api_file_read(sid):
    fname = request.args.get('file')
    if not fname: return jsonify({'error': 'No file'}), 400
    fpath = SERVERS_DIR / sid / secure_filename(fname)
    if not fpath.exists(): return jsonify({'error': 'Not found'}), 404
    try:
        with open(fpath, 'r', errors='ignore') as f:
            return jsonify({'content': f.read()})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/server/<sid>/files/edit', methods=['POST'])
def api_file_edit(sid):
    data = request.get_json(silent=True) or {}
    fname = data.get('file')
    content = data.get('content', '')
    fpath = SERVERS_DIR / sid / secure_filename(fname)
    try:
        with open(fpath, 'w') as f:
            f.write(content)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/server/<sid>/files/rename', methods=['POST'])
def api_file_rename(sid):
    data = request.get_json(silent=True) or {}
    old = data.get('old')
    new = data.get('new')
    if not old or not new: return jsonify({'error': 'Missing names'}), 400
    old_path = SERVERS_DIR / sid / secure_filename(old)
    new_path = SERVERS_DIR / sid / secure_filename(new)
    try:
        os.rename(str(old_path), str(new_path))
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/server/<sid>/files/delete', methods=['POST'])
def api_file_delete(sid):
    data = request.get_json(silent=True) or {}
    fname = data.get('file')
    if not fname: return jsonify({'error': 'No file'}), 400
    fpath = SERVERS_DIR / sid / secure_filename(fname)
    try:
        if fpath.exists(): os.remove(str(fpath))
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/server/<sid>/files/download')
def api_file_download(sid):
    fname = request.args.get('file')
    if not fname: return "No file", 400
    fpath = SERVERS_DIR / sid / secure_filename(fname)
    if fpath.exists():
        return send_file(str(fpath), as_attachment=True)
    return "Not found", 404

@app.route('/api/server/<sid>/files/archive')
def api_file_archive(sid):
    srv_dir = SERVERS_DIR / sid
    meta = {}
    try:
        meta = json.load(open(srv_dir / 'metadata.json'))
    except: pass
    
    mem_zip = io.BytesIO()
    with zipfile.ZipFile(mem_zip, 'w', zipfile.ZIP_DEFLATED) as zf:
        for f in srv_dir.iterdir():
            if f.name == 'metadata.json': continue
            zf.write(str(f), f.name)
    mem_zip.seek(0)
    return send_file(mem_zip, as_attachment=True, download_name=f"{meta.get('name', sid)}.zip", mimetype='application/zip')

# --- Admin API ---
@app.route('/api/admin/settings', methods=['GET', 'POST'])
def api_admin_settings():
    if request.method == 'GET':
        return jsonify({
            'site_name': config.get('site_name'),
            'logo_url': config.get('logo_url'),
            'admin_code': config.get('admin_code'),
            'auto_login': config.get('auto_login')
        })
    else:
        data = request.get_json(silent=True) or {}
        if 'site_name' in data: config['site_name'] = data['site_name']
        if 'logo_url' in data: config['logo_url'] = data['logo_url']
        if 'admin_code' in data: config['admin_code'] = data['admin_code']
        if 'auto_login' in data: config['auto_login'] = data['auto_login']
        if 'new_password' in data and data['new_password']:
            config['login_password'] = data['new_password']
            # Invalidate tokens by changing secret? Or just let existing tokens expire or verify against new pw.
            # Simple implementation: change pw in config.
        save_config(config)
        return jsonify({'success': True})

@app.route('/api/admin/verify', methods=['POST'])
def api_admin_verify():
    data = request.get_json(silent=True) or {}
    if data.get('code') == config.get('admin_code'):
        return jsonify({'success': True})
    return jsonify({'success': False}), 401

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)