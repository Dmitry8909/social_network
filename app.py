import uuid
import json
from datetime import datetime
from flask import Flask, request, jsonify, Response, g
import psycopg2
from psycopg2.extras import RealDictCursor
import os
import atexit
import time
import logging
from logging import StreamHandler
import sys
import bcrypt

app = Flask(__name__)

if app.logger.handlers:
    app.logger.handlers.clear()

formatter = logging.Formatter('%(asctime)s %(levelname)s: %(message)s')
handler = StreamHandler(sys.stdout)
handler.setFormatter(formatter)

app.logger.addHandler(handler)
app.logger.setLevel(logging.INFO)
logger = app.logger

def get_db():
    return psycopg2.connect(
        os.environ.get("DATABASE_URL"),
        cursor_factory=RealDictCursor
    )

conn = get_db()

def init_db():
    cur = conn.cursor()
    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id UUID PRIMARY KEY,
            first_name TEXT,
            second_name TEXT,
            birthdate DATE,
            biography TEXT,
            city TEXT,
            password TEXT
        );
    ''')
    cur.execute('''
        CREATE TABLE IF NOT EXISTS posts (
            id UUID PRIMARY KEY,
            author_user_id UUID,
            text TEXT
        );
    ''')
    cur.execute('''
        CREATE TABLE IF NOT EXISTS friends (
            user_id UUID,
            friend_id UUID,
            PRIMARY KEY (user_id, friend_id)
        );
    ''')
    cur.execute('''
        CREATE TABLE IF NOT EXISTS dialog_messages (
            from_user UUID,
            to_user UUID,
            text TEXT,
            created_at TIMESTAMP DEFAULT NOW()
        );
    ''')
    cur.execute('''
        CREATE TABLE IF NOT EXISTS sessions (
            token UUID PRIMARY KEY,
            user_id UUID,
            created_at TIMESTAMP DEFAULT NOW()
        );
    ''')
    conn.commit()
    cur.close()

def close_db():
    conn.close()

atexit.register(close_db)

@app.before_request
def log_request_info():
    g.start_time = time.time()
    logger.info(f"ЗАПРОС: {request.method} {request.full_path or request.path} "
                f"| IP: {request.remote_addr} "
                f"| UA: {request.headers.get('User-Agent', 'N/A')}")

@app.after_request
def log_response_info(response):
    duration = round((time.time() - g.start_time) * 1000, 2)
    logger.info(f"ОТВЕТ: {request.method} {request.path} "
                f"| Статус: {response.status_code} "
                f"| Время: {duration}ms")
    return response

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    user_id = data.get('id')
    password = data.get('password')

    if not user_id or not password:
        return '', 400

    cur = conn.cursor()
    cur.execute("SELECT id, password FROM users WHERE id = %s", (user_id,))
    user = cur.fetchone()
    cur.close()

    if not user:
        return '', 404

    if not bcrypt.checkpw(password.encode('utf-8'), user['password'].encode('utf-8')):
        return '', 400

    token = str(uuid.uuid4())
    cur = conn.cursor()
    cur.execute("INSERT INTO sessions (token, user_id) VALUES (%s, %s)", (token, user_id))
    conn.commit()
    cur.close()

    return jsonify({"token": token}), 200


@app.route('/user/register', methods=['POST'])
def register():
    data = request.get_json()

    required = ['first_name', 'second_name', 'birthdate', 'biography', 'city', 'password']
    if not data or not all(k in data for k in required):
        return '', 400

    first_name = data['first_name']
    second_name = data['second_name']
    birthdate = data['birthdate'] 
    biography = data['biography']
    city = data['city']
    password = data['password']

    user_id = str(uuid.uuid4())

    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    cur = conn.cursor()
    try:
        cur.execute('''
            INSERT INTO users (id, first_name, second_name, birthdate, biography, city, password)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        ''', (user_id, first_name, second_name, birthdate, biography, city, hashed_password))
        conn.commit()
        return jsonify({"user_id": user_id}), 200
    except psycopg2.IntegrityError:
        conn.rollback()
        return '', 409
    finally:
        cur.close()

    return jsonify({"user_id": user_id}), 200


@app.route('/user/get/<user_id>', methods=['GET'])
def get_user(user_id):
    cur = conn.cursor()
    cur.execute('''
        SELECT id, first_name, second_name, birthdate, city, biography
        FROM users WHERE id = %s
    ''', (user_id,))
    user = cur.fetchone()
    cur.close()

    if not user:
        return '', 404

    return jsonify(dict(user)), 200


@app.route('/user/search', methods=['GET'])
def search_users():
    first_name = request.args.get('first_name')
    last_name = request.args.get('last_name')
    limit = int(request.args.get('limit', 10))
    offset = int(request.args.get('offset', 0))

    if not first_name or not last_name:
        return '', 400

    cur = conn.cursor()
    cur.execute('''
        SELECT id, first_name, second_name, birthdate, city
        FROM users
        WHERE first_name ILIKE %s AND second_name ILIKE %s
        LIMIT %s OFFSET %s
    ''', (f'%{first_name}%', f'%{last_name}%', limit, offset))
    users = cur.fetchall()
    cur.close()

    return jsonify([dict(u) for u in users]), 200


@app.route('/friend/set/<friend_id>', methods=['PUT'])
def add_friend(friend_id):
    token = request.headers.get('Authorization')
    if not token or not token.startswith('Bearer '):
        return '', 401
    token = token.split(' ')[1]

    cur = conn.cursor()
    cur.execute("SELECT user_id FROM sessions WHERE token = %s", (token,))
    session = cur.fetchone()
    if not session:
        cur.close()
        return '', 401
    current_user_id = session['user_id']

    try:
        cur.execute("INSERT INTO friends (user_id, friend_id) VALUES (%s, %s)", (current_user_id, friend_id))
        conn.commit()
    except psycopg2.IntegrityError:
        conn.rollback()
    finally:
        cur.close()

    return '', 200


@app.route('/friend/delete/<friend_id>', methods=['PUT'])
def delete_friend(friend_id):
    token = request.headers.get('Authorization')
    if not token or not token.startswith('Bearer '):
        return '', 401
    token = token.split(' ')[1]

    cur = conn.cursor()
    cur.execute("SELECT user_id FROM sessions WHERE token = %s", (token,))
    session = cur.fetchone()
    if not session:
        cur.close()
        return '', 401
    current_user_id = session['user_id']

    cur.execute("DELETE FROM friends WHERE user_id = %s AND friend_id = %s", (current_user_id, friend_id))
    conn.commit()
    cur.close()

    return '', 200


@app.route('/post/create', methods=['POST'])
def create_post():
    token = request.headers.get('Authorization')
    if not token or not token.startswith('Bearer '):
        return '', 401
    token = token.split(' ')[1]

    cur = conn.cursor()
    cur.execute("SELECT user_id FROM sessions WHERE token = %s", (token,))
    session = cur.fetchone()
    if not session:
        cur.close()
        return '', 401
    author_user_id = session['user_id']

    data = request.get_json()
    if not data or 'text' not in data:
        return '', 400
    text = data['text']

    post_id = str(uuid.uuid4())
    cur.execute("INSERT INTO posts (id, author_user_id, text) VALUES (%s, %s, %s)",
                (post_id, author_user_id, text))
    conn.commit()
    cur.close()

    return Response(post_id, mimetype='text/plain'), 200


@app.route('/post/update', methods=['PUT'])
def update_post():
    token = request.headers.get('Authorization')
    if not token or not token.startswith('Bearer '):
        return '', 401
    token = token.split(' ')[1]

    cur = conn.cursor()
    cur.execute("SELECT user_id FROM sessions WHERE token = %s", (token,))
    session = cur.fetchone()
    if not session:
        cur.close()
        return '', 401
    current_user_id = session['user_id']

    data = request.get_json()
    if not data or 'id' not in data or 'text' not in data:
        return '', 400
    post_id = data['id']
    new_text = data['text']

    cur.execute("UPDATE posts SET text = %s WHERE id = %s AND author_user_id = %s",
                (new_text, post_id, current_user_id))
    if cur.rowcount == 0:
        conn.rollback()
        cur.close()
        return '', 404
    conn.commit()
    cur.close()

    return '', 200


@app.route('/post/delete/<post_id>', methods=['PUT'])
def delete_post(post_id):
    token = request.headers.get('Authorization')
    if not token or not token.startswith('Bearer '):
        return '', 401
    token = token.split(' ')[1]

    cur = conn.cursor()
    cur.execute("SELECT user_id FROM sessions WHERE token = %s", (token,))
    session = cur.fetchone()
    if not session:
        cur.close()
        return '', 401
    current_user_id = session['user_id']

    cur.execute("DELETE FROM posts WHERE id = %s AND author_user_id = %s", (post_id, current_user_id))
    if cur.rowcount == 0:
        conn.rollback()
        cur.close()
        return '', 404
    conn.commit()
    cur.close()

    return '', 200


@app.route('/post/get/<post_id>', methods=['GET'])
def get_post(post_id):
    cur = conn.cursor()
    cur.execute("SELECT id, text, author_user_id FROM posts WHERE id = %s", (post_id,))
    post = cur.fetchone()
    cur.close()

    if not post:
        return '', 404

    return jsonify(dict(post)), 200


@app.route('/post/feed', methods=['GET'])
def post_feed():
    token = request.headers.get('Authorization')
    if not token or not token.startswith('Bearer '):
        return '', 401
    token = token.split(' ')[1]

    cur = conn.cursor()
    cur.execute("SELECT user_id FROM sessions WHERE token = %s", (token,))
    session = cur.fetchone()
    if not session:
        cur.close()
        return '', 401
    current_user_id = session['user_id']

    limit = int(request.args.get('limit', 10))
    offset = int(request.args.get('offset', 0))

    cur.execute('''
        SELECT p.id, p.text, p.author_user_id
        FROM posts p
        JOIN friends f ON p.author_user_id = f.friend_id
        WHERE f.user_id = %s
        ORDER BY p.id DESC
        LIMIT %s OFFSET %s
    ''', (current_user_id, limit, offset))
    posts = cur.fetchall()
    cur.close()

    return jsonify([dict(p) for p in posts]), 200


@app.route('/dialog/<to_user>/send', methods=['POST'])
def send_message(to_user):
    token = request.headers.get('Authorization')
    if not token or not token.startswith('Bearer '):
        return '', 401
    token = token.split(' ')[1]

    cur = conn.cursor()
    cur.execute("SELECT user_id FROM sessions WHERE token = %s", (token,))
    session = cur.fetchone()
    if not session:
        cur.close()
        return '', 401
    from_user = session['user_id']

    data = request.get_json()
    if not data or 'text' not in data:
        return '', 400
    text = data['text']

    cur.execute('''
        INSERT INTO dialog_messages (from_user, to_user, text)
        VALUES (%s, %s, %s)
    ''', (from_user, to_user, text))
    conn.commit()
    cur.close()

    return '', 200


@app.route('/dialog/<other_user>/list', methods=['GET'])
def get_dialog(other_user):
    token = request.headers.get('Authorization')
    if not token or not token.startswith('Bearer '):
        return '', 401
    token = token.split(' ')[1]

    cur = conn.cursor()
    cur.execute("SELECT user_id FROM sessions WHERE token = %s", (token,))
    session = cur.fetchone()
    if not session:
        cur.close()
        return '', 401
    current_user_id = session['user_id']

    cur.execute('''
        SELECT from_user, to_user, text, created_at
        FROM dialog_messages
        WHERE (from_user = %s AND to_user = %s) OR (from_user = %s AND to_user = %s)
        ORDER BY created_at
    ''', (current_user_id, other_user, other_user, current_user_id))
    messages = cur.fetchall()
    cur.close()

    return jsonify([dict(m) for m in messages]), 200


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=8000, debug=False)
