#!/usr/bin/env python3
# Учебный CTF-полигон. СПЕЦИАЛЬНО УЯЗВИМ. Запускать только локально.
import base64
import os
import platform
import sqlite3
import subprocess

from flask import Flask, make_response, render_template_string, request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE_DIR)
DB = os.path.join(BASE_DIR, "ctf.db")

FLAGS = {
    1: "FLAG{c00k13_m4st3r}",
    2: "FLAG{un10n_s3l3ct_k1ng}",
    3: "FLAG{x55_m4st3r}",
    4: "FLAG{c0mm4nd_1nj3ct10n}",
}

LEVELS = [
    (1, "Подмена куки", "Войдите как guest/guest и посмотрите, что лежит в куки."),
    (2, "SQL-инъекция", "Страница поиска собирает запрос из вашей строки."),
    (3, "Stored XSS", "Гостевая книга хранит сообщения как есть."),
    (4, "Инъекция команд", "Проверка доступности вызывает системную команду."),
]

app = Flask(__name__)


# ---------- база данных ----------
def db():
    return sqlite3.connect(DB)


def init_db():
    con = db()
    cur = con.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY, username TEXT, password TEXT, bio TEXT);
        CREATE TABLE IF NOT EXISTS secrets(
            id INTEGER PRIMARY KEY, name TEXT, value TEXT);
        CREATE TABLE IF NOT EXISTS guestbook(
            id INTEGER PRIMARY KEY, author TEXT, message TEXT);
        CREATE TABLE IF NOT EXISTS progress(
            level INTEGER PRIMARY KEY, solved INTEGER);
        """
    )
    if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO users(username, password, bio) VALUES (?,?,?)",
            [
                ("guest", "guest", "Обычный гость"),
                ("admin", "s3cr3t_4dm1n_pw", "Администратор полигона"),
                ("alice", "alice123", "Любит котиков"),
                ("bob", "qwerty", "Играет в CTF по выходным"),
            ],
        )
    if cur.execute("SELECT COUNT(*) FROM secrets").fetchone()[0] == 0:
        cur.execute(
            "INSERT INTO secrets(name, value) VALUES (?,?)",
            ("flag2", FLAGS[2]),
        )
    con.commit()
    con.close()
    # файл с флагом для уровня 4 (в папке приложения, root не нужен)
    with open(os.path.join(BASE_DIR, "flag.txt"), "w") as f:
        f.write(FLAGS[4] + "\n")


def solved_levels():
    con = db()
    rows = con.execute("SELECT level FROM progress WHERE solved=1").fetchall()
    con.close()
    return {r[0] for r in rows}


# ---------- шаблоны ----------
BASE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} - CTF полигон</title>
<style>
 body{margin:0;background:#e9e6dd;color:#1d1d1b;
      font:15px/1.55 "DejaVu Sans Mono",Menlo,Consolas,monospace}
 nav{display:flex;flex-wrap:wrap;gap:6px 22px;padding:12px 20px;
     background:#dcd8ca;border-bottom:1px solid #1d1d1b}
 nav b{margin-right:14px;letter-spacing:.08em}
 a{color:#1d1d1b}
 main{max-width:820px;margin:0 auto;padding:20px}
 h1{font-size:22px;margin:8px 0 14px}
 table{width:100%;border-collapse:collapse;margin-top:10px}
 td,th{border:1px solid #1d1d1b;padding:8px 10px;text-align:left;vertical-align:top}
 tr.ok td{background:#bfe0b8}
 input,textarea,button{font:inherit;color:inherit;background:#f3f1ea;
     border:1px solid #1d1d1b;border-radius:0;padding:6px 8px;box-sizing:border-box}
 input[type=text],input:not([type]),input[type=password],textarea{width:100%}
 input.good{background:#bfe0b8;font-weight:bold}
 button{cursor:pointer;background:#1d1d1b;color:#e9e6dd;margin-top:6px}
 pre{background:#1d1d1b;color:#e9e6dd;padding:12px;overflow:auto;margin:10px 0}
 .msg{padding:8px 10px;border:1px solid #1d1d1b}
 .bad{background:#e6c3bd}
 .good-box{background:#bfe0b8}
 .flagbox{border:2px solid #1d1d1b;padding:10px;background:#bfe0b8;margin:12px 0}
 small{color:#55534c}
 .row{margin:8px 0}
</style></head><body>
<nav><b>ПОЛИГОН</b>
 <a href="/">Дашборд</a><a href="/login">Логин</a><a href="/search">Поиск</a>
 <a href="/guestbook">Гостевая книга</a><a href="/ping">Ping</a></nav>
<main>{{ content|safe }}</main></body></html>"""


def page(title, tpl, **ctx):
    inner = render_template_string(tpl, **ctx)
    return render_template_string(BASE, title=title, content=inner)


DASH = """
<h1>Дашборд игрока</h1>
<p>Пройдено: {{ done }} из 4</p>
{% if msg %}<p class="msg {{ 'good-box' if ok else 'bad' }}">{{ msg }}</p>{% endif %}
<table>
<tr><th>#</th><th>Задание</th><th>Флаг</th></tr>
{% for n, t, h in levels %}
<tr class="{{ 'ok' if n in solved else '' }}">
 <td>{{ n }}</td>
 <td>{{ t }}<br><small>{{ h }}</small></td>
 <td>
  {% if n in solved %}
   <input class="good" readonly value="{{ flags[n] }}">
  {% else %}
   <form method="post" action="/submit">
    <input type="hidden" name="level" value="{{ n }}">
    <input name="flag" placeholder="FLAG{...}" autocomplete="off">
    <button>Сдать</button>
   </form>
  {% endif %}
 </td></tr>
{% endfor %}
</table>
<form method="post" action="/reset"><button>Сбросить прогресс</button></form>
"""


def dashboard(msg=None, ok=False):
    s = solved_levels()
    return page("Дашборд", DASH, levels=LEVELS, solved=s, done=len(s),
                flags=FLAGS, msg=msg, ok=ok)


@app.route("/")
def index():
    return dashboard()


@app.route("/submit", methods=["POST"])
def submit():
    try:
        n = int(request.form.get("level", "0"))
    except ValueError:
        n = 0
    flag = request.form.get("flag", "").strip()
    if n in FLAGS and flag == FLAGS[n]:
        con = db()
        con.execute("INSERT OR REPLACE INTO progress(level, solved) VALUES (?,1)", (n,))
        con.commit()
        con.close()
        return dashboard("Уровень %d пройден." % n, True)
    return dashboard("Флаг неверный.", False)


@app.route("/reset", methods=["POST"])
def reset():
    con = db()
    con.execute("DELETE FROM progress")
    con.commit()
    con.close()
    return dashboard("Прогресс сброшен.", True)


# ---------- Уровень 1: подмена куки ----------
LOGIN = """
<h1>Логин</h1>
{% if err %}<p class="msg bad">{{ err }}</p>{% endif %}
{% if user %}<p>Вы вошли как <b>{{ user }}</b>. Ваша роль: <b>{{ role }}</b>.</p>{% endif %}
{% if role == 'admin' %}
 <div class="flagbox"><b>Вы админ!</b><br>Флаг 1: {{ flag }}</div>
{% endif %}
<form method="post">
 <div class="row"><input name="username" placeholder="логин"></div>
 <div class="row"><input name="password" type="password" placeholder="пароль"></div>
 <button>Войти</button>
</form>
<p><small>Тестовая учётка: guest / guest</small></p>
"""


def read_auth():
    raw = request.cookies.get("auth")
    if not raw:
        return None, None
    try:
        decoded = base64.b64decode(raw).decode()
        role = decoded.split("=", 1)[1]
    except Exception:
        return None, None
    return request.cookies.get("user", "?"), role


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        if u == "guest" and p == "guest":
            token = base64.b64encode(b"role=user").decode()
            resp = make_response(page("Логин", LOGIN, user="guest", role="user",
                                      flag=None, err=None))
            resp.set_cookie("auth", token)
            resp.set_cookie("user", "guest")
            return resp
        return page("Логин", LOGIN, user=None, role=None, flag=None,
                    err="Неверный логин или пароль.")
    user, role = read_auth()
    return page("Логин", LOGIN, user=user, role=role, flag=FLAGS[1], err=None)


# ---------- Уровень 2: SQL-инъекция ----------
SEARCH = """
<h1>Поиск пользователей</h1>
<form method="get">
 <input name="q" value="{{ q }}" placeholder="имя пользователя">
 <button>Искать</button>
</form>
{% if err %}<p class="msg bad">Ошибка БД: {{ err }}</p>{% endif %}
{% if rows is not none %}
<table><tr><th>ID</th><th>Имя</th><th>О себе</th></tr>
{% for r in rows %}<tr><td>{{ r[0] }}</td><td>{{ r[1] }}</td><td>{{ r[2] }}</td></tr>
{% else %}<tr><td colspan="3">Ничего не найдено</td></tr>{% endfor %}
</table>
{% endif %}
"""


@app.route("/search")
def search():
    q = request.args.get("q")
    rows, err = None, None
    if q is not None:
        # УЯЗВИМО: конкатенация строк
        sql = "SELECT id, username, bio FROM users WHERE username LIKE '%" + q + "%'"
        try:
            con = db()
            rows = con.execute(sql).fetchall()
            con.close()
        except Exception as e:
            err = str(e)
    return page("Поиск", SEARCH, q=q or "", rows=rows, err=err)


# ---------- Уровень 3: Stored XSS ----------
GUEST = """
<h1>Гостевая книга</h1>
<form method="post">
 <div class="row"><input name="author" placeholder="имя"></div>
 <div class="row"><textarea name="message" rows="3" placeholder="сообщение"></textarea></div>
 <button>Оставить запись</button>
</form>
<form method="post" action="/guestbook/clear"><button>Очистить книгу</button></form>
<hr>
{% for a, m in entries %}
 <div class="row"><b>{{ a }}</b><br>{{ m|safe }}</div>
{% else %}<p>Записей пока нет.</p>{% endfor %}
"""


@app.route("/guestbook", methods=["GET", "POST"])
def guestbook():
    con = db()
    if request.method == "POST":
        con.execute("INSERT INTO guestbook(author, message) VALUES (?,?)",
                    (request.form.get("author", "anon"),
                     request.form.get("message", "")))
        con.commit()
    entries = con.execute("SELECT author, message FROM guestbook ORDER BY id DESC").fetchall()
    con.close()
    resp = make_response(page("Гостевая книга", GUEST, entries=entries))
    # флаг 3 лежит в куки, доступной из JavaScript (HttpOnly выключен)
    resp.set_cookie("secret_flag", FLAGS[3], httponly=False)
    return resp


@app.route("/guestbook/clear", methods=["POST"])
def guestbook_clear():
    con = db()
    con.execute("DELETE FROM guestbook")
    con.commit()
    con.close()
    return guestbook_redirect()


def guestbook_redirect():
    resp = make_response("", 302)
    resp.headers["Location"] = "/guestbook"
    return resp


# ---------- Уровень 4: инъекция команд ----------
PING = """
<h1>Проверка доступности сайта</h1>
<form method="post">
 <input name="host" value="{{ host }}" placeholder="127.0.0.1">
 <button>Ping</button>
</form>
{% if out is not none %}<pre>{{ out }}</pre>{% endif %}
<p><small>Файл flag.txt лежит в рабочей папке сервера.</small></p>
"""


@app.route("/ping", methods=["GET", "POST"])
def ping():
    host, out = "", None
    if request.method == "POST":
        host = request.form.get("host", "")
        flag = "-n" if platform.system() == "Windows" else "-c"
        cmd = "ping %s 1 %s" % (flag, host)  # УЯЗВИМО: shell=True + склейка
        try:
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                               errors="replace", timeout=10)
            out = (r.stdout + r.stderr) or "(пустой вывод)"
        except subprocess.TimeoutExpired:
            out = "Таймаут 10 секунд."
    return page("Ping", PING, host=host, out=out)


if __name__ == "__main__":
    init_db()
    # только localhost: приложение намеренно уязвимо
    app.run(host="127.0.0.1", port=5000, debug=False)
