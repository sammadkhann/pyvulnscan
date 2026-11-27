"""DELIBERATELY VULNERABLE practice target. Never deploy or expose this.

It listens on 127.0.0.1 only and holds only fake data.
"""
import argparse
import sqlite3

from flask import Flask, make_response, redirect, request

HOST = "127.0.0.1"
app = Flask(__name__)


def database() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE products (id INTEGER, name TEXT)")
    db.executemany("INSERT INTO products VALUES (?, ?)", [(1, "Keyboard"), (2, "Mouse")])
    return db


def page(body: str) -> str:
    return f"<!doctype html><title>Lab shop</title><h1>Lab shop</h1>{body}"


@app.route("/")
def index():
    response = make_response(page(
        '<a href="/search?q=mouse">Search</a> <a href="/product?id=1">Product</a> '
        '<a href="/login">Login</a> <a href="/go?next=/">Continue</a> '
        '<a href="/safe?q=hello">Safe search</a> <a href="/logout">Logout</a>'))
    response.set_cookie("session", "demo-value")          # flaw: no HttpOnly/SameSite
    response.headers["X-Powered-By"] = "LabFramework/1.0"  # flaw: disclosure
    return response


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return page(f"<p>Results for {q}</p>")                 # flaw: reflected XSS


@app.route("/safe")
def safe():
    from markupsafe import escape
    return page(f"<p>Results for {escape(request.args.get('q', ''))}</p>")  # control: not vulnerable


@app.route("/product")
def product():
    item = request.args.get("id", "1")
    db = database()
    try:
        row = db.execute(f"SELECT name FROM products WHERE id = '{item}'").fetchone()  # flaw: SQLi
    except sqlite3.Error as exc:
        return page(f"<p>sqlite3.OperationalError: {type(exc).__name__}</p>"), 500
    finally:
        db.close()
    return page(f"<p>{row[0] if row else 'Not found'}</p>")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        return page("<p>Login is disabled in the lab.</p>")
    return page('<form method="post" action="/login">'     # flaw: no CSRF token
                '<input name="username"><input name="password" type="password">'
                '<input type="submit" value="Sign in"></form>')


@app.route("/go")
def go():
    return redirect(request.args.get("next", "/"))         # flaw: open redirect


@app.route("/logout")
def logout():
    return page("<p>Logged out</p>")


@app.route("/.env")
def env_file():
    return "APP_SECRET=fake-lab-value\nDB_PASSWORD=not-real\n", 200, {"Content-Type": "text/plain"}


@app.route("/backup/")
def backup():
    return "<html><head><title>Index of /backup</title></head><body>old.zip</body></html>"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    app.run(host=HOST, port=args.port, debug=False)


if __name__ == "__main__":
    main()
