import os
import sqlite3
from flask import Flask, request

app = Flask(__name__)

@app.route("/login", methods=["POST"])
def login():
    user = request.form["user"]
    db = sqlite3.connect("app.db")
    row = db.execute("SELECT * FROM users WHERE name = '" + user + "'").fetchone()
    return str(row)

@app.route("/run")
def run():
    cmd = request.args.get("cmd")
    return os.popen(cmd).read()

if __name__ == "__main__":
    app.run()
