# server.py (version corrigee)
import ipaddress
import sqlite3
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # CORRECTION : requete parametree, la valeur n'entre jamais dans le texte SQL
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchall()


@app.route("/ping")
def ping_host():
    target = request.args.get("ip", "")

    # Validation native d'une adresse IPv4 ou IPv6 valide
    try:
        ipaddress.ip_address(target)
    except ValueError:
        abort(400, "Invalid IP address")

    # Execution sans shell (shell=False par defaut) : ";" ou "&&" ne sont plus interpretes
    subprocess.run(["ping", "-c", "1", target], check=False)
    return "Ping triggered"


if __name__ == "__main__":
    app.run(port=5000)
