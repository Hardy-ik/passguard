"""PassGuard: password strength checker and generator."""
import math, secrets, sqlite3, string
from datetime import datetime
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)
DB = "passguard.db"
COMMON = {"password", "123456", "12345678", "qwerty", "abc123", "password123",
          "111111", "admin", "welcome", "iloveyou", "letmein", "india123"}

def db():
    con = sqlite3.connect(DB)
    con.execute("CREATE TABLE IF NOT EXISTS checks(id INTEGER PRIMARY KEY, "
                "time TEXT, length INTEGER, rating TEXT, entropy REAL)")
    return con

def analyse(pw):
    sets = [(string.ascii_lowercase, "lowercase letters"), (string.ascii_uppercase, "uppercase letters"),
            (string.digits, "numbers"), (string.punctuation + " ", "symbols")]
    pool, tips = 0, []
    for chars, name in sets:
        if any(c in chars for c in pw):
            pool += len(chars)
        else:
            tips.append(f"Add {name}.")
    if any(ord(c) > 127 for c in pw):
        pool += 100
    entropy = len(pw) * math.log2(pool) if pool else 0
    low = pw.lower()
    if len(pw) < 12:
        tips.insert(0, "Use at least 12 characters.")
    weak = False
    if low in COMMON:
        tips.insert(0, "This is a very common password. Do not use it.")
        weak = True
    if any(s[i:i+3] in low for s in (string.ascii_lowercase, string.digits, "qwertyuiop", "asdfghjkl")
           for i in range(len(s) - 2)):
        tips.append("Avoid sequences such as abc, 123 or qwe.")
        entropy *= 0.75
    if any(low[i] == low[i+1] == low[i+2] for i in range(len(low) - 2)):
        tips.append("Avoid repeated characters such as aaa.")
        entropy *= 0.75
    if weak:
        entropy = min(entropy, 10)
    rating = ("Very weak" if entropy < 28 else "Weak" if entropy < 45 else
              "Moderate" if entropy < 65 else "Strong" if entropy < 90 else "Very strong")
    # Average offline attack at an assumed 10 billion guesses per second
    seconds = 2 ** max(entropy - 1, 0) / 1e10
    if weak or seconds < 1:
        crack = "less than a second"
    else:
        for limit, size, unit in ((60, 1, "seconds"), (3600, 60, "minutes"), (86400, 3600, "hours"),
                                  (31536000, 86400, "days"), (31536000000, 31536000, "years")):
            if seconds < limit:
                crack = f"about {int(seconds / size)} {unit}"
                break
        else:
            crack = "more than 1,000 years"
    return {"rating": rating, "entropy": round(entropy, 1), "crack_time": crack, "tips": tips}

def generate(length, symbols):
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append("!@#$%^&*()-_=+?")
    every = "".join(groups)
    chars = [secrets.choice(g) for g in groups]
    chars += [secrets.choice(every) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)

@app.get("/")
def home():
    return render_template("index.html")

@app.post("/api/check")
def check():
    pw = str((request.get_json(silent=True) or {}).get("password", ""))[:128]
    if not pw:
        return jsonify(error="Enter a password."), 400
    result = analyse(pw)
    con = db()
    with con:  # only statistics are saved, never the password
        con.execute("INSERT INTO checks(time,length,rating,entropy) VALUES(?,?,?,?)",
                    (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), len(pw), result["rating"], result["entropy"]))
    con.close()
    return jsonify(result)

@app.get("/api/generate")
def gen():
    length = min(max(request.args.get("length", 16, type=int), 8), 64)
    return jsonify(password=generate(length, request.args.get("symbols", "1") == "1"))

@app.get("/dashboard")
def dashboard():
    con = db()
    rows = con.execute("SELECT id,time,length,rating,entropy FROM checks ORDER BY id DESC LIMIT 20").fetchall()
    counts = con.execute("SELECT rating,COUNT(*) FROM checks GROUP BY rating").fetchall()
    con.close()
    return render_template("dashboard.html", rows=rows, counts=counts)

if __name__ == "__main__":
    app.run()
