from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError
from pydantic import BaseModel
import sqlite3, datetime

app = FastAPI()

SECRET = "secret_key_123"
oauth2 = OAuth2PasswordBearer(tokenUrl="login")

# -------- DB --------
db = sqlite3.connect("database.db", check_same_thread=False)
cur = db.cursor()

cur.execute("""CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    role TEXT
)""")

cur.execute("""CREATE TABLE IF NOT EXISTS courses(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    created_by TEXT
)""")

db.commit()

# -------- MODELS --------
class UserIn(BaseModel):
    username: str
    password: str
    role: str

class LoginIn(BaseModel):
    username: str
    password: str

class CourseIn(BaseModel):
    name: str

# -------- JWT --------
def create_token(user):
    return jwt.encode({
        "username": user[1],
        "role": user[3],
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
    }, SECRET, algorithm="HS256")

def get_user(token: str = Depends(oauth2)):
    try:
        return jwt.decode(token, SECRET, algorithms=["HS256"])
    except JWTError:
        raise HTTPException(401, "Invalid token")

def require_role(role: str):
    def check(user=Depends(get_user)):
        if user["role"] != role:
            raise HTTPException(403, "Access denied")
        return user
    return check

# -------- APIs --------

@app.post("/register")
def register(user: UserIn):
    try:
        cur.execute(
            "INSERT INTO users(username,password,role) VALUES(?,?,?)",
            (user.username, user.password, user.role)
        )
        db.commit()
        return {"msg": "registered"}
    except:
        raise HTTPException(400, "user exists")

@app.post("/login")
def login(user: LoginIn):
    cur.execute(
        "SELECT * FROM users WHERE username=? AND password=?",
        (user.username, user.password)
    )
    u = cur.fetchone()

    if not u:
        raise HTTPException(401, "wrong credentials")

    return {"token": create_token(u)}

@app.post("/course")
def create_course(course: CourseIn, user=Depends(require_role("teacher"))):
    cur.execute(
        "INSERT INTO courses(name,created_by) VALUES(?,?)",
        (course.name, user["username"])
    )
    db.commit()
    return {"msg": "course created"}

@app.get("/course")
def get_course(name: str, user=Depends(require_role("student"))):
    cur.execute("SELECT * FROM courses WHERE name=?", (name,))
    data = cur.fetchone()

    if not data:
        raise HTTPException(404, "not found")

    return {"course": data}