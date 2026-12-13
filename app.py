import asyncio
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit, quote

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect, UploadFile, File, Form
from fastapi.responses import FileResponse, Response, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
MAX_FILE = 5 * 1024 * 1024
SCHEMA = '''
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS rooms(id INTEGER PRIMARY KEY, title TEXT NOT NULL, kind TEXT NOT NULL, pair TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS members(room_id INTEGER REFERENCES rooms(id), user_id INTEGER REFERENCES users(id), last_read INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(room_id,user_id));
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, room_id INTEGER REFERENCES rooms(id), sender INTEGER REFERENCES users(id), body TEXT NOT NULL, created INTEGER NOT NULL, filename TEXT, attachment BLOB);
CREATE INDEX IF NOT EXISTS message_room ON messages(room_id,id);
'''

def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + ':' + hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), 600_000).hex()

def verify(password, encoded):
    return hmac.compare_digest(password_hash(password, encoded.split(':')[0]), encoded)

class Credentials(BaseModel):
    name: str = Field(min_length=2,max_length=32)
    password: str = Field(min_length=8,max_length=128)
class RoomInput(BaseModel):
    title: str = Field(default='',max_length=80)
    kind: str = 'direct'
    members: list[int] = Field(min_length=1,max_length=30)
class MessageInput(BaseModel):
    body: str = Field(min_length=1,max_length=4000)
class ReadInput(BaseModel):
    message_id: int = Field(ge=0)

def create_app(db_path=None):
    db_path = Path(db_path or os.getenv('RK_DB', ROOT/'data'/'chat.sqlite3'))
    db_path.parent.mkdir(parents=True, exist_ok=True)
    @contextmanager
    def db():
        con = sqlite3.connect(db_path, timeout=10)
        con.row_factory = sqlite3.Row
        con.execute('PRAGMA foreign_keys=ON')
        try:
            with con: yield con
        finally: con.close()
    with db() as c:
        c.execute('PRAGMA journal_mode=WAL')
        c.executescript(SCHEMA)
    app = FastAPI(title='RK Communication System')
    app.mount('/static', StaticFiles(directory=ROOT/'static'),name='static')
    peers = {}  # socket -> (user id, session token)

    def lookup(token):
        if not token: return None
        with db() as c:
            u = c.execute('SELECT users.id, users.name FROM sessions JOIN users ON users.id=sessions.user_id WHERE token=? AND expires>?',(hashlib.sha256(token.encode()).hexdigest(),int(time.time()))).fetchone()
            return dict(u) if u else None
    def user(req):
        u = lookup(req.cookies.get('rk_session'))
        if not u: raise HTTPException(401,'Please sign in.')
        return u
    def membership(c,r,u):
        if not c.execute('SELECT 1 FROM members WHERE room_id=? AND user_id=?',(r,u)).fetchone(): raise HTTPException(404,'Conversation not found.')
    async def notify(ids,event):
        for ws,(uid,token) in list(peers.items()):
            if ids is not None and uid not in ids: continue
            try:
                if not lookup(token):
                    await ws.close(code=1008); peers.pop(ws,None); continue
                await asyncio.wait_for(ws.send_json(event),timeout=2)
            except Exception: peers.pop(ws,None)
    def room_ids(c,r): return {x[0] for x in c.execute('SELECT user_id FROM members WHERE room_id=?',(r,))}
    def origin_ok(origin,host):
        if not origin: return False
        parsed=urlsplit(origin)
        return parsed.scheme in ('http','https') and parsed.netloc.lower()==host.lower()
    @app.middleware('http')
    async def guard(req, call_next):
        if req.method not in ('GET','HEAD','OPTIONS'):
            if req.headers.get('x-rk-client')!='1' or (req.headers.get('origin') and not origin_ok(req.headers['origin'],req.headers.get('host',''))):
                return JSONResponse({'detail':'Request origin rejected.'},403)
            if req.url.path.endswith('/attachment'):
                try: length=int(req.headers.get('content-length','-1'))
                except ValueError: length=-1
                if not 0 <= length <= MAX_FILE+65536: return JSONResponse({'detail':'Upload size limit exceeded.'},413)
        response=await call_next(req)
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['Cache-Control']='no-store'
        response.headers['X-Frame-Options']='DENY'
        response.headers['Content-Security-Policy']="default-src 'self'; connect-src 'self' ws: wss:; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
        return response
    @app.get('/')
    def index(): return FileResponse(ROOT/'static'/'index.html')
    @app.post('/api/register')
    def register(data:Credentials):
        name=data.name.strip()
        if len(name)<2 or not all(ch.isalnum() or ch in ' _-.' for ch in name): raise HTTPException(400,'Use a valid display name.')
        try:
            with db() as c: c.execute('INSERT INTO users(name,password) VALUES(?,?)',(name,password_hash(data.password)))
        except sqlite3.IntegrityError: raise HTTPException(409,'Name already taken.')
        return {'ok':True}
    @app.post('/api/login')
    def login(data:Credentials,response:Response):
        with db() as c:
            u=c.execute('SELECT * FROM users WHERE name=?',(data.name.strip(),)).fetchone()
            if not u or not verify(data.password,u['password']): raise HTTPException(401,'Invalid credentials.')
            token=secrets.token_urlsafe(32)
            c.execute('DELETE FROM sessions WHERE expires<=?',(int(time.time()),))
            c.execute('INSERT INTO sessions VALUES(?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),u['id'],int(time.time())+86400))
        response.set_cookie('rk_session',token,httponly=True,samesite='strict',max_age=86400,secure=os.getenv('RK_SECURE_COOKIE')=='1')
        return {'id':u['id'],'name':u['name']}
    @app.post('/api/logout')
    async def logout(req:Request,response:Response):
        token=req.cookies.get('rk_session','')
        with db() as c: c.execute('DELETE FROM sessions WHERE token=?',(hashlib.sha256(token.encode()).hexdigest(),))
        for ws,(_,t) in list(peers.items()):
            if t==token:
                peers.pop(ws,None)
                try: await ws.close(code=1008)
                except Exception: pass
        response.delete_cookie('rk_session'); await notify(None,{'type':'presence'}); return {'ok':True}
    @app.get('/api/me')
    def me(req:Request): return user(req)
    @app.get('/api/users')
    def users(req:Request):
        u=user(req)
        with db() as c: rows=c.execute('SELECT id,name FROM users WHERE id<>? ORDER BY name',(u['id'],)).fetchall()
        online={uid for uid,token in peers.values() if lookup(token)}
        return [dict(x,online=x['id'] in online) for x in rows]
    @app.get('/api/rooms')
    def rooms(req:Request):
        u=user(req)
        with db() as c:
            rows=c.execute('SELECT r.*, m.last_read FROM rooms r JOIN members m ON r.id=m.room_id WHERE m.user_id=? ORDER BY r.id DESC',(u['id'],)).fetchall()
            out=[]
            for row in rows:
                r=dict(row); rid=r['id']
                r['members']=[dict(x) for x in c.execute('SELECT u.id,u.name,m.last_read FROM users u JOIN members m ON u.id=m.user_id WHERE m.room_id=?',(rid,))]
                if r['kind']=='direct': r['title']=next(x['name'] for x in r['members'] if x['id']!=u['id'])
                r['unread']=c.execute('SELECT count(*) FROM messages WHERE room_id=? AND id>? AND sender<>?',(rid,r['last_read'],u['id'])).fetchone()[0]
                r.pop('pair',None);out.append(r)
            return out
    @app.post('/api/rooms')
    async def create_room(req:Request,data:RoomInput):
        u=user(req); ids=set(data.members)|{u['id']}; title=data.title.strip()
        if data.kind not in ('direct','group') or len(ids)<2 or (data.kind=='direct' and len(ids)!=2) or (data.kind=='group' and not title): raise HTTPException(400,'Invalid conversation settings.')
        pair=':'.join(map(str,sorted(ids))) if data.kind=='direct' else None
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            for uid in ids:
                if not c.execute('SELECT 1 FROM users WHERE id=?',(uid,)).fetchone(): raise HTTPException(400,'Unknown member.')
            existing=c.execute('SELECT id FROM rooms WHERE pair=?',(pair,)).fetchone() if pair else None
            if existing: rid=existing[0]
            else:
                rid=c.execute('INSERT INTO rooms(title,kind,pair) VALUES(?,?,?)',(title,data.kind,pair)).lastrowid
                c.executemany('INSERT INTO members(room_id,user_id) VALUES(?,?)',[(rid,uid) for uid in ids])
        await notify(ids,{'type':'rooms'}); return {'id':rid}
    @app.get('/api/rooms/{rid}/messages')
    def messages(req:Request,rid:int,before:int=0):
        u=user(req)
        with db() as c:
            membership(c,rid,u['id'])
            sql='SELECT m.id,m.sender,u.name,m.body,m.created,m.filename FROM messages m JOIN users u ON m.sender=u.id WHERE room_id=?'
            args=[rid]
            if before>0: sql+=' AND m.id<?'; args.append(before)
            rows=c.execute(sql+' ORDER BY m.id DESC LIMIT 100',args).fetchall()
            return [dict(x) for x in reversed(rows)]
    async def save_message(rid,u,body,filename=None,content=None):
        if not body.strip() and not filename: raise HTTPException(400,'Message cannot be empty.')
        with db() as c:
            membership(c,rid,u['id']); ids=room_ids(c,rid)
            mid=c.execute('INSERT INTO messages(room_id,sender,body,created,filename,attachment) VALUES(?,?,?,?,?,?)',(rid,u['id'],body.strip(),int(time.time()),filename,content)).lastrowid
        await notify(ids,{'type':'message','room':rid}); return {'id':mid}
    @app.post('/api/rooms/{rid}/messages')
    async def send(req:Request,rid:int,data:MessageInput): return await save_message(rid,user(req),data.body)
    @app.post('/api/rooms/{rid}/attachment')
    async def attachment(req:Request,rid:int,file:UploadFile=File(...),body:str=Form('')):
        u=user(req)
        with db() as c: membership(c,rid,u['id'])
        if len(body)>4000: raise HTTPException(400,'Message too long.')
        data=await file.read(MAX_FILE+1); await file.close()
        if not data or len(data)>MAX_FILE: raise HTTPException(400,'File must be between 1 byte and 5 MiB.')
        name=(file.filename or 'attachment').replace('\\','/').split('/')[-1][:150]
        name=''.join(ch for ch in name if ch.isprintable()).strip() or 'attachment'
        return await save_message(rid,u,body,name,data)
    @app.get('/api/files/{mid}')
    def download(req:Request,mid:int):
        u=user(req)
        with db() as c:
            row=c.execute('SELECT room_id,filename,attachment FROM messages WHERE id=?',(mid,)).fetchone()
            if not row or not row['filename']: raise HTTPException(404,'File not found.')
            membership(c,row['room_id'],u['id'])
            return Response(row['attachment'],media_type='application/octet-stream',headers={'Content-Disposition':"attachment; filename*=UTF-8''"+quote(row['filename'],safe='')})
    @app.post('/api/rooms/{rid}/read')
    async def read(req:Request,rid:int,data:ReadInput):
        u=user(req)
        with db() as c:
            membership(c,rid,u['id']); ids=room_ids(c,rid)
            if not c.execute('SELECT 1 FROM messages WHERE id=? AND room_id=?',(data.message_id,rid)).fetchone(): return {'ok':True}
            changed=c.execute('UPDATE members SET last_read=? WHERE room_id=? AND user_id=? AND last_read<?',(data.message_id,rid,u['id'],data.message_id)).rowcount
        if changed: await notify(ids,{'type':'read','room':rid})
        return {'ok':True}
    @app.websocket('/ws')
    async def websocket(ws:WebSocket):
        token=ws.cookies.get('rk_session'); u=lookup(token)
        if not u or not origin_ok(ws.headers.get('origin'),ws.headers.get('host','')): await ws.close(code=1008);return
        await ws.accept(); peers[ws]=(u['id'],token); await notify(None,{'type':'presence'})
        try:
            while True:
                event=await ws.receive_json()
                if not lookup(token): await ws.close(code=1008);break
                if not isinstance(event,dict) or event.get('type')!='typing' or type(event.get('room')) is not int: continue
                rid=event['room']
                with db() as c:
                    ids=room_ids(c,rid)
                if u['id'] in ids: await notify(ids-{u['id']},{'type':'typing','room':rid,'name':u['name']})
        except (WebSocketDisconnect, ValueError): pass
        finally: peers.pop(ws,None); await notify(None,{'type':'presence'})
    return app

app=create_app()
if __name__=='__main__':
    import uvicorn
    uvicorn.run(app,host=os.getenv('RK_HOST','127.0.0.1'),port=int(os.getenv('RK_PORT','5020')),ws_max_size=16384)
