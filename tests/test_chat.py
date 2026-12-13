import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from app import create_app,password_hash,verify

@pytest.fixture
def clients(tmp_path):
    app=create_app(tmp_path/'test.db')
    cs=[TestClient(app,headers={'X-RK-Client':'1'}) for _ in range(3)]
    for c,name in zip(cs,['Alice','Bob','Carol']):
        assert c.post('/api/register',json={'name':name,'password':'test-password'}).status_code==200
        assert c.post('/api/login',json={'name':name,'password':'test-password'}).status_code==200
    with cs[0]:
        yield cs
    for c in cs[1:]:c.close()

def room(a,b,kind='direct',members=None):
    r=a.post('/api/rooms',json={'kind':kind,'title':'Study team','members':members or [b.get('/api/me').json()['id']]})
    assert r.status_code==200,r.text
    return r.json()['id']
def send(a,r,body='hello'):
    return a.post(f'/api/rooms/{r}/messages',json={'body':body})

def test_password():
    h=password_hash('password');assert verify('password',h);assert not verify('wrong',h);assert h!=password_hash('password')
def test_login_and_duplicate(clients):
    a,b,c=clients;assert a.get('/api/me').json()['name']=='Alice';assert a.post('/api/register',json={'name':'alice','password':'test-password'}).status_code==409
    assert a.post('/api/login',json={'name':'Alice','password':'bad-password'}).status_code==401

def test_unauthenticated_and_csrf(clients):
    a,b,c=clients
    assert a.post('/api/rooms',headers={'X-RK-Client':'0'},json={'members':[2]}).status_code==403
    assert a.post('/api/rooms',headers={'Origin':'http://evil.example'},json={'members':[2]}).status_code==403
    assert a.post('/api/logout').status_code==200;assert a.get('/api/rooms').status_code==401

def test_direct_room_unique(clients):
    a,b,c=clients;r=room(a,b);assert room(b,a)==r;assert a.get('/api/rooms').json()[0]['title']=='Bob';assert b.get('/api/rooms').json()[0]['title']=='Alice'
def test_membership(clients):
    a,b,c=clients;r=room(a,b);assert c.get('/api/rooms').json()==[];assert c.get(f'/api/rooms/{r}/messages').status_code==404;assert send(c,r).status_code==404

def test_message_and_receipt(clients):
    a,b,c=clients;r=room(a,b);mid=send(a,r,'Hello Bob').json()['id'];assert b.get(f'/api/rooms/{r}/messages').json()[0]['body']=='Hello Bob';assert b.get('/api/rooms').json()[0]['unread']==1
    assert b.post(f'/api/rooms/{r}/read',json={'message_id':mid}).status_code==200;assert b.get('/api/rooms').json()[0]['unread']==0
    assert next(x for x in a.get('/api/rooms').json()[0]['members'] if x['name']=='Bob')['last_read']==mid

def test_group(clients):
    a,b,c=clients;r=room(a,b,'group',[2,3]);assert send(c,r,'Group hello').status_code==200;assert len(a.get('/api/rooms').json()[0]['members'])==3

def test_validation(clients):
    a,b,c=clients;r=room(a,b);assert send(a,r,'   ').status_code==400;assert send(a,r,'x'*4001).status_code==422;assert a.post('/api/rooms',json={'members':[999]}).status_code==400

def test_attachment(clients):
    a,b,c=clients;r=room(a,b);res=a.post(f'/api/rooms/{r}/attachment',files={'file':('note.txt',b'hello','text/plain')});assert res.status_code==200,res.text;mid=res.json()['id'];assert b.get(f'/api/files/{mid}').content==b'hello';assert c.get(f'/api/files/{mid}').status_code==404;assert 'attachment' in b.get(f'/api/files/{mid}').headers['content-disposition']

def test_attachment_limit(clients):
    a,b,c=clients;r=room(a,b);assert a.post(f'/api/rooms/{r}/attachment',files={'file':('large.bin',b'x'*(5*1024*1024+1))}).status_code==400

def test_read_wrong_room(clients):
    a,b,c=clients;r=room(a,b);s=room(a,c);mid=send(a,s).json()['id'];b.post(f'/api/rooms/{r}/read',json={'message_id':mid});assert b.get('/api/rooms').json()[0]['last_read']==0

def test_websocket(clients):
    a,b,c=clients
    with a.websocket_connect('/ws',headers={'Origin':'http://testserver'}) as ws:
        assert ws.receive_json()['type']=='presence';r=room(a,b);assert ws.receive_json()['type']=='rooms';assert send(a,r).status_code==200;assert ws.receive_json()=={'type':'message','room':r}

def test_websocket_auth(clients):
    a,b,c=clients
    with pytest.raises(WebSocketDisconnect):
        with a.websocket_connect('/ws',headers={'Origin':'http://evil.example'}):pass

def test_persistence(tmp_path):
    db=tmp_path/'persist.db';a=TestClient(create_app(db),headers={'X-RK-Client':'1'});a.post('/api/register',json={'name':'Test','password':'test-password'});a.close()
    b=TestClient(create_app(db),headers={'X-RK-Client':'1'});assert b.post('/api/login',json={'name':'Test','password':'test-password'}).status_code==200
