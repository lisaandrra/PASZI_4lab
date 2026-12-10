import os
os.environ['DATABASE_URL']='sqlite://'
os.environ['ARGON2_MEMORY_COST']='1024'
os.environ['DEMO_PASSWORD']='BloomDemo!42'
import app as a
from sqlalchemy import create_engine,select
from sqlalchemy.pool import StaticPool
from sqlalchemy.orm import Session
from fastapi.testclient import TestClient
import pytest
@pytest.fixture
def client():
    a.engine=create_engine('sqlite://',connect_args={'check_same_thread':False},poolclass=StaticPool)
    a.Base.metadata.create_all(a.engine)
    with Session(a.engine) as db: a.seed(db); a.demo(db)
    return TestClient(a.app)
def reg(c,password='Strong!123'): return c.post('/api/register',json={'login':'student','password':password})
def auth(c,r): return {'Authorization':'Bearer '+c.post('/api/login',json={'login':r,'password':'BloomDemo!42'}).json()['token']}
def test_register(client):
    assert reg(client).status_code==201
    with Session(a.engine) as db: assert db.scalar(select(a.User).where(a.User.login=='student')).password_hash.startswith('$argon2id$')
def test_duplicate(client):
    reg(client); assert reg(client).status_code==409
def test_weak(client): assert reg(client,'weak').status_code==422
@pytest.mark.parametrize('role,status',[('user',403),('moderator',201),('admin',201)])
def test_create(client,role,status): assert client.post('/api/events',headers=auth(client,role),json={'title':'Test','description':'Test'}).status_code==status
def test_no_token(client): assert client.get('/api/events').status_code==401
def test_admin(client): assert client.get('/api/users',headers=auth(client,'admin')).status_code==200
def test_user_admin(client): assert client.get('/api/users',headers=auth(client,'user')).status_code==403
