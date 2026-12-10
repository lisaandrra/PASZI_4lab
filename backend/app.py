import os,re,json,logging
from datetime import datetime,timezone,timedelta
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import FastAPI,Depends,HTTPException
from fastapi.security import HTTPBearer
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel,field_validator
from sqlalchemy import create_engine,Column,Integer,String,DateTime,ForeignKey,Table,select
from sqlalchemy.orm import declarative_base,Session
from sqlalchemy.exc import IntegrityError
Base=declarative_base()
engine=create_engine(os.getenv('DATABASE_URL','sqlite:///local.db'))
secret=os.getenv('SECRET_KEY','local-test-only-not-for-deployment')
if os.getenv('HASH_SCHEME','argon2id')!='argon2id': raise ValueError('Only argon2id supported')
ph=PasswordHasher(time_cost=int(os.getenv('ARGON2_TIME_COST','3')),memory_cost=int(os.getenv('ARGON2_MEMORY_COST','65536')),parallelism=int(os.getenv('ARGON2_PARALLELISM','2')))
logging.basicConfig(level=logging.INFO,format='%(message)s'); log=logging.getLogger('bloom')
def audit(event,error=False):
    log.log(logging.ERROR if error else logging.INFO,json.dumps({'level':'ERROR' if error else 'INFO','event':event}))
class User(Base):
    __tablename__='users'
    id=Column(Integer,primary_key=True); login=Column(String(32),unique=True,nullable=False); password_hash=Column(String,nullable=False); created_at=Column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc),nullable=False)
class Role(Base):
    __tablename__='roles'; name=Column(String,primary_key=True)
class Permission(Base):
    __tablename__='permissions'; name=Column(String,primary_key=True)
ur=Table('user_roles',Base.metadata,Column('user_id',ForeignKey('users.id'),primary_key=True),Column('role',ForeignKey('roles.name'),primary_key=True))
rp=Table('role_permissions',Base.metadata,Column('role',ForeignKey('roles.name'),primary_key=True),Column('permission',ForeignKey('permissions.name'),primary_key=True))
class Event(Base):
    __tablename__='events'; id=Column(Integer,primary_key=True); title=Column(String(500),nullable=False); description=Column(String(500),nullable=False)
rights={'user':['read'],'moderator':['read','create','edit'],'admin':['read','create','edit','delete','manage']}
def seed(db):
    if db.get(Role,'user'): return
    db.add_all([Role(name=r) for r in rights]+[Permission(name=p) for p in rights['admin']]); db.flush()
    db.execute(rp.insert(),[{'role':r,'permission':p} for r,ps in rights.items() for p in ps]); db.add_all([Event(title='Вечер настольных игр',description='Студенческий клуб • пятница'),Event(title='Мастерская дизайна',description='Открытая встреча • суббота')]); db.commit()
def demo(db):
    for r in rights:
        password=os.getenv('DEMO_PASSWORD')
        if password and not db.scalar(select(User).where(User.login==r)):
            u=User(login=r,password_hash=ph.hash(password)); db.add(u); db.flush(); db.execute(ur.insert().values(user_id=u.id,role=r))
    db.commit()
def session():
    with Session(engine) as db: yield db
class Credentials(BaseModel):
    login:str; password:str
class Registration(Credentials):
    @field_validator('login')
    @classmethod
    def login_ok(cls,v):
        if not re.fullmatch(r'[A-Za-z0-9._-]{3,32}',v): raise ValueError('Логин: 3–32 допустимых символа')
        return v
    @field_validator('password')
    @classmethod
    def password_ok(cls,v):
        if not 8<=len(v)<=256 or not all(re.search(p,v) for p in [r'[A-Z]',r'[a-z]',r'[0-9]',r'[^\w\s]']): raise ValueError('Пароль: 8–256 символов, A–Z, a–z, цифра и спецсимвол')
        return v
class EventData(BaseModel):
    title:str; description:str
    @field_validator('title','description')
    @classmethod
    def nonempty(cls,v):
        if not v.strip() or len(v)>500: raise ValueError('Введите текст до 500 символов')
        return v
class RoleData(BaseModel): role:str
app=FastAPI(title='BloomSpace')
@app.exception_handler(RequestValidationError)
async def invalid(request,exc):
    audit('validation_error',True); return JSONResponse(status_code=422,content={'detail':'; '.join(e['msg'] for e in exc.errors()) if all(e['type']=='value_error' for e in exc.errors()) else 'Некорректные данные'})
@app.post('/api/register',status_code=201)
def register(data:Registration,db:Session=Depends(session)):
    u=User(login=data.login,password_hash=ph.hash(data.password)); db.add(u)
    try:
        db.flush(); db.execute(ur.insert().values(user_id=u.id,role='user')); db.commit()
    except IntegrityError:
        db.rollback(); audit('duplicate_login',True); raise HTTPException(409,'Логин уже занят')
    audit('registration_success'); return {'message':'Пользователь создан'}
@app.post('/api/login')
def login(data:Credentials,db:Session=Depends(session)):
    u=db.scalar(select(User).where(User.login==data.login))
    try:
        if not u or not ph.verify(u.password_hash,data.password): raise VerificationError()
    except VerificationError: raise HTTPException(401,'Неверный логин или пароль')
    return {'token':jwt.encode({'sub':str(u.id),'exp':datetime.now(timezone.utc)+timedelta(hours=1)},secret,algorithm='HS256')}
bearer=HTTPBearer(auto_error=False)
def current(auth=Depends(bearer),db:Session=Depends(session)):
    try: u=db.get(User,int(jwt.decode(auth.credentials,secret,algorithms=['HS256'],options={'require':['exp','sub']})['sub']))
    except (AttributeError,ValueError,jwt.PyJWTError): raise HTTPException(401,'Войдите в систему')
    if not u: raise HTTPException(401,'Войдите в систему')
    return u
def roles(db,u): return list(db.scalars(select(ur.c.role).where(ur.c.user_id==u.id)))
def permissions(db,u): return set(db.scalars(select(rp.c.permission).where(rp.c.role.in_(roles(db,u)))))
def require(p):
    def check(u=Depends(current),db=Depends(session)):
        if p not in permissions(db,u): audit('access_denied',True); raise HTTPException(403,'Недостаточно прав: '+p)
        return u
    return check
@app.get('/api/me')
def me(u=Depends(current),db=Depends(session)): return {'login':u.login,'roles':roles(db,u),'permissions':sorted(permissions(db,u))}
@app.get('/api/events')
def events(u=Depends(require('read')),db=Depends(session)): return [{'id':e.id,'title':e.title,'description':e.description} for e in db.scalars(select(Event))]
@app.post('/api/events',status_code=201)
def create(data:EventData,u=Depends(require('create')),db=Depends(session)):
    e=Event(**data.model_dump()); db.add(e); db.commit(); return {'id':e.id}
def get_event(db,i):
    e=db.get(Event,i)
    if not e: raise HTTPException(404,'Мероприятие не найдено')
    return e
@app.put('/api/events/{i}')
def edit(i:int,data:EventData,u=Depends(require('edit')),db=Depends(session)):
    e=get_event(db,i); e.title=data.title; e.description=data.description; db.commit(); return {'message':'Обновлено'}
@app.delete('/api/events/{i}')
def delete(i:int,u=Depends(require('delete')),db=Depends(session)):
    db.delete(get_event(db,i)); db.commit(); return {'message':'Удалено'}
@app.get('/api/users')
def users(u=Depends(require('manage')),db=Depends(session)): return [{'id':x.id,'login':x.login,'roles':roles(db,x)} for x in db.scalars(select(User))]
@app.put('/api/users/{i}/role')
def assign(i:int,data:RoleData,u=Depends(require('manage')),db=Depends(session)):
    if not db.get(User,i) or data.role not in rights: raise HTTPException(404,'Пользователь или роль не найдены')
    if i==u.id: raise HTTPException(409,'Нельзя менять собственную роль')
    db.execute(ur.delete().where(ur.c.user_id==i)); db.execute(ur.insert().values(user_id=i,role=data.role)); db.commit(); return {'message':'Роль изменена'}
@app.get('/api/check/{p}')
def check(p:str,u=Depends(current),db=Depends(session)):
    if p not in permissions(db,u): raise HTTPException(403,'Недостаточно прав')
    return {'message':'Доступ разрешён'}
