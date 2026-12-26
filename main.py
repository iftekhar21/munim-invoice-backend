# Munim backend - single file, deploy free on Render (no domain needed)
import os, secrets, hashlib, time, json, sqlite3, jwt, httpx
from fastapi import FastAPI, HTTPException, Header, UploadFile, Depends
from fastapi.middleware.cors import CORSMiddleware
app=FastAPI(title="Munim API")
app.add_middleware(CORSMiddleware,allow_origins=["*"],allow_methods=["*"],allow_headers=["*"])
DB=os.getenv("DB_PATH","munim.db")
def db():
    c=sqlite3.connect(DB);c.row_factory=sqlite3.Row;return c
def init():
    c=db();c.execute("""CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY,vendor TEXT,invoice_no TEXT,
     channel TEXT,status TEXT,total TEXT,exceptions TEXT,gstin TEXT,po_number TEXT)""")
    if c.execute("SELECT COUNT(*) FROM invoices").fetchone()[0]==0:
        c.executemany("INSERT INTO invoices VALUES(?,?,?,?,?,?,?,?,?)",[
         (1,'Sharma Steel Traders','INV-2041','WhatsApp','exception','118000','["DUPLICATE"]','29ABCDE1234F1Z5','PO-1001'),
         (2,'Patel Packaging','PP-881','Email','exception','63720','["PRICE_VARIANCE"]','29ABCDE1234F1Z5','PO-1002'),
         (3,'Kumar Electricals','KE-119','Upload','approved','47200','[]','29ABCDE1234F1Z5','PO-1003'),
         (4,'Sharma Steel Traders','INV-2036','Email','posted','88500','[]','29ABCDE1234F1Z5','PO-1001')])
    c.commit();c.close()
init()
_store={}
def _h(s):return hashlib.sha256(s.encode()).hexdigest()
def _phone(p):
    p=''.join(ch for ch in str(p) if ch.isdigit())
    if len(p)==10:p='91'+p
    if len(p)!=12:raise HTTPException(400,"Valid Indian mobile number required")
    return p
@app.get("/health")
def health():return {"ok":True,"service":"munim-api"}
@app.post("/auth/otp/send")
async def send_otp(body:dict):
    phone=_phone(body.get("phone",""));now=time.time();rec=_store.get(phone,{})
    if rec.get("sent_at",0)>now-30:raise HTTPException(429,"Wait 30 seconds")
    code="123456" if os.getenv("OTP_DEV_MODE")=="true" else f"{secrets.randbelow(1000000):06d}"
    _store[phone]={"hash":_h(code+phone),"exp":now+300,"attempts":0,"sent_at":now}
    if os.getenv("OTP_DEV_MODE")!="true":
        async with httpx.AsyncClient(timeout=15) as c:
            r=await c.post("https://control.msg91.com/api/v5/otp",
             params={"template_id":os.environ["MSG91_TEMPLATE_ID"],"mobile":phone,"otp":code},
             headers={"authkey":os.environ["MSG91_AUTH_KEY"]})
            if r.status_code>=400:raise HTTPException(502,"OTP send failed")
    return {"sent":True}
def _tokens(phone):
    now=int(time.time())
    access=jwt.encode({"sub":phone,"role":"owner","type":"access","exp":now+900},os.environ["JWT_SECRET"],algorithm="HS256")
    refresh=secrets.token_urlsafe(48);_store["rt:"+_h(refresh)]={"phone":phone,"exp":now+30*86400}
    return {"access_token":access,"refresh_token":refresh,"role":"owner","expires_in":900}
@app.post("/auth/otp/verify")
def verify(body:dict):
    phone=_phone(body.get("phone",""));rec=_store.get(phone)
    if not rec or rec["exp"]<time.time():raise HTTPException(401,"OTP expired")
    if rec["attempts"]>=5:raise HTTPException(429,"Too many attempts")
    rec["attempts"]+=1
    if not secrets.compare_digest(rec["hash"],_h(str(body.get("otp",""))+phone)):raise HTTPException(401,"Wrong OTP")
    del _store[phone];return _tokens(phone)

@app.post("/auth/google")
async def google_login(body:dict):
    # Verify Google ID token with Google directly (free, no Firebase needed)
    async with httpx.AsyncClient(timeout=15) as c:
        r=await c.get("https://oauth2.googleapis.com/tokeninfo",params={"id_token":body.get("id_token","")})
    if r.status_code!=200:raise HTTPException(401,"Invalid Google login")
    info=r.json()
    if os.getenv("GOOGLE_CLIENT_ID") and info.get("aud")!=os.getenv("GOOGLE_CLIENT_ID"):
        raise HTTPException(401,"Token not for this app")
    if info.get("email_verified") not in ("true",True):raise HTTPException(401,"Email not verified")
    return _tokens(info["email"])
@app.post("/auth/email/send")
async def email_send(body:dict):
    email=str(body.get("email","")).strip().lower()
    if "@" not in email:raise HTTPException(400,"Valid email required")
    now=time.time();rec=_store.get(email,{})
    if rec.get("sent_at",0)>now-30:raise HTTPException(429,"Wait 30 seconds")
    code="123456" if os.getenv("OTP_DEV_MODE")=="true" else f"{secrets.randbelow(1000000):06d}"
    _store[email]={"hash":_h(code+email),"exp":now+600,"attempts":0,"sent_at":now}
    if os.getenv("RESEND_API_KEY"):
        async with httpx.AsyncClient(timeout=15) as c:
            r=await c.post("https://api.resend.com/emails",
             headers={"Authorization":f"Bearer {os.environ['RESEND_API_KEY']}"},
             json={"from":os.getenv("EMAIL_FROM","Munim <onboarding@resend.dev>"),"to":[email],
                   "subject":"Your Munim login code","text":f"Your Munim code is {code}. Valid 10 minutes."})
            if r.status_code>=400:raise HTTPException(502,"Email send failed")
    return {"sent":True}
@app.post("/auth/email/verify")
def email_verify(body:dict):
    email=str(body.get("email","")).strip().lower();rec=_store.get(email)
    if not rec or rec["exp"]<time.time():raise HTTPException(401,"Code expired")
    if rec["attempts"]>=5:raise HTTPException(429,"Too many attempts")
    rec["attempts"]+=1
    if not secrets.compare_digest(rec["hash"],_h(str(body.get("otp",""))+email)):raise HTTPException(401,"Wrong code")
    del _store[email];return _tokens(email)
@app.post("/auth/refresh")
def refresh(body:dict):
    rec=_store.pop("rt:"+_h(body.get("refresh_token","")),None)
    if not rec or rec["exp"]<time.time():raise HTTPException(401,"Session expired")
    return _tokens(rec["phone"])
@app.post("/auth/logout")
def logout(body:dict):_store.pop("rt:"+_h(body.get("refresh_token","")),None);return {"ok":True}
def user(authorization:str=Header(default="")):
    try:
        u=jwt.decode(authorization.removeprefix("Bearer "),os.environ["JWT_SECRET"],algorithms=["HS256"])
        assert u["type"]=="access";return u
    except Exception:raise HTTPException(401,"Login required")
def row(r):
    d=dict(r);d["exceptions"]=json.loads(d["exceptions"] or "[]");return d
@app.get("/invoices")
def invoices(u=Depends(user)):
    c=db();rows=[row(r) for r in c.execute("SELECT * FROM invoices ORDER BY id DESC")];c.close();return rows
@app.get("/invoices/{iid}")
def invoice(iid:int,u=Depends(user)):
    c=db();r=c.execute("SELECT * FROM invoices WHERE id=?",(iid,)).fetchone();c.close()
    if not r:raise HTTPException(404,"Not found")
    d=row(r);d["line_items"]=[{"description":"Steel Rod 12mm","qty":100,"rate":1000}]
    d["journal"]=[{"account":"Purchases","debit":"100000","credit":"0"},{"account":"Input CGST","debit":"9000","credit":"0"},
     {"account":"Input SGST","debit":"9000","credit":"0"},{"account":"TDS Payable","debit":"0","credit":"2000"},
     {"account":"Vendor Payable","debit":"0","credit":"116000"}];return d
@app.post("/invoices/{iid}/approve")
def approve(iid:int,u=Depends(user)):
    c=db();c.execute("UPDATE invoices SET status='posted' WHERE id=?",(iid,));c.commit();c.close();return {"ok":True}
@app.post("/invoices/{iid}/reject")
def reject(iid:int,u=Depends(user)):
    c=db();c.execute("UPDATE invoices SET status='rejected' WHERE id=?",(iid,));c.commit();c.close();return {"ok":True}
@app.post("/invoices/upload")
async def upload(file:UploadFile,u=Depends(user)):
    data=await file.read()
    c=db();cur=c.execute("INSERT INTO invoices(vendor,invoice_no,channel,status,total,exceptions) VALUES(?,?,?,?,?,?)",
     ("Processing...",file.filename,"Upload","exception","0",'["OCR_PENDING"]'));c.commit();iid=cur.lastrowid;c.close()
    return {"id":iid,"bytes":len(data),"status":"received"}
