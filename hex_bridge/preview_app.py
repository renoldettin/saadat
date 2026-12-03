"""Offline-testable preview only; NOT a production or deployable panel."""
import os, secrets, threading, time, math, re, io, json, shutil, socket
import qrcode
import qrcode.image.svg
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, abort, redirect, render_template, request, session, url_for, jsonify, Response
from pasarguard_client import PasarGuardClient, BackendError

ROOT=Path(__file__).resolve().parent.parent
GB=1024**3

def create_app(client=None, testing=False, owner_client=None):
    secret=os.getenv('HEX_SECRET_KEY','')
    if not secret:
        directory=Path(os.getenv('JINX_DATA','/var/lib/pasarguard')); directory.mkdir(parents=True,exist_ok=True)
        keyfile=directory/'hex-session-key'
        try:
            fd=os.open(str(keyfile),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f:f.write(secrets.token_hex(32))
        except FileExistsError:pass
        secret=keyfile.read_text().strip()
    if len(secret)<32: raise RuntimeError('HEX_SECRET_KEY must contain at least 32 characters')
    app=Flask(__name__,template_folder=str(ROOT/'hex_ui/templates'), static_folder=str(ROOT/'hex_ui/static'), static_url_path='/hex-static')
    app.secret_key=secret
    app.config.update(TESTING=testing,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',SESSION_COOKIE_SECURE=not testing,MAX_CONTENT_LENGTH=16384)
    backend=client or PasarGuardClient(); owner_backend=owner_client or PasarGuardClient("http://127.0.0.1:8100"); tokens={}; lock=threading.Lock()
    def current():
        sid=session.get('sid')
        with lock:
            item=tokens.get(sid)
            if not item:return None
            if item[1]<time.monotonic():tokens.pop(sid,None);return None
            return item[0]
    def fetch_users():
        token=current()
        if not token:return None
        result=[]
        for offset in range(0,10000,200):
            page=backend.list_users(token,limit=200,offset=offset)
            result.extend(page)
            if len(page)<200:return result
        raise BackendError('User list exceeds safe limit')
    @app.after_request
    def headers(resp):
        resp.headers['Cache-Control']='no-store';resp.headers['X-Content-Type-Options']='nosniff';resp.headers['X-Frame-Options']='DENY';return resp
    @app.route('/')
    def home(): return redirect('/dash/login')
    @app.route('/dash/login',methods=['GET','POST'])
    def login():
        error=None
        if request.method=='POST':
            if not secrets.compare_digest(session.get('csrf',''),request.form.get('csrf','')) or not session.get('csrf'):abort(403)
            try:
                token=backend.authenticate(request.form.get('username',''),request.form.get('password',''))
                sid=secrets.token_urlsafe(32);session.clear()
                with lock:
                    now=time.monotonic()
                    for k, v in list(tokens.items()):
                        if v[1]<now:tokens.pop(k,None)
                    tokens[sid]=(token,now+1800)
                session['sid']=sid
                session['username']=request.form.get('username','').strip()
                session['csrf_api']=secrets.token_urlsafe(32)
                return redirect('/dash/dashboard')
            except BackendError:error='ورود ناموفق بود یا اتصال به هسته برقرار نشد.'
        session['csrf']=secrets.token_urlsafe(32)
        # The shared login template includes a preview-only anti-CSRF hidden field.
        return render_template('login.html',skin_css='glass-soft.css',error=error,endpoint_host=request.host.split(':')[0],endpoint_port=443,endpoint_tls=True,csrf=session['csrf'])
    @app.route('/dash/logout')
    def logout():
        with lock:tokens.pop(session.get('sid'),None)
        session.clear();return redirect('/dash/login')
    def online_age(user, now=None):
        raw=user.get('online_at')
        if not raw:return None
        try:
            if isinstance(raw,(int,float)): stamp=datetime.fromtimestamp(raw,timezone.utc)
            else:
                stamp=datetime.fromisoformat(str(raw).replace('Z','+00:00'))
                if stamp.tzinfo is None:stamp=stamp.replace(tzinfo=timezone.utc)
            age=((now or datetime.now(timezone.utc))-stamp).total_seconds()
            if -5<=age<=120:return max(0,int(age))
        except (ValueError,TypeError,OverflowError,OSError):pass
        return None
    @app.route('/dash/dashboard')
    def dashboard():
        if not current():return redirect('/dash/login')
        try:users=fetch_users()
        except BackendError:return 'خطا در دریافت کاربران از هسته',502
        usage=[]
        for u in users:
            try: used=max(0,int(u.get('used_traffic') or 0))/GB; quota=max(0,int(u.get('data_limit') or 0))/GB
            except (TypeError,ValueError):used=quota=0
            usage.append({'name':str(u.get('username') or '—'), 'used_gb':round(used,2),'quota_gb':round(quota,2),'pct':min(100,round(used/quota*100)) if quota else 0,'status':str(u.get('status') or '')})
        total=round(sum(x['quota_gb'] for x in usage),2); used=round(sum(x['used_gb'] for x in usage),2); n=len(usage)
        bands={k:{'n':sum(1 for x in usage if lo<=x['pct']<=hi),'pct':round(100*sum(1 for x in usage if lo<=x['pct']<=hi)/n) if n else 0} for k,lo,hi in [('high',90,100),('mid',70,89),('low',0,69)]}
        return render_template('dashboard.html',P='/dash',skin_css='glass-soft.css',total_users=n,active_users=sum(online_age(u) is not None for u in users),total_gb=total,total_used=used,remaining_gb=round(max(0,total-used),2),used_pct=min(100,round(used/total*100)) if total else 0,bands=bands,top_users=sorted(usage,key=lambda x:x['used_gb'],reverse=True)[:5],avg_used=round(used/n,2) if n else 0,more_users=max(0,n-5))
    def map_user(u):
        used=max(0,int(u.get('used_traffic') or 0))/GB; quota=max(0,int(u.get('data_limit') or 0))/GB
        expire=u.get('expire'); days=0
        try:
            if isinstance(expire,(int,float)): ex=datetime.fromtimestamp(expire,timezone.utc)
            elif expire: ex=datetime.fromisoformat(str(expire).replace('Z','+00:00')); ex=ex.replace(tzinfo=ex.tzinfo or timezone.utc)
            else: ex=None
            if ex: days=max(0,math.ceil((ex-datetime.now(timezone.utc)).total_seconds()/86400))
        except (ValueError,TypeError,OverflowError): pass
        st=str(u.get('status') or '')
        return {'id':int(u['id']),'name':str(u.get('username') or ''),'created_date':str(u.get('created_at') or '')[:10],
                'used_gb':round(used,2),'quota_gb':round(quota,2),'percent':min(100,round(used/quota*100)) if quota else 0,
                'days_left':days,'expire_days':days,'is_expired':st=='expired','enabled':1 if st=='active' else 0,
                'is_online':online_age(u) is not None,'raw_status':st}
    @app.route('/dash/users')
    def users():
        if not current():return redirect('/dash/login')
        try:items=[map_user(x) for x in fetch_users()]
        except (BackendError,ValueError,TypeError,KeyError):return 'خطا در دریافت کاربران',502
        return render_template('users.html',P='/dash',skin_css='glass-soft.css',sub_prefix='/dash/qr',users=items,
          total_users=len(items),active_users=sum(x['raw_status']=='active' for x in items),disabled_users=sum(x['raw_status']=='disabled' for x in items),
          total_used=round(sum(x['used_gb'] for x in items),2),online_users=sum(x['is_online'] for x in items),csrf_api=session.get('csrf_api',''))
    def valid_csrf():
        return bool(current() and session.get('csrf_api') and secrets.compare_digest(session['csrf_api'],request.headers.get('X-Hex-CSRF','')))
    def reply_error(msg,code=400): return jsonify(status='error',message=msg),code
    def groups(token):
        result=backend.request('GET','/api/groups',token)
        arr=result.get('groups',[]) if isinstance(result,dict) else result
        ids=[int(x['id']) for x in arr if any(k in str(x.get('name','')).lower() for k in ('jinx royal','jinx prime'))]
        if not ids:raise BackendError('Jinx groups not ready')
        return ids
    def amounts(data, edit=False):
        q=float(data.get('quota_gb' if edit else 'quota',0));days=int(data.get('expire_days' if edit else 'days',0))
        if not math.isfinite(q) or q<=0 or q>1_000_000 or days<=0 or days>36500:raise ValueError('invalid limits')
        return {'data_limit':int(q*GB),'expire':int(time.time()+days*86400)}
    @app.route('/dash/api/add_user',methods=['POST'])
    def add_user():
        if not valid_csrf():return reply_error('unauthorized',403)
        data=request.get_json(silent=True) or {}; name=str(data.get('name','')).strip()
        if not re.fullmatch('[A-Za-z0-9_]{3,32}',name):return reply_error('نام باید ۳ تا ۳۲ حرف انگلیسی، عدد یا _ باشد')
        try:
            payload=amounts(data);payload.update(username=name,status='active',group_ids=groups(current()))
            backend.request('POST','/api/user',current(),payload);return jsonify(status='success')
        except (BackendError,ValueError,TypeError,KeyError):return reply_error('ساخت کاربر ناموفق بود؛ وضعیت هسته و گروه‌ها را بررسی کن.',502)
    @app.route('/dash/api/edit_user/<int:uid>',methods=['POST'])
    def edit_user(uid):
        if not valid_csrf():return reply_error('unauthorized',403)
        try:backend.request('PUT',f'/api/user/by-id/{uid}',current(),amounts(request.get_json(silent=True) or {},True));return jsonify(status='success')
        except (BackendError,ValueError,TypeError):return reply_error('ویرایش ناموفق بود.',502)
    @app.route('/dash/api/delete_user/<int:uid>',methods=['POST'])
    def delete_user(uid):
        if not valid_csrf():return reply_error('unauthorized',403)
        try:backend.request('DELETE',f'/api/user/by-id/{uid}',current());return jsonify(status='success')
        except BackendError:return reply_error('حذف ناموفق بود.',502)
    @app.route('/dash/api/reset_user/<int:uid>',methods=['POST'])
    def reset_user(uid):
        if not valid_csrf():return reply_error('unauthorized',403)
        try:backend.request('POST',f'/api/user/by-id/{uid}/reset',current());return jsonify(status='success')
        except BackendError:return reply_error('بازنشانی ناموفق بود.',502)
    @app.route('/dash/api/toggle_user/<int:uid>',methods=['POST'])
    def toggle_user(uid):
        if not valid_csrf():return reply_error('unauthorized',403)
        try:
            u=backend.request('GET',f'/api/user/by-id/{uid}',current())
            backend.request('PUT',f'/api/user/by-id/{uid}/disabled',current(),{'disabled':str(u.get('status'))!='disabled'})
            return jsonify(status='success')
        except BackendError:return reply_error('تغییر وضعیت ناموفق بود.',502)
    @app.route('/dash/api/user_config/<int:uid>')
    def user_config(uid):
        if not current():return reply_error('unauthorized',401)
        try:
            u=backend.request('GET',f'/api/user/by-id/{uid}',current())
            links=backend.user_links(uid,current())
            conf=[{'title':'Hex '+str(i+1),'desc':str(link).split(':',1)[0].upper(),'config':str(link)} for i,link in enumerate(links) if isinstance(link,str) and link.startswith(('vless://','vmess://','trojan://'))]
            if not conf:
                return reply_error('کانفیگی برای این کاربر یافت نشد؛ وضعیت کاربر و گروه‌های Jinx را بررسی کن.',409)
            sub=u.get('subscription_url','') or ''
            if sub.startswith('/') and not sub.startswith('//'):
                sub='https://'+request.host+sub
            elif not sub.startswith(('https://','http://')):
                sub=''
            return jsonify(status='success',configs=conf,sub=sub,user={'name':u.get('username',''),'uuid':str(uid)})
        except BackendError as exc:
            # Only display a safe HTTP status, never tokens, URLs, or config contents.
            match=re.fullmatch(r'PasarGuard HTTP error (\d{3})',str(exc))
            if match:
                app.logger.warning('config API request failed: HTTP %s', match.group(1))
                return reply_error('دریافت کانفیگ از هسته ناموفق بود (HTTP %s).' % match.group(1),502)
            app.logger.warning('config API unavailable or returned unexpected response')
            return reply_error('ارتباط با هسته یا دریافت کانفیگ ناموفق بود.',502)
    @app.route('/dash/qr/<int:uid>/qr/<int:index>.svg')
    def config_qr(uid,index):
        token=current()
        if not token: return 'unauthorized',401
        try:
            links=[x for x in backend.user_links(uid,token) if isinstance(x,str) and x.startswith(('vless://','vmess://','trojan://'))]
            if index<1 or index>len(links):return 'not found',404
            if len(links[index-1].encode('utf-8'))>2000:return 'too long',413
            svg=qrcode.make(links[index-1], image_factory=qrcode.image.svg.SvgPathImage, border=4)
            stream=io.BytesIO();svg.save(stream)
            response=Response(stream.getvalue(),content_type='image/svg+xml; charset=utf-8')
            response.headers['Content-Security-Policy']="default-src 'none'; sandbox"
            return response
        except (BackendError,ValueError,OverflowError):return 'QR unavailable',502

    @app.route('/dash/api/diag')
    def diagnostics():
        if not current():return reply_error('unauthorized',401)
        result={}
        for name,port in [('panel',8000),('node',62050),('gateway',8098),('nginx',int(os.environ.get('PORT','8080')) if os.environ.get('PORT','8080').isdigit() else 8080)]:
            try:
                with socket.create_connection(('127.0.0.1',port),timeout=1):result[name]={'port':port,'listening':True}
            except OSError:result[name]={'port':port,'listening':False}
        return jsonify(status='ok',services=result,note='Local port checks only; does not verify configuration or client connectivity.')

    @app.route('/dash/api/backup/users')
    def backup_users():
        if not current():return reply_error('unauthorized',401)
        try:
            items=fetch_users()
            payload={'format':'hex-pasarguard-users-inspection-v1','note':'Sensitive user records. Export is not a complete backup; restore is not implemented.','exported_at':datetime.now(timezone.utc).isoformat(),'users':items}
            response=Response(json.dumps(payload,ensure_ascii=False,indent=2),content_type='application/json; charset=utf-8')
            response.headers['Content-Disposition']='attachment; filename="hex-user-export.json"'
            return response
        except (BackendError,TypeError,ValueError):return reply_error('دریافت اطلاعات کاربران ناموفق بود.',502)

    @app.route('/dash/api/restore/users',methods=['POST'])
    def restore_users():
        if not valid_csrf():return reply_error('unauthorized',403)
        return reply_error('بازیابی کاربران هنوز پشتیبانی نمی‌شود؛ از نسخه پشتیبان کامل سرویس استفاده کن.',501)

    @app.route('/dash/api/online_users')
    def online():
        if not current():return reply_error('unauthorized',401)
        try:
            now=datetime.now(timezone.utc); active=[]
            for user in fetch_users():
                age=online_age(user,now)
                if age is None:continue
                row=map_user(user)
                active.append({'name':row['name'],'used_gb':row['used_gb'],'quota_gb':row['quota_gb'],'seconds_ago':age})
            return jsonify(status='success',count=len(active),users=active,window_seconds=120)
        except (BackendError,ValueError,TypeError,KeyError,OverflowError):return reply_error('دریافت آمار آنلاین ناموفق بود.',502)

    @app.route('/dash/api/system')
    def system_stats():
        if not current():return reply_error('unauthorized',401)
        try:
            data=backend.request('GET','/api/system',current())
            def number(key):
                value=data.get(key)
                if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(value) or value<0:raise ValueError(key)
                return value
            cpu=number('cpu_usage');cores=int(number('cpu_cores'))
            mu=number('mem_used');mt=number('mem_total');du=number('disk_used');dt=number('disk_total');up=int(number('uptime_seconds'))
            if mt<=0 or dt<=0 or cores<=0:raise ValueError('bad system data')
            try:load=list(os.getloadavg())
            except (OSError,AttributeError):load=[0.0,0.0,0.0]
            return jsonify(status='success',cpu={'percent':round(cpu,1),'cores':cores,'load':load},
                ram={'percent':round(mu*100/mt,1),'used_gb':round(mu/GB,2),'total_gb':round(mt/GB,2)},
                disk={'percent':round(du*100/dt,1),'used_gb':round(du/GB,2),'total_gb':round(dt/GB,2)},uptime=up,host='PasarGuard')
        except (BackendError,ValueError,TypeError,AttributeError,OverflowError):return reply_error('دریافت منابع از هسته ناموفق بود.',502)
    @app.route('/dash/settings')
    def settings():
        if not current():return redirect('/dash/login')
        return render_template('settings.html',P='/dash',skin_css='glass-soft.css',current_username=session.get('username',''),det_host=request.host.split(':')[0],det_port=443,det_tls=True,sub_port=443,sub_tls=True,telegram_token='',telegram_admin_id='',csrf_api=session.get('csrf_api',''))
    @app.route('/dash/api/settings',methods=['POST'])
    def change_settings():
        if not valid_csrf():return reply_error('دسترسی غیرمجاز',403)
        data=request.get_json(silent=True) or {}
        if data.get('action')!='security':return reply_error('این بخش تنظیمات هنوز متصل نشده است.',501)
        username=session.get('username','')
        if not username or data.get('username','').strip()!=username:
            return reply_error('تغییر نام کاربری پشتیبانی نمی‌شود؛ فقط رمز را تغییر بده.',400)
        password=data.get('password','');previous=data.get('current_password','')
        if not isinstance(password,str) or len(password)<8 or len(password)>128:
            return reply_error('رمز جدید باید بین ۸ و ۱۲۸ نویسه باشد.',400)
        try:
            fresh=backend.authenticate(username,previous)
            response=owner_backend._request('POST','/jinx/password',token=fresh,json_body={'new_password':password})
            if not isinstance(response,dict) or not response.get('ok'):return reply_error('تغییر رمز تأیید نشد.',502)
            with lock:tokens.pop(session.get('sid'),None)
            session.clear()
            return jsonify(status='success',message='رمز تغییر کرد. دوباره وارد شو.')
        except BackendError:return reply_error('رمز فعلی یا ارتباط با هسته نامعتبر است؛ رمز جدید را بررسی کن.',502)
    def read_service_logs(src='panel', limit=300, query=''):
        directory=Path(os.environ.get('JINX_RUN','/run/jinx'))/'hex-logs'
        entries=[]; found=False
        for actor in ('panel','node','nginx','boot','guard','hex','join'):
            path=directory/(actor+'.jsonl')
            try:
                with path.open('rb') as f:
                    found=True;f.seek(0,2); size=f.tell();f.seek(max(0,size-1048576)); raw=f.read(1048576)
                for line in raw.splitlines():
                    try:
                        item=json.loads(line)
                        if isinstance(item,dict) and item.get('actor')==actor and item.get('level') in ('info','warn','error') and isinstance(item.get('message'),str):entries.append(item)
                    except (ValueError,UnicodeError):pass
            except (FileNotFoundError,PermissionError,OSError):continue
        entries.sort(key=lambda item:str(item.get('ts','')))
        # These are retained service process logs, not HTTP request access logs.
        if src=='error':entries=[e for e in entries if e.get('level') in ('warn','error')]
        elif src=='access':entries=[]
        if query:entries=[e for e in entries if query.lower() in e.get('message','').lower()]
        return found,entries[-limit:]
    def is_owner():
        token=current()
        if not token:return False
        try:
            details=backend.request('GET','/api/admin',token)
            return isinstance(details,dict) and isinstance(details.get('role'),dict) and details['role'].get('is_owner') is True
        except BackendError:return False
    @app.route('/dash/logs')
    def logs():
        if not current():return redirect('/dash/login')
        if not is_owner():return 'فقط مالک به گزارش سرویس دسترسی دارد.',403
        found,events=read_service_logs(limit=1000)
        return render_template('logs.html',P='/dash',skin_css='glass-soft.css',
            error_events=sum(e['level']=='error' for e in events),warn_events=sum(e['level']=='warn' for e in events),total_events=len(events),
            runtime={'access':{'available':False},'error':{'available':found}})
    @app.route('/dash/api/logs')
    def logs_api():
        if not current():return reply_error('unauthorized',401)
        if not is_owner():return reply_error('فقط مالک به گزارش سرویس دسترسی دارد.',403)
        src=request.args.get('src','panel')
        if src not in ('panel','access','error'):return reply_error('invalid source',400)
        try:limit=max(1,min(int(request.args.get('limit',300)),500))
        except (ValueError,TypeError):return reply_error('invalid limit',400)
        query=request.args.get('q','')[:100]
        found,events=read_service_logs(src,limit,query)
        source={'panel':'Recent service logs','error':'Warnings and errors','access':'Access logs disabled'}[src]
        counts={'total':len(events),'warn':sum(x['level']=='warn' for x in events),'error':sum(x['level']=='error' for x in events)}
        return jsonify(status='success',src=src,source=source,available=found if src!='access' else False,entries=events,counts=counts,
            totals=counts,searched=[],note='Live local process logs; best-effort redaction; not complete Xray or HTTP access history.')
    @app.route('/dash/<path:rest>',methods=['GET','POST','PUT','DELETE'])
    def disabled(rest): return 'این قابلیت در نسخه آزمایشی هنوز پیاده‌سازی نشده است.',501
    return app

if __name__=='__main__':
    raise SystemExit('Use gunicorn with one worker and HTTPS reverse proxy as documented.')
