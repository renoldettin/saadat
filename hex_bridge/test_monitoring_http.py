import json,os,re,threading,unittest,tempfile
from datetime import datetime,timezone,timedelta
from http.server import ThreadingHTTPServer
from test_client import Handler
from pasarguard_client import PasarGuardClient
from preview_app import create_app
class MonitoringHandler(Handler):
 def do_GET(self):
  if self.headers.get('Authorization')!='Bearer mocktoken':return self.send_json(403,{})
  if self.path=='/api/system':return self.send_json(200,{'cpu_usage':12.5,'cpu_cores':2,'mem_used':500,'mem_total':1000,'disk_used':200,'disk_total':1000,'uptime_seconds':100})
  if self.path=='/api/admin':return self.send_json(200,{'role':{'is_owner':True}})
  if self.path.startswith('/api/users?'):return self.send_json(200,{'users':[{'id':1,'username':'sample','status':'active','online_at':(datetime.now(timezone.utc)-timedelta(seconds=10)).isoformat(),'used_traffic':0,'data_limit':1}]})
  return self.send_json(404,{})
class Tests(unittest.TestCase):
 def test_real_http_client_and_hex_routes(self):
  with tempfile.TemporaryDirectory() as tmp:
   os.environ['HEX_SECRET_KEY']='a'*40;os.environ['JINX_RUN']=tmp
   serv=ThreadingHTTPServer(('127.0.0.1',0),MonitoringHandler);t=threading.Thread(target=serv.serve_forever,daemon=True);t.start()
   try:
    client=PasarGuardClient('http://127.0.0.1:%s'%serv.server_port);c=create_app(client,testing=True).test_client()
    html=c.get('/dash/login').get_data(as_text=True);csrf=re.search(r'name="csrf" value="([^"]+)"',html).group(1)
    self.assertEqual(c.post('/dash/login',data={'username':'owner','password':'secret','csrf':csrf}).status_code,302)
    d=c.get('/dash/api/system').get_json();self.assertEqual(d['cpu']['percent'],12.5);self.assertEqual(d['ram']['percent'],50)
    d=c.get('/dash/api/online_users').get_json();self.assertEqual(d['count'],1);self.assertEqual(d['users'][0]['name'],'sample')
    self.assertEqual(c.get('/dash/api/logs').get_json()['src'],'panel')
   finally:serv.shutdown();serv.server_close();t.join()
if __name__=='__main__':unittest.main()
