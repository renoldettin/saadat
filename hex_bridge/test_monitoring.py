import json,os,subprocess,sys,tempfile,unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
from unittest.mock import patch
from preview_app import create_app
from test_preview import Fake,FakeOwner
from pasarguard_client import BackendError
import log_relay
class StatsFake(Fake):
    def list_users(self,token,limit,offset):
        now=datetime.now(timezone.utc)
        return [{'id':1,'username':'recent','status':'active','online_at':(now-timedelta(seconds=20)).isoformat(),'used_traffic':1024**3,'data_limit':10*1024**3},
                {'id':2,'username':'old','status':'active','online_at':(now-timedelta(seconds=180)).isoformat(),'used_traffic':0,'data_limit':1024**3},
                {'id':3,'username':'never','status':'disabled','online_at':None}]
    def request(self,method,path,token,data=None):
        if path=='/api/system':return {'cpu_usage':25.5,'cpu_cores':4,'mem_used':2*1024**3,'mem_total':4*1024**3,'disk_used':3*1024**3,'disk_total':12*1024**3,'uptime_seconds':600}
        return super().request(method,path,token,data)
class MonitoringTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.enter=patch.dict(os.environ,{'HEX_SECRET_KEY':'s'*40,'JINX_RUN':self.temp.name});self.enter.start()
        self.app=create_app(StatsFake(),testing=True,owner_client=FakeOwner());self.c=self.app.test_client()
    def tearDown(self):self.enter.stop();self.temp.cleanup()
    def login(self):
        import re
        html=self.c.get('/dash/login').get_data(as_text=True);csrf=re.search(r'name="csrf" value="([^"]+)"',html).group(1)
        self.c.post('/dash/login',data={'username':'owner','password':'secret','csrf':csrf})
    def test_online_recent_window(self):
        self.assertEqual(self.c.get('/dash/api/online_users').status_code,401)
        self.login();res=self.c.get('/dash/api/online_users');self.assertEqual(res.status_code,200);data=res.get_json()
        self.assertEqual(data['count'],1);self.assertEqual(data['users'][0]['name'],'recent');self.assertEqual(data['window_seconds'],120)
        self.assertGreaterEqual(data['users'][0]['seconds_ago'],19);self.assertLessEqual(data['users'][0]['seconds_ago'],22)
        html=self.c.get('/dash/users').get_data(as_text=True);self.assertIn('recent',html);self.assertIn('class="user-avatar online"',html)
    def test_system_mapping_and_permission(self):
        self.assertEqual(self.c.get('/dash/api/system').status_code,401)
        self.login();d=self.c.get('/dash/api/system').get_json()
        self.assertEqual(d['cpu']['percent'],25.5);self.assertEqual(d['cpu']['cores'],4);self.assertEqual(d['ram']['percent'],50);self.assertEqual(d['disk']['percent'],25);self.assertEqual(d['uptime'],600)
    def test_invalid_system_values_not_reported_as_zero(self):
        class Bad(StatsFake):
            def request(self,*args,**kw):return {'cpu_usage':None}
        self.app=create_app(Bad(),testing=True,owner_client=FakeOwner());self.c=self.app.test_client();self.login()
        self.assertEqual(self.c.get('/dash/api/system').status_code,502)
    def test_scrubbing_and_service_log_api(self):
        sample='ERROR password=secretpass token: ABC123 Bearer qwerty https://example.org/sub/private vless://uid@host 123e4567-e89b-12d3-a456-426614174000'
        p=subprocess.run([sys.executable,str(Path(__file__).with_name('log_relay.py')),'node'],input=sample+'\n',text=True,capture_output=True,check=True,env=os.environ.copy())
        record=json.loads((Path(self.temp.name)/'hex-logs/node.jsonl').read_text())
        self.assertEqual(record['level'],'error')
        for secret in ['secretpass','ABC123','qwerty','example.org','vless://','123e4567-e89b-12d3-a456-426614174000']:
            self.assertNotIn(secret,record['message']);self.assertNotIn(secret,p.stdout)
        self.assertEqual(self.c.get('/dash/api/logs').status_code,401)
        self.login();data=self.c.get('/dash/api/logs?src=error').get_json();self.assertEqual(data['counts']['error'],1);self.assertEqual(data['entries'][0]['actor'],'node')
        self.assertEqual(self.c.get('/dash/api/logs?src=access').get_json()['available'],False)
        self.assertEqual(self.c.get('/dash/api/logs?src=../../etc/passwd').status_code,400)
    def test_log_permissions_fail_closed_for_non_owner(self):
        class Reseller(StatsFake):
            def request(self,method,path,token,data=None):
                if path=='/api/admin':return {'role':{'is_owner':False}}
                return super().request(method,path,token,data)
        self.app=create_app(Reseller(),testing=True,owner_client=FakeOwner());self.c=self.app.test_client();self.login()
        self.assertEqual(self.c.get('/dash/api/logs').status_code,403)
        self.assertEqual(self.c.get('/dash/logs').status_code,403)
    def test_redacts_quoted_values_with_spaces(self):
        value=log_relay.scrub("password=\"contains whitespace\" secret: 'two words' private_key=abc")
        for secret in ('contains','whitespace','two words','abc'):self.assertNotIn(secret,value)
    def test_overlong_log_line_is_omitted(self):
        res=subprocess.run([sys.executable,str(Path(__file__).with_name('log_relay.py')),'panel'],input='A'*7000+'\n',text=True,capture_output=True,check=True,env=os.environ.copy())
        item=json.loads((Path(self.temp.name)/'hex-logs/panel.jsonl').read_text());self.assertEqual(item['message'],'[Overlong log line omitted]')
if __name__=='__main__':unittest.main(verbosity=2)
