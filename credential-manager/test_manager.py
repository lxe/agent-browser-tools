import csv, io, json, tempfile, unittest
from pathlib import Path
from server import Vault
from manager import import_csv, entries, delete, read_profile, find_entries, registrable_domain

class ImportTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.vault=Vault(Path(self.temp.name)/'vault')
    def tearDown(self):self.temp.cleanup()
    def data(self,rows):
        out=io.StringIO();w=csv.writer(out);w.writerow(['name','url','username','password','note']);w.writerows(rows);return out.getvalue()
    def test_preview_import_reuse_and_replace(self):
        text=self.data([['test','https://example.com/login?token=not-retained','alice','dummy,quoted"password','']])
        self.assertEqual(import_csv(self.vault,{'csv':text})['new'],1)
        self.assertEqual(entries(self.vault),[])
        result=import_csv(self.vault,{'csv':text,'preview':False});self.assertEqual(result['saved'],1)
        item=entries(self.vault)[0];self.assertEqual(item['url'],'https://example.com/login')
        self.assertNotIn('password',item)
        raw=(self.vault.auth/(item['name']+'.json')).read_text();self.assertNotIn('alice',raw);self.assertNotIn('dummy',raw)
        self.assertEqual(import_csv(self.vault,{'csv':text,'preview':False})['skipped'],1)
        self.assertEqual(import_csv(self.vault,{'csv':text,'preview':False,'replace':True})['saved'],1)
        self.assertEqual(len(entries(self.vault)),1)
    def test_invalid_and_duplicate_rows_are_counted(self):
        text=self.data([['a','https://example.com','u','p',''],['a','https://example.com/other','u','p',''],['x','http://example.com','u','p',''],['x','android://example.com','u','p','']])
        r=import_csv(self.vault,{'csv':text,'preview':False});self.assertEqual((r['saved'],r['invalid'],r['duplicates']),(1,2,1))
    def test_malformed_file_does_not_partially_import(self):
        for text in ['url,username\nhttps://example.com,u', 'url,username,password\nhttps://example.com,u,p\n"unterminated']:
            with self.assertRaises((ValueError,csv.Error)):import_csv(self.vault,{'csv':text,'preview':False})
            self.assertEqual(entries(self.vault),[])
    def test_delete_cannot_traverse(self):
        with self.assertRaises(ValueError):delete(self.vault,'../outside')
    def test_existing_manual_entry_is_updated_without_duplicate(self):
        self.vault.save({'name':'manual','url':'https://example.com/a','username':'u','password':'original-dummy'})
        r=import_csv(self.vault,{'csv':self.data([['a','https://example.com/b','u','updated-dummy','']]),'preview':False,'replace':True})
        self.assertEqual(r['saved'],1);self.assertEqual(len(entries(self.vault)),1)
        self.assertEqual(read_profile(self.vault,self.vault.auth/'manual.json')['password'],'updated-dummy')
    def test_different_origins_or_users_remain_distinct(self):
        text=self.data([['a','https://example.com','u','p',''],['b','https://example.com:8443','u','p',''],['c','https://example.com','v','p','']])
        self.assertEqual(import_csv(self.vault,{'csv':text,'preview':False})['saved'],3)
    def test_find_entries_exact_and_same_site(self):
        self.vault.save({'name':'acme-www','url':'https://www.acme.example/login','username':'u1','password':'p1'})
        self.vault.save({'name':'uk-auth','url':'https://accounts.example.co.uk/signin','username':'u2','password':'p2'})
        self.vault.save({'name':'ip-entry','url':'https://127.0.0.1:8443/login','username':'u3','password':'p3'})
        exact=find_entries(self.vault,'https://www.acme.example/account')
        self.assertEqual([e['name'] for e in exact['entries']],['acme-www'])
        self.assertEqual(exact['same_site'],[])
        sub=find_entries(self.vault,'https://auth.acme.example/signin')
        self.assertEqual(sub['entries'],[])
        self.assertEqual([e['name'] for e in sub['same_site']],['acme-www'])
        uk=find_entries(self.vault,'https://portal.example.co.uk/login')
        self.assertEqual(uk['entries'],[])
        self.assertEqual([e['name'] for e in uk['same_site']],['uk-auth'])
        unrelated=find_entries(self.vault,'https://evil-acme.example/login')
        self.assertEqual(unrelated,{'entries':[],'same_site':[]})
        other_uk=find_entries(self.vault,'https://other.co.uk/login')
        self.assertEqual(other_uk,{'entries':[],'same_site':[]})
        ip_other=find_entries(self.vault,'https://127.0.0.1:9443/login')
        self.assertEqual(ip_other,{'entries':[],'same_site':[]})
        self.assertEqual(registrable_domain('auth.acme.example'),'acme.example')
        self.assertEqual(registrable_domain('a.b.co.uk'),'b.co.uk')
        self.assertIsNone(registrable_domain('localhost'))
        self.assertIsNone(registrable_domain('127.0.0.1'))

if __name__=='__main__':unittest.main()
