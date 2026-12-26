import tempfile,unittest,json,os,subprocess,sys,hashlib
from pathlib import Path
from integrity import create,verify,scan,manifest,read_manifest,validate_name,comparable
class Integrity(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.d=Path(self.tmp.name).resolve();self.root=self.d/'backup';self.root.mkdir();self.out=self.d/'manifest.json'
  (self.root/'a.txt').write_bytes(b'original');(self.root/'sub').mkdir();(self.root/'sub'/'проверка.txt').write_bytes(b'abc')
 def tearDown(self):self.tmp.cleanup()
 def test_match(self):
  self.assertEqual(create(self.root,self.out),2);self.assertEqual(verify(self.root,self.out),{'missing':[],'unexpected':[],'changed':[],'matched':2})
 def test_changed(self):
  create(self.root,self.out);(self.root/'a.txt').write_bytes(b'changed!');self.assertEqual(verify(self.root,self.out)['changed'],['a.txt'])
 def test_missing(self):
  create(self.root,self.out);(self.root/'a.txt').unlink();self.assertEqual(verify(self.root,self.out)['missing'],['a.txt'])
 def test_extra(self):
  create(self.root,self.out);(self.root/'extra').write_text('x');self.assertEqual(verify(self.root,self.out)['unexpected'],['extra'])
 def test_same_size(self):
  create(self.root,self.out);(self.root/'a.txt').write_bytes(b'12345678');self.assertEqual(verify(self.root,self.out)['changed'],['a.txt'])
 def test_create_no_overwrite(self):
  self.out.write_bytes(b'KEEP');self.assertRaises(FileExistsError,create,self.root,self.out);self.assertEqual(self.out.read_bytes(),b'KEEP')
 def test_manifest_inside(self):self.assertRaises(ValueError,create,self.root,self.root/'manifest')
 def test_symlink(self):
  try:(self.root/'link').symlink_to(self.d/'other')
  except OSError:self.skipTest('symlink not available')
  self.assertRaises(ValueError,scan,self.root)
 def test_valid_hash(self):
  self.assertEqual(manifest(self.root)['files']['sub/проверка.txt']['sha256'],hashlib.sha256(b'abc').hexdigest())
 def test_path_escape(self):
  for p in ['../out','/abs','a/../b','C:bad','a\\b','a//b','a/./b','a.']:
   with self.subTest(p=p):self.assertRaises(ValueError,validate_name,p)
 def test_duplicate_json(self):
  self.out.write_text('{"schema":1,"schema":1,"algorithm":"sha256","files":{}}');self.assertRaises(ValueError,read_manifest,self.out)
 def test_invalid_hash(self):
  self.out.write_text(json.dumps({'schema':1,'algorithm':'sha256','files':{'a':{'size':3,'sha256':'bad'}}}));self.assertRaises(ValueError,read_manifest,self.out)
 def test_traversal_manifest(self):
  self.out.write_text(json.dumps({'schema':1,'algorithm':'sha256','files':{'../out':{'size':3,'sha256':'0'*64}}}));self.assertRaises(ValueError,verify,self.root,self.out)
 def test_case_collision(self):
  self.out.write_text(json.dumps({'schema':1,'algorithm':'sha256','files':{'A':{'size':3,'sha256':'0'*64},'a':{'size':3,'sha256':'0'*64}}}));self.assertRaises(ValueError,read_manifest,self.out)
 def test_parent_alias_denied(self):
  self.assertRaises(ValueError,create,self.root,self.root/"sub"/".."/"manifest.json")
 def test_reserved_names(self):
  for n in ["NUL.txt","CON","COM1.dat","bad?name"]:
   self.assertRaises(ValueError,validate_name,n)
 def test_empty(self):
  empty=self.d/'empty';empty.mkdir();self.assertEqual(create(empty,self.out),0);self.assertEqual(verify(empty,self.out)['matched'],0)
 def test_windows_stat_compatibility(self):
  from types import SimpleNamespace
  a=SimpleNamespace(st_dev=1,st_ino=2,st_size=3,st_mtime_ns=4,st_ctime_ns=5,st_birthtime_ns=5,st_mode=0o100644)
  b=SimpleNamespace(**vars(a));b.st_ctime_ns=6
  self.assertEqual(comparable(a,windows=True),comparable(b,windows=True))
  self.assertNotEqual(comparable(a,windows=False),comparable(b,windows=False))
  b.st_mtime_ns=7;self.assertNotEqual(comparable(a,windows=True),comparable(b,windows=True))
 def test_windows_many_static_files(self):
  for i in range(32):(self.root/f"sample-{i}").write_bytes(str(i).encode())
  self.assertEqual(create(self.root,self.out),34)
  self.assertEqual(verify(self.root,self.out)["matched"],34)
 def test_windows_junction(self):
  if os.name!="nt":self.skipTest("Windows-only junction")
  target=self.d/"junction-target";target.mkdir();(target/"unrelated.txt").write_text("only test data")
  link=self.root/"junction"
  cmd=os.path.join(os.environ.get("SystemRoot",r"C:\Windows"),"System32","cmd.exe")
  trial=subprocess.run([cmd,"/d","/c","mklink","/J",str(link),str(target)],capture_output=True)
  if trial.returncode:self.skipTest("junction unavailable")
  try:self.assertRaises(ValueError,scan,self.root)
  finally:os.rmdir(link)
 def test_cli_status(self):
  src=str(Path(__file__).with_name('integrity.py'))
  run=lambda cmd:subprocess.run([sys.executable,src,cmd,str(self.root),str(self.out)],capture_output=True).returncode
  self.assertEqual(run('create'),0);self.assertEqual(run('verify'),0);(self.root/'a.txt').write_bytes(b'new');self.assertEqual(run('verify'),1);self.out.write_text('invalid');self.assertEqual(run('verify'),2)
if __name__=='__main__':unittest.main(verbosity=2)
