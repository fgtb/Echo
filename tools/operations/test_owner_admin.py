from pathlib import Path
import tempfile,json,hashlib,os
s=Path(__file__).with_name('echo_owner_admin.py').read_text()
assert s==(Path(__file__).resolve().parents[1]/'setup'/'echo-admin.py').read_text(),'echo_owner_admin.py and echo-admin.py must remain byte-identical'
ns={'__name__':'fixture'};exec(compile(s,'owner-admin.py','exec'),ns)
sha=lambda b:hashlib.sha256(b).hexdigest()
with tempfile.TemporaryDirectory() as tmp:
 r=Path(tmp).resolve();h=r/'administration';(h/'work').mkdir(parents=True);(r/'config').mkdir();(r/'releases').mkdir();source=r/'source';(source/'app/discord').mkdir(parents=True);(source/'app/discord/rest.ep').write_bytes(b'old');snapshot=h/'work'/'package-fixture';(snapshot/'files/app/discord').mkdir(parents=True);(snapshot/'files/app/discord/rest.ep').write_bytes(b'new')
 active=json.dumps({'source_root':str(source)}).encode();(r/'releases/active.json').write_bytes(active)
 a={'protected_sources':[{'path':'app/discord/rest.ep','sha256':sha(b'old')}],'tests':['keep me'],'files':['keep me too']};old=json.dumps(a,indent=2).encode();(r/'config/acceptance.json').write_bytes(old)
 pipeline={'acceptance_spec':str(r/'config/acceptance.json'),'acceptance_spec_sha256':sha(old),'unrelated':'preserved'};oldp=json.dumps(pipeline,indent=2).encode();(r/'config/pipeline.json').write_bytes(oldp)
 (snapshot/'package.json').write_text(json.dumps({'active_sha256':sha(active),'files':{'app/discord/rest.ep':sha(b'new')}}));ns.update(ROOT=r,HOME=h)
 ns['owner_pin_prepare'](snapshot);new=(r/'config/acceptance.json').read_bytes();assert json.loads(new)['tests']==a['tests'];assert json.loads(new)['files']==a['files'];assert json.loads((r/'config/pipeline.json').read_bytes())['acceptance_spec_sha256']==sha(new)
 ns['owner_pin_recover']();assert (r/'config/acceptance.json').read_bytes()==old;assert (r/'config/pipeline.json').read_bytes()==oldp
 ns['owner_pin_prepare'](snapshot);(source/'app/discord/rest.ep').write_bytes(b'new');ns['owner_pin_recover']();assert (r/'config/acceptance.json').read_bytes()==new;assert json.loads((h/'owner-pin-update.json').read_bytes())['state']=='committed'
 # Verify receipt path traversal rejection
 tx=json.loads((h/'owner-pin-update.json').read_bytes());tx['state']='pending';tx['receipt']=str(r/'escaped.json');(h/'owner-pin-update.json').write_bytes(json.dumps(tx).encode())
 try:
  ns['owner_pin_recover']();assert False,'expected receipt path escape to fail'
 except RuntimeError:pass
 # Verify bounded regular() reads
 big=r/'big.bin';big.write_bytes(b'x'*100)
 assert ns['regular'](big,max_bytes=100)==b'x'*100
 try:
  ns['regular'](big,max_bytes=99);assert False,'expected oversized read to fail'
 except RuntimeError:pass
 # Verify stage dir_fd symlink resistance & cleanup on prepare() error
 stage=r/'stage';stage.mkdir();stage.chmod(0o755)
 (stage/'files').mkdir();(stage/'files'/'app').mkdir()
 outside=r/'outside.txt';outside.write_bytes(b'secret')
 os.symlink(outside,stage/'files'/'app'/'link.ep')
 (h/'policy.json').write_text(json.dumps({'uid':os.getuid(),'runtime':'/opt/echo','storage_roots':[],'artifacts':[]}))
 (stage/'package.json').write_text(json.dumps({'release':'v1.0','runtime':'/opt/echo','files':{'app/link.ep':sha(b'secret')},'executables':[]}))
 old_sudo=os.environ.get('SUDO_UID');os.environ['SUDO_UID']=str(os.getuid())
 try:
  before=set((h/'work').iterdir())
  try:
   ns['prepare'](str(stage));assert False,'expected symlink inside stage to fail'
  except (OSError,RuntimeError):pass
  assert set((h/'work').iterdir())==before,'failed prepare() must clean up package-* snapshot'
 finally:
  if old_sudo is None:os.environ.pop('SUDO_UID',None)
  else:os.environ['SUDO_UID']=old_sudo
print('PASS: exact rollback, committed matching pins, unchanged fixed tests, durable recovery journal, and hardened admin invariants')
