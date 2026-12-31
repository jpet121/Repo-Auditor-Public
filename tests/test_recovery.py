import json
import tempfile
import unittest
import subprocess
import io
import zipfile
from tools import build_review as build
import ast
from pathlib import Path
from repo_auditor.delivery import approve,create,restore,scan,digest,eligible,index_issues,safe_name,archive_paths,manifest
from repo_auditor.transactions import checkpoint,resume,decisions,exclusive
from repo_auditor.portfolio import templates,portfolio,suite
from repo_auditor.publish_review import release_plan,simulate
from repo_auditor.workflow import prepare,continue_operation,regression,runner_request,evidence,settings,remote
from zipfile import ZipInfo
from repo_auditor.inspect_project import skip,capture_file,collect,available_modules,check_import,python_review,text_review,classify,review
from repo_auditor.discovery import links,valid_target,document,compare_versions,configuration,local_settings,declarations,readiness,facts,resources,code_facts,imports,environment_call,dev_commands
from unittest.mock import Mock,patch
from repo_auditor.public_read import metadata

class Recovery(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.root=self.base/'sample'
        self.dest=self.base/'output'
        (self.root/'archive').mkdir(parents=True)
        self.item=self.root/'archive/old.txt'
        self.item.write_text('preserve this')
        self.readme=self.root/'README.md'
        self.readme.write_text('# Demo')
        self.data=scan(self.root)
        self.flag=Mock()

    def test_recovery_without_original(self):
        plan=approve(self.root,self.data,'Standard',['archive/old.txt'],self.dest)
        create(plan,digest(plan))
        self.root.rename(self.base/'unavailable')
        restore(self.root,self.dest,self.base/'restored')
        self.assertEqual((self.base/'restored/project/archive/old.txt').read_text(),'preserve this')
        (self.dest/'private-backup/README.md').write_text('unexpected')
        with self.assertRaises(ValueError):
            restore(self.root,self.dest,self.base/'conflict')

    def test_interrupted_review_AT19(self):
        selected=[i['id'] for i in self.data['findings']]
        decisions(self.data,selected,'approve','Archive superseded')
        checkpoint(self.root,self.data,self.dest)
        root,report=resume(self.dest/'review.json')
        self.assertEqual(report['findings'][0]['approval'],'approve')
        self.readme.write_text('changed')
        root,report=resume(self.dest/'review.json')
        self.assertEqual(report['findings'][0]['approval'],'pending')
        self.assertEqual(report['trend']['repeated'],1)
        with exclusive(root,self.dest):
            with self.assertRaises(OSError):
                with exclusive(root,self.base/'elsewhere'):
                    self.fail('Second writer admitted')

    def git(self,*args):
        return subprocess.run(['git','-C',str(self.root),*args],capture_output=True,check=True)

    def test_env_refusal(self):
        (self.root/'.env').write_text('APP=abc')
        data=scan(self.root)
        for issue in data['findings']:
            issue['approval']='reject'
        self.assertNotIn('.env',eligible(data,'Distribution'))

    def test_dirty_git_AT18(self):
        self.git('init','-q')
        self.git('add','README.md')
        self.git('-c','user.name=Fixture','-c','user.email=fixture'+'@'+'example.invalid','commit','-qm','fixture')
        self.readme.write_text('edited')
        info=scan(self.root)
        self.assertIn('README.md',info['vcs']['modified'])
        self.assertIn('archive/old.txt',info['untracked'])
        plan=approve(self.root,info,'Standard',['archive/old.txt'],self.dest)
        create(plan,digest(plan))
        self.assertEqual(self.item.read_text(),'preserve this')
        self.assertEqual(self.readme.read_text(),'edited')
        self.git('add','README.md')
        self.assertIn('README.md',scan(self.root)['vcs']['staged'])

    def test_references_AT27(self):
        self.readme.write_text('# Demo\n[Required](archive/old.txt)\n[Missing](#bad)')
        report=scan(self.root)
        self.assertFalse(eligible(report,'Aggressive'))
        self.assertIn('Broken link',{f['category'] for f in report['findings']})

    def test_personal_template(self):
        key='gh'+'p_'+'z'*25
        (self.root/'.env').write_text('VALUE='+key)
        data=scan(self.root)
        templates(self.root,data,self.dest)
        self.assertEqual((self.dest/'.env.example').read_text(),'VALUE=\n')
        path=self.base/'reports'
        portfolio(self.root,data,path,{'<unsafe>':(self.root,data)})
        self.assertNotIn('<unsafe>',(path/'index.html').read_text(encoding='utf8'))
        for p in path.rglob('*'):
            if p.is_file():
                self.assertNotIn(key,p.read_text(encoding='utf8'))
        self.assertFalse(json.loads((path/'portfolio.json').read_text())['projects'][0]['ready'])

    def test_publication_refusal_and_local_simulation(self):
        plan=approve(self.root,self.data,'Distribution',[],self.dest)
        record=create(plan,digest(plan))
        request=release_plan(self.dest,'demo/site','review','original','Package review')
        service=dict(kind='local simulation',public=True,writable=True,repository='demo/site',
                     branch='review',head='original',ci='passed',tests='passed',
                     tree=record['manifest'],download=self.dest/'release.zip')
        with self.assertRaises(ValueError):
            simulate(request,'',service)
        with self.assertRaises(ValueError):
            simulate(request,digest(request),dict(service,head='changed'))
        with self.assertRaises(ValueError):
            simulate(request,digest(request),dict(service,public=False))
        self.assertFalse(simulate(request,digest(request),service)['published'])

    def test_distribution_resume(self):
        private=self.root/'.env'
        private.write_text('ACCOUNT=fictional')
        report=scan(self.root)
        file=prepare(self.root,report,'Distribution',['.env'],self.dest,30,False)
        record=continue_operation(file)
        self.assertNotIn('.env',record['manifest'])
        self.assertEqual((self.dest/'project/.env.example').read_text(),'ACCOUNT=\n')
        self.assertEqual(private.read_text(),'ACCOUNT=fictional')
        self.assertEqual(continue_operation(file),record)
        self.assertEqual(regression(self.dest)['status'],'passed')
        self.assertTrue((file.parent/'retention.json').is_file())
        private.write_text('ACCOUNT=edited')
        with self.assertRaises(ValueError):
            continue_operation(file)

    def test_external_evidence(self):
        runner_request(self.root,self.data,self.dest)
        path=self.dest/'runner.json'
        payload=json.loads(path.read_text())
        payload.update(system='Windows',status='passed')
        path.write_text(json.dumps(payload))
        self.assertEqual(evidence(self.data,path)['origin'],'provided')
        self.assertEqual(self.data['execution'],'Unverified')
        self.item.write_text('updated')
        with self.assertRaises(ValueError):
            evidence(scan(self.root),path)

    def test_developer_assumptions(self):
        (self.root/'settings.json').write_text('{"enable_legacy":true}')
        (self.root/'main.py').write_text('import os, subprocess\nos.getenv("WORK_ROOT")\nsubprocess.run(["cargo"])')
        facts=scan(self.root)['facts']
        self.assertEqual(facts['feature_flags'],['enable_legacy'])
        self.assertIn('WORK_ROOT',facts['undocumented_environment'])
        self.assertEqual(facts['development_tools'],['cargo'])

    def test_actual_git_archive(self):
        target='archive/old version.txt'
        self.item.rename(self.root/target)
        self.git('init','-q')
        self.git('add','.')
        plan=approve(self.root,scan(self.root),'Distribution',[target],self.dest)
        create(plan,digest(plan))
        rules=(self.dest/'proposed.gitattributes').read_bytes()
        (self.root/'.gitattributes').write_bytes(rules)
        self.git('add','.gitattributes')
        self.git('-c','user.name=Fixture','-c','user.email=fixture'+'@'+'example.invalid','commit','-qm','archive fixture')
        with zipfile.ZipFile(io.BytesIO(self.git('archive','--format=zip','HEAD').stdout)) as archive:
            self.assertNotIn(target,archive.namelist())
            self.assertIn('README.md',archive.namelist())
        self.assertTrue((self.root/target).exists())

    def test_version_and_account(self):
        self.readme.write_text('# Demo v2.1.0')
        (self.root/'package.json').write_text('{"version":"3.0.0"}')
        (self.root/'app.py').write_text('if login'+'=="example": pass')
        issues={f['category'] for f in scan(self.root)['findings']}
        self.assertIn('Account assumption',issues)
        self.assertIn('Version mismatch',issues)

    def test_review_conflicts(self):
        self.assertEqual(settings(self.data),set())
        key='archive/old.txt'
        issue=index_issues(self.data)[key][0]
        decisions(self.data,[issue['id']],'defer','Check history')
        self.assertNotIn(key,eligible(self.data,'Standard'))
        with self.assertRaises(ValueError):
            prepare(self.root,self.data,'Standard',[],self.dest,-1,False)
        with self.assertRaises(OSError):
            regression(self.dest)

    def test_release_identity(self):
        with self.assertRaises(ValueError):
            release_plan(self.dest,'site','main','head','Rehearsal')
        plan=approve(self.root,self.data,'Standard',[],self.dest)
        create(plan,digest(plan))
        with self.assertRaises(ValueError):
            release_plan(self.dest,'demo/site','main','head','Rehearsal')

    def test_external_claims(self):
        self.data['test']=dict(status='passed',snapshot='old')
        self.assertFalse(suite(self.data)['RepoBrief']['verified'])
        self.data['test']['snapshot']=self.data['snapshot']
        self.assertTrue(suite(self.data)['LinkedInStudio']['verified_tests'])

    def test_zip_names(self):
        with self.assertRaises(ValueError):
            safe_name('dir/aux.txt')
        with self.assertRaises(ValueError):
            safe_name('dir/name.')
        with self.assertRaises(ValueError):
            archive_paths([ZipInfo('one/a'),ZipInfo('two/b')],self.dest,True)
        with self.assertRaises(ValueError):
            archive_paths([ZipInfo('A'),ZipInfo('a')],self.dest,False)

    def test_build_boundary(self):
        scope=build.self_scope(self.root)
        self.assertEqual(scope['configurations'][0]['tests'][0]['argv'][-1],'-v')
        with self.assertRaises(ValueError):
            build.review(self.root,self.root/'inside',scope,'python')
        with self.assertRaises(ValueError):
            build.review(self.root,self.dest,scope,'unknown')
        source=Path(build.__file__).resolve().parents[1]
        paths={row['path'] for row in build.self_scope(source)['entrypoints']}
        self.assertIn('tests/test_recovery.py',paths)
        self.assertNotIn('discovery.py',paths)

    def test_inventory_boundaries(self):
        self.assertTrue(skip(self.item,'archive/old.txt',['archive/*']))
        self.assertFalse(skip(self.item,'archive/old.txt',['logs/*']))
        self.assertIsNone(capture_file(self.root,self.root))
        self.assertEqual(capture_file(self.item,self.root)['size'],13)
        files,_,gaps=collect(self.root,['archive'])
        self.assertEqual(gaps,['archive'])
        self.assertIn('json',available_modules(self.root,files))
        self.assertIsNone(available_modules(self.root,{'pyproject.toml':{}}))

    def test_link_resolution(self):
        flag=self.flag
        key='README.md'
        files=self.data['files']
        self.assertTrue(valid_target(self.root,key,'demo',files))
        self.assertFalse(valid_target(self.root,key,'missing',files))
        links(self.root,key,'[self](#demo)',files,flag)
        flag.assert_not_called()
        links(self.root,key,'[bad](absent)',files,flag)
        flag.assert_called_with('Broken link',1,'absent')
        row={}
        document('# Start\n# Start',row,flag)
        flag.assert_called_with('Repeated heading')
        document('# Release v1.2.3\nInstall here',row,flag)
        self.assertEqual(row['purpose_line'],2)
        pair={key:row,'package.json':{'version':'1.2.3'}}
        self.assertFalse(list(compare_versions(pair)))
        pair['package.json']['version']='2.0.0'
        self.assertEqual(list(compare_versions(pair)),['package.json'])

    def test_configuration_evidence(self):
        flag=self.flag
        row={}
        declarations('package.json','{',row)
        self.assertTrue(row['invalid_manifest'])
        declarations('requirements.txt','wheel==1\nwheel==2',row)
        configuration(Path('.env'),'ENABLE_LOGS=yes',row,flag)
        configuration(Path('.env.example'),'DEMO=value',row,flag)
        flag.assert_called_once_with('Private file')
        local_settings("if login == "+repr(self.root.name)+":",row)
        self.assertEqual(row['account_assumptions'],[1])
        local_settings("if login == current:",row)
        self.assertFalse(row['account_assumptions'])
        files={'settings':row}
        result=facts(files)
        self.assertEqual(result['version_conflicts'],['wheel'])
        readiness(files,result)
        self.assertEqual(result['feature_flags'],['ENABLE_LOGS'])
        row['environment']=['ENABLE_LOGS']
        result=facts(files)
        readiness(files,result)
        self.assertFalse(result['unconfirmed_settings'])
        self.assertEqual(resources(files,['json'])['external_imports'],[])
        self.assertEqual(resources({'NOTICE':{}},[])['licenses'],['NOTICE'])

    def test_python_facts(self):
        src=ast.parse("import a.b\nos.getenv('OPTION')")
        row={}
        code_facts(src,row)
        self.assertEqual(row['environment'],['OPTION'])
        self.assertEqual(list(imports(src.body)),['a'])
        self.assertTrue(environment_call(src.body[1].value))
        self.assertEqual(list(dev_commands(ast.walk(src))),[])
        src=ast.parse("from a.b import c\nsubprocess.run(['git','status'])")
        code_facts(src,row)
        self.assertEqual(row['commands'],['git'])
        self.assertEqual(list(imports(src.body)),['a'])
        self.assertFalse(environment_call(src.body[1].value))
        self.assertEqual(list(dev_commands(ast.walk(src))),['git'])

    def test_file_diagnostics(self):
        flag=self.flag
        node=ast.parse('import foo as bar').body[0]
        check_import(node,{'bar'},{'foo'},flag)
        python_review('print(1)',{},None,flag)
        text_review('ordinary prose',flag)
        self.assertIn('Protected',classify('LICENSE',flag))
        files=self.data['files']
        self.assertIn('Documentation',review(self.root,'README.md',files,None,flag))
        flag.assert_not_called()
        check_import(node,set(),set(),flag)
        flag.assert_any_call('Dependency',1,'foo')
        python_review('def (',{},None,flag)
        flag.assert_any_call('Syntax',1)
        text_review('<'*7+' branch',flag)
        flag.assert_any_call('Conflict',1)
        self.assertIn('Temporary',classify('main.pyc',flag))
        self.assertIn('Historical',review(self.root,'archive/old.txt',files,None,flag))

    def test_metadata_binding(self):
        row=dict(private=False,visibility='public',full_name='demo/site')
        with self.assertRaises(ValueError):
            metadata('demo/site','a',Mock(return_value=dict(row,private=True)))
        transport=Mock(side_effect=[row,[],[],dict(workflow_runs=[]),dict(sha='b')])
        with self.assertRaises(ValueError):
            metadata('demo/site','a',transport)

    def test_private_selection(self):
        self.data['private']=True
        checkpoint(self.root,self.data,self.dest)
        _,data=resume(self.dest/'review.json')
        self.assertTrue(data['private'])
        target=self.base/'portfolio'
        portfolio(self.root,data,target,{'hidden':(self.root,data)})
        self.assertEqual(json.loads((target/'portfolio.json').read_text())['projects'],[])
        with self.assertRaises(ValueError):
            remote(data,'example')

    def test_runner_scope(self):
        identity=digest(manifest(self.data))
        with patch('subprocess.run') as call:
            with self.assertRaises(ValueError):
                remote(self.data,'-oUnsafe')
            call.assert_not_called()
            result=dict(version=1,system='Linux',manifest=identity,status='passed')
            call.return_value.stdout=json.dumps(result).encode()
            remote(self.data,'fixture')
            self.assertEqual(call.call_args.args[0][-2:],['repo-auditor-runner',identity])
            self.assertEqual(self.data['execution'],'Unverified')
            result['manifest']='mismatch'
            call.return_value.stdout=json.dumps(result).encode()
            with self.assertRaises(ValueError):
                remote(self.data,'fixture')
