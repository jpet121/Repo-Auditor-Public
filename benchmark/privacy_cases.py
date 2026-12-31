"""Paired non-secret controls. Check actual distribution holds, not alert counts."""
import argparse
import csv
from pathlib import Path
import sys
import tempfile

CONTACT = 'maintainer' + '@project.test'
PRIVATE = 'recipient' + '@customer.test'
CREDIT = 'Copyright (c) 2025 Demo <'+CONTACT+'>'
MARKER = 'gh'+'p_'+'Z'*34
PEM = '-----BEGIN CERTIFICATE-----\nQUJDRA==\n-----END CERTIFICATE-----'
KEY = '-----BEGIN '+'PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----'
CASES = [
    ('CA issuer','bundle.pem','# Issuer: Demo\n'+PEM,False),
    ('CA mixed','bundle.pem','# Issuer: Demo\n'+PEM+'\n'+KEY,True),
    ('CA unknown material','bundle.pem','# Other data\n'+PEM,True),
    ('module author','a.py','__author__ = "'+CONTACT+'"',False),
    ('module mixed','a.py','__author__ = "'+CONTACT+'"\nowner="'+PRIVATE+'"',True),
    ('duplicate authors','package.json','{"author":"'+CONTACT+'","contributors":["'+CONTACT+'"]}',False),
    ('original cargo','Cargo.toml.orig','[package]\nauthors=["'+CONTACT+'"]',False),
    ('wheel name','a.dist-info/METADATA','Author: Developer <'+CONTACT+'>',False),
    ('enum','types.py','from enum import Enum\nclass Mode(Enum):\n    apiKey = "apiKey"',False),
    ('enum literal','types.py','from enum import Enum\nclass Mode(Enum):\n    apiKey = "private-canary"',True),
    ('flow','a.py','if password:\n    headers = {}',False),
    ('subnet calculation','a.py','"""\nExample: returns True if ip = 192.168.1.1 and net = 192.168.1.0/24\n"""',False),
    ('cookie import','app.js',"var cookie = require('cookie');",False),
    ('mixed JS','app.js',"var cookie = require('cookie'); password='opaque-literal'",True),
    ('parser','parser.c','yytoken = YYSYMBOL_YYEMPTY;',False),
    ('parser literal','parser.c','yytoken = "opaque-literal";',True),
    ('history releases','HISTORY','History\n2023/01/01: Release',False),
    ('history private','HISTORY','History\n2023/01/01: Release\n'+PRIVATE,True),
    ('version range','README.md','`library@1.x`',False),
    ('example path mixed','a.py',"# path = '/home/user/Documents/confidential'",True),
    ('python fenced call','README.md','```python\ntoken = codec.dumps(data)\n```',False),
    ('fenced literal','README.md','```python\ntoken = "opaque-literal"\n```',True),
    ('copyright','LICENSE',CREDIT,False),
    ('author','package.json','{"author":"Demo <'+CONTACT+'>"}',False),
    ('cargo','Cargo.toml','[package]\nauthors=["Demo <'+CONTACT+'>"]',False),
    ('python','pyproject.toml','[project]\nauthors=[{name="Demo",email="'+CONTACT+'"}]',False),
    ('wheel','demo.dist-info/METADATA','Author-email: '+CONTACT,False),
    ('reporting contact','SECURITY.md','Report security issues to '+CONTACT,False),
    ('contributor','AUTHORS.md','* Contributor <'+CONTACT+'>',False),
    ('masked address','notes.md','demo@users.noreply.github.com',False),
    ('example','sample.md','hello@example.org',False),
    ('dependency','install.md','npm install library@1.2.3',False),
    ('route','router.js',"app.get('/users/12', handler)",False),
    ('framework route','app.py',"@app.route('/users/page/<int:page>')\ndef f(): pass",False),
    ('history','HISTORY.md','# Change history',False),
    ('source module','sessions.py','class Session: pass',False),
    ('npm preferences','.npmrc','package-lock=false\n',False),
    ('empty template','.env.example','APP_TOKEN=\n',False),
    ('public cert','certificate.pem',PEM,False),
    ('environment lookup','main.py',"import os\ntoken = os.environ['APP_TOKEN']",False),
    ('language token','lexer.rs','fn visit(token: TokenTree) {}',False),
    ('documentation label','README.md','api_key: YOUR_API_KEY',False),
    ('customer list','customers.csv','first,last,'+PRIVATE,True),
    ('unknown address','README.md',PRIVATE,True),
    ('mixed license','LICENSE',CREDIT+'\nPrivate: '+PRIVATE,True),
    ('shared line','LICENSE',CREDIT+' customer '+PRIVATE,True),
    ('mixed manifest','package.json','{"author":"'+CONTACT+'","customer":"'+PRIVATE+'"}',True),
    ('repeated contact','package.json','{"author":"'+CONTACT+'","customer":"'+CONTACT+'"}',True),
    ('second match','examples/info.md','test@example.org\n'+PRIVATE,True),
    ('manual address','AUTHORS.md','Private customer <'+PRIVATE+'>',True),
    ('private path','README.md','/home/fiction/Documents/report',True),
    ('Windows path','examples/readme.txt',r'C:\Users\fiction\Documents\report',True),
    ('network sample','tests/sample.py',"host='192.168.2.10'",True),
    ('route plus private','router.js',"app.get('/users/4'); const x='/Users/fiction/.ssh/key'",True),
    ('mixed certificate','bundle.pem',PEM+'\n'+KEY,True),
    ('fixture key','tests/fixtures/test.md',KEY,True),
    ('opaque assignment','docs/guide.md',"password='sample-canary'",True),
    ('npm auth','.npmrc','package-lock=false\n//registry.test/:_authToken=unit-fixture',True),
    ('filled template','.env.example','VALUE=demo',True),
    ('hidden marker','assets/icon.png',b'\0'+MARKER.encode(),True),
    ('mixed source','sessions.py',"token = get_token()\npassword = 'canary-string'",True),
    ('later signature','README.md','api_key: YOUR_API_KEY\n'+MARKER,True),
    ('bearer','test/note.md','Bearer '+'Q'*28,True),
    ('private key path','id_ed25519','placeholder',True),
    ('personal notes','docs/contacts.md','team@test.example\n'+PRIVATE,True),
    ('credential URI','docs/services.md','https://user:placeholder@invalid.test',True),
]


def cases(scan,health):
    with tempfile.TemporaryDirectory() as folder:
        for index,(case,path,text,hold) in enumerate(CASES):
            root=Path(folder).resolve()/str(index)
            dest=root/path
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(text if isinstance(text,bytes) else text.encode())
            vetoes=health(scan(root))['vetoes']
            yield case,hold,bool(vetoes),' | '.join(vetoes)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('output')
    parser.add_argument('--source',type=Path,default=Path(__file__).resolve().parents[1])
    args=parser.parse_args()
    sys.path.insert(0,str(args.source.resolve()))
    from repo_auditor.delivery import scan,health
    with open(args.output,'x',newline='') as out:
        writer=csv.writer(out)
        writer.writerow(['case','expected_hold','observed_hold','vetoes','pass'])
        for case,hold,actual,vetoes in cases(scan,health):
            writer.writerow([case,hold,actual,vetoes,hold==actual])
