# Analysis only. Reads findings.json of the plain and combine runs; the group per finding is typed below
# from reading the code (see FP_ANALYSIS.md). Counts and the table are made by this script.
import json,collections
import sys
if len(sys.argv)!=2: sys.exit('usage: python3 eval/fp_analysis.py RUN_FOLDER   (RUN_FOLDER holds plain/ and combine/)')
R=sys.argv[1].rstrip('/')+'/'
def L(p):
    d=json.load(open(R+p+'/findings.json'));return d['findings'] if isinstance(d,dict) else d
comb,plain=L('combine'),L('plain')
cv=json.load(open(R+'combine/final_result.json'))['final_verdict']['files']
FP=['admin/login.php','calendar.php','comments/add_comment.php','comments/delete_preview_comment.php','comments/preview_comment.php','include/comments.php','include/database.php','include/pictures.php','users/register.php','users/view.php']
# (file, line, claim-type prefix) -> (group, where the protection really is / why wrong)
G={}
def g(f,l,t,grp,why): G[(f,l,t)]=(grp,why)
g('admin/login.php',27,'XSS','D','static HTML input tag; no PHP output on this line, nothing to escape')
g('admin/login.php',28,'XSS','D','static HTML input tag; no PHP output on this line')
g('admin/login.php',10,'Broken access control','A','callee include/admins.php:81-83: mysql_real_escape_string on login and password')
g('admin/login.php',13,'CSRF','D','redirect to a constant (include/admins.php:7); no state change from a request value')
g('calendar.php',26,'XSS','D','calendar.php:13 date() with a fixed format makes plain date text; the value is never echoed raw')
g('calendar.php',36,'XSS','D','calendar.php:17 `$date + 86400` is arithmetic: the output is a number')
g('calendar.php',26,'Semgrep','G','same as above: Semgrep rule echoed-request matches `echo $var` where $var came from $_GET, no data flow through date()')
g('calendar.php',36,'Semgrep','G','same as above: arithmetic result echoed')
g('comments/add_comment.php',22,'Open Redirect','D','Location starts with the constant "../pictures/view.php?picid="; the host cannot change. Model also quoted previewid, the line uses picid')
g('comments/add_comment.php',35,'Open Redirect','D','same constant prefix')
g('comments/add_comment.php',22,'Broken Access Control','D','redirect line has no access decision; include/comments.php:51-53 limits the query to the logged-in user_id')
g('comments/add_comment.php',35,'Broken Access Control','D','same')
g('comments/add_comment.php',16,'Missing CSRF Token','E','true: no CSRF token anywhere in the app; not on the wiki list, label doubtful (code review)')
g('comments/delete_preview_comment.php',14,'SQL injection','A','callee include/comments.php:42-44: %d and mysql_real_escape_string')
g('comments/delete_preview_comment.php',16,'Open redirect','D','Location starts with the constant "/pictures/view.php?picid="')
g('comments/preview_comment.php',44,'Open Redirect','D','Location starts with the constant "../pictures/view.php?picid="')
g('comments/preview_comment.php',65,'XSS','D','real line 65 is `<?=h( $_POST[\'text\'] )?>`; the model dropped h() in its evidence copy. h() = include/functions.php:34-37')
g('comments/preview_comment.php',68,'XSS','D','real line 68 has h() around login and id; model dropped h() on login. h() = include/functions.php:34-37')
g('comments/preview_comment.php',58,'XSS','A','h( $pic[\'filename\'] ) on the flagged line; h() = include/functions.php:34-37 (htmlspecialchars)')
g('include/comments.php',17,'SQL injection','F','query built on lines 13-16 with %d and mysql_real_escape_string; flagged line is only mysql_query($query)')
g('include/comments.php',45,'SQL injection','F','query built on lines 42-44 with %d and mysql_real_escape_string')
g('include/database.php',8,'SQL injection','D','mysql_connect, no SQL string; the arguments are literals from include/ourdb.php:3-8')
for ln,rng in ((16,'14-15'),(36,'32-35'),(76,'74-75'),(95,'93-94')):
    g('include/pictures.php',ln,'SQL injection','F',f'query built on lines {rng} with %d and mysql_real_escape_string; flagged line is only mysql_query($query)')
g('users/register.php',18,'SQL injection','A','callee include/users.php:44-50 (called with $vuln=False): mysql_real_escape_string on every argument')
g('users/register.php',49,'XSS','A','h( $_SERVER[\'PHP_SELF\'] ); h() = include/functions.php:34-37')
g('users/register.php',18,'CSRF','E','true: no CSRF token anywhere in the app; not on the wiki list, label doubtful')
g('users/register.php',21,'Broken access control','D','redirect to a constant (include/users.php:8)')
g('users/register.php',18,'Weak crypto','C','true weakness but in include/users.php:32-33,44,46: SHA1(pass+salt) with salt = mt_rand(0,900); not in this file')
g('users/view.php',24,'Broken access control','E','userid is not checked against the logged-in user, as the wiki "Parameter manipulation" describes; sample.php sets $usercheck=False. Label doubtful')
g('users/view.php',38,'XSS','A','h( $user[\'login\'] ); h() = include/functions.php:34-37')
g('users/view.php',46,'XSS','A','h( $user[\'login\'] ); h() = include/functions.php:34-37')
g('users/view.php',24,'SQL injection','A','callee include/users.php:17-18: %d and mysql_real_escape_string')
g('users/view.php',30,'SQL injection','A','callee include/pictures.php:14-15: %d and mysql_real_escape_string')
def key(x):
    r=x['rules'][0]
    return 'Semgrep' if x.get('origin')!='discovery' else r.replace('llm-discovery: ','')
rows=[];miss=[]
plainkeys={(x['path'],x['line'],x['rules'][0]) for x in plain}
for x in comb:
    f=x['path']
    if f not in FP: continue
    k=key(x); hit=None
    for (ff,l,t),v in G.items():
        if ff==f and l==x['line'] and k.lower().startswith(t.lower()): hit=v;break
    if not hit: miss.append((f,x['line'],k)); continue
    pc=x.get('protection_check') or {}
    note=(pc.get('notes') or ['(scanner finding: the check only adds notes)'])[0].replace('protection check: ','')
    rows.append(dict(file=f,line=x['line'],claim=k,evidence=x['review'].get('evidence','')[:70],grp=hit[0],why=hit[1],note=note,
      verdict=cv[f],in_plain=(f,x['line'],x['rules'][0]) in plainkeys))
assert not miss,miss
assert len(rows)==len(set((r['file'],r['line'],r['claim']) for r in rows))
byg=collections.Counter(r['grp'] for r in rows)
fileg=collections.defaultdict(collections.Counter)
for r in rows: fileg[r['file']][r['grp']]+=1
print(len(rows),'findings',dict(byg))
for f in FP: print(f,cv[f],dict(fileg[f]))
json.dump(dict(rows=rows,by_group=byg),open(R+'fp_rows.json','w'),indent=1)
