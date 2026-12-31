// The LMDG exam: scores what "node tools/lmdg.mjs pack" kept and says how much of it was the attackers'.
//   node tools/lmdg_exam.mjs lmdg-signins.br
// LMDG labels processes, not sign-ins, so the sign-ins need an answer key. The one below was written from the labelled
// processes, their logon sessions and command lines, and fixed before anything was scored (docs/test-results.md).
import { readFileSync } from 'node:fs';
import { Collect, Rules, Story } from './node.mjs';
import { unpack } from './lmdg.mjs';

// key(source, account, target, its first time in ms) -> [attack, ordinary or unclear, which of LMDG's attacks]
const START=Date.parse('2024-10-21T00:00:00Z');
const norm=s=>s.toUpperCase().replace(/^.*\\/,'');
const HOST={'192.168.0.100':'JUMP-SERVER','192.168.57.100':'LMTWIN10-010','192.168.59.100':'LMTWIN10-08','192.168.60.100':'LMTWIN10-11','192.168.57.11':'LMT-IT-DC01','192.168.62.11':'LMT-HR-DC01','192.168.59.11':'LMT-SALES-DC01','192.168.60.11':'LMT-MARKETING-DC01','LMT-MARKETING-D':'LMT-MARKETING-DC01','LMT-SERVERS-DC0':'LMT-SERVERS-DC01','192.168.58.13':'DB-SERVER','192.168.56.10':'LMTDC01'};
export const host=s=>HOST[norm(s)]||norm(s);
const RES={'LMTWIN10-010':'SARAH ADAMS','LMTWIN10-08':'LUCI','LMTWIN10-11':'JANE'},ADM={'LMTWIN10-010':'4.1/5.1','LMTWIN10-08':'4.2/5.2','LMTWIN10-11':'4.3/5.3'};
const ROAST={FOREST:'4.1',TWILIGHT:'2.1',TREE:'4.2',DANIEL:'2.2',LEAF:'4.3',RUTH:'2.3'};
const DC={'LMT-IT-DC01':'1.1/3.1/4.1','LMT-HR-DC01':'6.1/7.1','LMT-SALES-DC01':'3.2/4.2','LMT-MARKETING-DC01':'3.3/4.3'};
export function key(src,user,svc,first){
 const s=host(src),u=norm(user),v=host(svc),full=user.toUpperCase();
 if(first<START)return ['ordinary',''];                                   // a path that was there before the attackers were
 if(s==='JUMP-SERVER')return ['attack','jump/'+u];                         // nobody else ever used it
 if(RES[s]){
  if(u===RES[s])return v==='LMTDC01'?['attack',ADM[s].split('/')[1]]:['ordinary',''];      // the resident's own account: only the labelled dcsync-like step at the root controller
  if(u==='ADMINISTRATOR')return ['attack',ADM[s]];
  if(ROAST[u])return ['attack',ROAST[u]];
  return ['unclear',''];
 }
 if(DC[s]&&u==='ADMINISTRATOR'&&(v==='DB-SERVER'||v==='NTLM'))return ['attack',DC[s]];      // the admin-only shares
 if(DC[s]&&u==='ADMINISTRATOR'&&v===s&&s!=='LMT-IT-DC01')return ['attack',DC[s]];           // pass the hash, onto itself
 if((s==='LMTDC01'||s==='DB-SERVER')&&u==='ADMINISTRATOR'&&/^(DB-SERVER|NTLM|LMT-SERVERS-DC01)$/.test(v))return ['unclear',''];   // new, by the lab's own administrators or the attackers: nothing says
 return ['ordinary',''];
}

const log = (d, to) => { const c = Collect.create(); for (const [, id, rec, t, h, f] of d.events) if (t < to) c.add(id, t / 1000, { host: h, f, rec }, 0, false); const m = Collect.create(); m.take(c.part(), 0); return m.finish({}); };
const d = unpack(readFileSync(process.argv[2])); d.events.sort((a, b) => a[3] - b[3]);
for (const [name, to] of [['October 10 to November 3', '2024-11-04'], ['October 10 to January 31', '2025-02-02']]) {
  const L = log(d, Date.parse(to)), J = Rules.judge(L, {}), convs = [], verdict = [], n = {};
  for (let c = 0; c < J.score.length; c++) {
    const u = L.convUser[c], src = L.places[L.convSrc[c]], user = L.accounts[u], svc = L.places[L.convSvc[c]], first = L.t[L.rows[L.start[c]]], s = J.score[c];
    convs.push({ i: c, src, user, svc, key: '' + c, first });
    const v = L.isMachine[u] || L.isSystem[u] ? 'machine' : key(src, user, svc, first * 1000)[0]; verdict.push(v);
    const x = n[v] || (n[v] = { paths: 0, high: 0, medium: 0, some: 0, nothing: 0, most: 0 }); x.paths++; x[s >= 60 ? 'high' : s >= 40 ? 'medium' : s >= 10 ? 'some' : 'nothing']++; x.most = Math.max(x.most, s);
  }
  const leads = Story.leads(convs, J).filter((x) => x.score >= 40), bad = leads.filter((x) => x.convs.some((c) => verdict[typeof c === 'number' ? c : c.i] === 'attack'));
  console.log(name + '\n  attackers: ' + JSON.stringify(n.attack) + '\n  everyone else: ' + JSON.stringify(n.ordinary) + '\n  can\'t tell: ' + JSON.stringify(n.unclear) + '\n  leads of 40 or more: ' + leads.length + ', ' + bad.length + ' of them with the attackers in them');
  for (const x of leads) if (to < '2025' || !bad.includes(x)) console.log('    ' + x.score + '  ' + [x.top.src, x.top.user, x.top.svc].join(' > ') + '  (' + J.tags[x.top.i].map((g) => g.id).join(', ') + ')');
}
