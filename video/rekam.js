// Pengendali rekaman demo. Pakai: DISPLAY=:77 node video/rekam.js <dir_suara> <dir_keluaran> [uji]
const {chromium}=require('playwright'),{execFileSync,spawn}=require('child_process'),fs=require('fs'),path=require('path');
const [,,SU,OUT,UJI]=process.argv,W=1920,HT=1000,R=path.resolve(__dirname,'..'),N=JSON.parse(fs.readFileSync(__dirname+'/naskah.json')),D=JSON.parse(fs.readFileSync(SU+'/durasi.json'));
const sleep=s=>new Promise(r=>setTimeout(r,s*1000)),x=(...a)=>execFileSync('xdotool',a.map(String)).toString().trim(),PY=process.env.PY||'python3';
const env=Object.fromEntries(fs.readFileSync(R+'/.env','utf8').trim().split('\n').map(l=>{const i=l.indexOf('=');return[l.slice(0,i),l.slice(i+1)]}));
(async()=>{
 const term=spawn('xterm',['-class','DEMO','-fa','DejaVu Sans Mono','-fs','20','-bg','#101820','-fg','#e8eef3','-bw','0','-b','18','+sb','-geometry','130x36+0+0','-e','bash','--norc','--noprofile'],{env:{...process.env,PS1:'\\[\\e[1;32m\\]sigap$\\[\\e[0m\\] ',PY},cwd:R,stdio:'ignore'});
 const ctx=await chromium.launchPersistentContext(OUT+'/profil',{headless:false,viewport:null,ignoreDefaultArgs:['--enable-automation'],args:[`--window-size=${W},${HT}`,'--window-position=0,0','--no-default-browser-check','--test-type','--disable-background-networking','--disable-component-update','--disable-features=Translate']});
 const sl=ctx.pages()[0];await sl.goto('file://'+__dirname+'/slides.html');await sleep(2);
 const T=x('search','--class','DEMO').split('\n').pop(),B=x('search','--onlyvisible','--class','chrom').split('\n').pop();
 const bar=await sl.evaluate(()=>outerHeight-innerHeight);x('windowsize',B,W,HT+bar);x('windowmove',B,0,-bar);await sleep(1);
 const kb=await ctx.newPage();await kb.goto("http://127.0.0.1:5601/app/dashboards#/view/sigap?embed=true&_g=(refreshInterval:(pause:!f,value:4000),time:(from:now-4m,to:now))",{timeout:60000});await sleep(9);
 for(const t of ["Don't show again"]){const c=kb.getByText(t).first();if(await c.count())await c.click().catch(()=>{})}
 for(let i=0;i<4;i++){const d=kb.getByRole('button',{name:'Dismiss',exact:true}).first();if(await d.count())await d.click().catch(()=>{});await sleep(.6)}
 const ko=await ctx.newPage();let dlg=null;ko.on('dialog',async()=>{await sleep(.7);x('windowfocus',B);x('type','--delay','32',dlg);await sleep(.6);x('key','Return')});await ko.goto('http://127.0.0.1:8001/console');await ko.evaluate(()=>document.body.style.zoom='1.3');
 await ko.fill('#n','analis-demo');await ko.fill('#k',env.SOAR_KEY);
 const layar=async p=>{await p.bringToFront();x('windowraise',B)},termPenuh=()=>{x('windowmove',T,0,0);x('windowsize',T,W,HT);x('windowraise',T);x('windowfocus',T)},termBawah=()=>{x('windowmove',T,0,HT-300);x('windowsize',T,W,300);x('windowraise',T);x('windowfocus',T)};
 const ketik=async(c,bersih=true)=>{x('windowfocus',T);if(bersih){x('key','ctrl+l');await sleep(.15)}x('type','--delay','28',c);await sleep(.25);x('key','Return')};
 const klik=async l=>{for(let i=0;i<2;i++){await ko.evaluate(async()=>{await go();clearTimeout(T)});await sleep(.2)}await l.scrollIntoViewIfNeeded();await sleep(.5);const b=await l.evaluate(e=>{const r=e.getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}});const y0=+x('getmouselocation').match(/y:(\d+)/)[1],x0=+x('getmouselocation').match(/x:(\d+)/)[1];for(let i=1;i<=14;i++){x('mousemove',Math.round(x0+(b.x-x0)*i/14),Math.round(y0+(b.y-y0)*i/14));await sleep(.03)}await sleep(.4);x('click','1')};
 const slide=async(i)=>{await sl.evaluate(i=>show(i),i);await layar(sl)};
 const baris=(k,min)=>ko.locator('#p tr').filter({hasText:k}).filter({has:ko.locator('td:nth-child(4)').filter({hasText:min})}).first();
 let rid=null;
 // tindakan: {adegan: {indeks_kalimat|'awal'|'akhir': fungsi}}
 const A={
  judul:{awal:()=>slide('judul')},masalah:{awal:()=>slide('masalah')},
  arsitektur:{awal:()=>slide('arsitektur'),0:()=>sl.evaluate(()=>sorot([1])),1:()=>sl.evaluate(()=>sorot([2,3])),2:()=>sl.evaluate(()=>sorot([4])),3:()=>sl.evaluate(()=>sorot([5]))},metode:{awal:()=>slide('metode')},
  siap:{awal:async()=>{termPenuh();await ketik('video/demo.sh status')}},kebijakan:{awal:async()=>{termPenuh();await ketik('video/demo.sh kebijakan')}},
  serangan:{awal:async()=>{await layar(kb);termBawah();await ketik('$PY scripts/replay_live.py > /dev/null & video/demo.sh aksi')},akhir:()=>sleep(UJI?3:26)},
  alert:{awal:async()=>{x('windowfocus',T);x('key','ctrl+c');termPenuh();await sleep(.4);await ketik('video/demo.sh alert')}},
  hitl:{awal:async()=>{await ko.evaluate(()=>go());await sleep(.6);await layar(ko);x('mousemove',960,120)},
   1:async()=>{await ko.evaluate(async()=>{await go();clearTimeout(T)});const r=baris('webattack',/^(77|82|85)/);rid=(await r.locator('td').first().textContent()).trim();dlg='pola serangan web terkonfirmasi';await klik(r.getByText('Blokir',{exact:true}))},
   2:async()=>{dlg='diverifikasi aman (demo)';await klik(baris('portscan',/^92/).getByText('Tolak',{exact:true}))},
   3:async()=>{await sleep(1.5);dlg='uji pemulihan akses';await klik(ko.locator('#a tr').filter({hasText:rid}).getByText('Rollback',{exact:true}).first())},akhir:()=>sleep(3.5)},
  privasi:{awal:async()=>{termPenuh();await ketik('video/demo.sh firewall')},1:()=>ketik('video/demo.sh privasi'),2:()=>ketik('video/demo.sh audit',false)},
  latensi:{awal:()=>slide('latensi')},evaluasi:{awal:async()=>{termPenuh();await ketik('video/demo.sh evaluasi')},akhir:()=>sleep(4)},
  hasil:{awal:()=>slide('hasil')},batasan:{awal:()=>slide('batasan')},tutup:{awal:()=>slide('tutup'),akhir:()=>sleep(2)}};
 x('mousemove',W-1,HT-1);x('windowfocus',T);await ketik('PY='+PY);await slide('judul');await sleep(1);
 const ff=spawn('ffmpeg',['-y','-loglevel','error','-f','x11grab','-framerate','25','-video_size',`${W}x${HT}`,'-i',process.env.DISPLAY,'-c:v','libx264','-preset','veryfast','-tune','zerolatency','-crf','17','-pix_fmt','yuv420p','-stats_period','0.1','-progress','pipe:1',OUT+'/layar.mkv'],{stdio:['pipe','pipe','inherit']});
 const t0=await new Promise(r=>ff.stdout.on('data',d=>{const m=[...String(d).matchAll(/out_time_us=(\d+)/g)].pop();if(m&&+m[1]>0)r(Date.now()-m[1]/1000)}));const L=[];let r0=0;await sleep(.8);
 for(const a of N){const f=A[a.id]||{};if(UJI&&!UJI.split(',').includes(a.id))continue;
  if(a.id==='serangan')r0=Date.now();if(a.id==='evaluasi'&&r0&&!UJI){const s=184-(Date.now()-r0)/1000;if(s>0){console.log('tunggu replay',s.toFixed(1));await sleep(s)}}
  if(f.awal)await f.awal();await sleep(.35);
  for(let i=0;i<a.teks.length;i++){const s=(Date.now()-t0)/1000,g=D[a.id][i];L.push({id:a.id,i,mulai:s,durasi:g,teks:a.teks[i]});const p=f[i]?f[i]():null;await Promise.all([p,sleep(g+.55)])}
  if(f.akhir)await f.akhir();console.log(a.id,((Date.now()-t0)/1000).toFixed(1))}
 fs.writeFileSync(OUT+'/waktu.json',JSON.stringify(L,null,1));ff.stdin.write('q');await new Promise(r=>ff.on('close',r));await ctx.close();term.kill()
})().catch(e=>{console.error('GAGAL',e);process.exit(1)});
