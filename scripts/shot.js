// Tangkapan layar dasbor Kibana dan konsol analis: SOAR_KEY=... node scripts/shot.js <dir>
const {chromium}=require('playwright');(async()=>{const d=process.argv[2]||'results',b=await chromium.launch();
const p=await b.newPage({viewport:{width:1500,height:1330},deviceScaleFactor:2});
await p.goto('http://127.0.0.1:5601/app/dashboards#/view/sigap?_g=(time:(from:now-'+(process.env.SPAN||'15m')+',to:now))',{timeout:60000});
await p.waitForTimeout(9000);for(let i=0;i<4;i++){const x=p.getByRole('button',{name:'Dismiss',exact:true}).first();if(await x.count())await x.click().catch(()=>{});await p.waitForTimeout(900)}await p.waitForTimeout(3000);await p.screenshot({path:d+'/kibana_dasbor.png'});
const q=await b.newPage({viewport:{width:1200,height:950},deviceScaleFactor:2});await q.goto('http://127.0.0.1:8001/console');
await q.fill('#n','analis-demo');await q.fill('#k',process.env.SOAR_KEY);await q.click('header button');await q.waitForTimeout(2000);await q.screenshot({path:d+'/konsol_analis.png'});await b.close()})()
