const { chromium } = require('@playwright/test');
(async()=>{
 const b=await chromium.launch({headless:true});
 const p=await b.newPage();
 p.on('console',m=>console.log('CONSOLE',m.type(),m.text()));
 p.on('pageerror',e=>console.log('PAGEERROR',e.message));
 await p.goto('http://127.0.0.1:5000',{waitUntil:'networkidle'});
 console.log('ready',await p.evaluate(()=>document.documentElement.className));
 console.log('buttons',await p.getByText('New scan',{exact:false}).count());
 await p.getByRole('button',{name:/New scan/i}).click();
 await p.waitForTimeout(500);
 console.log('scan class',await p.locator('#view-scan').getAttribute('class'));
 console.log('bread',await p.locator('#breadcrumbTitle').textContent());
 await b.close();
})();
