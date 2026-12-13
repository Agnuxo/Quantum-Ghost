// Test-only virtual WebAuthn authenticator. MIT. Francisco Angulo de Lafuente.
// Every page request is intercepted. No user's browser profile is used.
const {chromium} = require("playwright");
const readline = require("node:readline");
const url = "https://approval.test/";
async function run(){
 const browser=await chromium.launch({executablePath:process.env.QGC_EDGE || undefined, headless:true,
   args:["--disable-background-networking","--disable-sync","--no-first-run"]});
 try {
   const context=await browser.newContext({serviceWorkers:"block"});
   await context.route("**/*",route=>route.request().url()===url
     ?route.fulfill({status:200,contentType:"text/html",body:"<!doctype html><title>Local approval test</title>"})
     :route.abort());
   const page=await context.newPage();
   await page.goto(url);
   const cdp=await context.newCDPSession(page);
   await cdp.send("WebAuthn.enable");
   const {authenticatorId}=await cdp.send("WebAuthn.addVirtualAuthenticator",{options:{
      protocol:"ctap2",transport:"usb",hasResidentKey:true,hasUserVerification:true,
      isUserVerified:true,automaticPresenceSimulation:true
   }});
   console.log(JSON.stringify({version:browser.version()}));
   for await (const row of readline.createInterface({input:process.stdin})){
     const req=JSON.parse(row);
     if(req.kind==="end") break;
     await cdp.send("WebAuthn.setUserVerified",{authenticatorId,isUserVerified:req.kind!=="noUV"});
     const value=await page.evaluate(async ({kind,options})=>{
       const create=kind==="create";
       const publicKey=create ? PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey)
         : PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
       if(kind==="noUV") publicKey.userVerification="discouraged";
       publicKey.timeout=10000;
       const answer=create ? await navigator.credentials.create({publicKey}) : await navigator.credentials.get({publicKey});
       return answer.toJSON();
     },req);
     console.log(JSON.stringify(value));
   }
 } finally {await browser.close();}
}
run().catch(err=>{console.error("Virtual authenticator test failed",String(err.message).slice(0,255));process.exit(1);});
