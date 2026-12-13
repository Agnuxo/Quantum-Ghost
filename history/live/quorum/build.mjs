/** Rebuild the experimental JavaScript transport including the MIT attribution. */
import {build} from '../base/node_modules/esbuild/lib/main.js';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';

const root=fileURLToPath(new URL('../base/',import.meta.url));
const notices=['LICENSE','licenses/noble-hashes.txt','licenses/noble-post-quantum.txt']
  .map(file=>readFileSync(resolve(root,file),'utf8').trim().replaceAll('\r\n','\n'));
const banner=['/*!','Quantum Ghost Protocol · experimental reference under MIT',
              notices[0],'Bundled third-party packages under MIT',
              '@noble/hashes',notices[1],'@noble/post-quantum',notices[2],'*/'].join('\n');
for(const [format,outfile] of [['esm','../quorum/hybrid.mjs']]){
  await build({absWorkingDir:root,entryPoints:['../quorum/hybrid.js'],nodePaths:[resolve(root,'node_modules')],bundle:true,format,
               ...(format==='iife'?{globalName:'QGP'}:{}),banner:{js:banner},
               target:'es2022',platform:'browser',outfile,legalComments:'inline'});
}
