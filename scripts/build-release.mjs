import { constants, createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import {buildNotices,noticeAsset,noticeFormat} from './runtime-notices.mjs';
import {buildRuntimeContract,requiresContract,inspectLinkedModules,verifyEmbeddedArchive} from './runtime-contract.mjs';
import {requiresTelegram, verifyTelegramModules} from './telegram-release.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const version = process.env.PLUTO_VERSION ?? readFileSync(path.join(root, '.release/pluto.version'), 'utf8').trim();
const repository = process.env.PLUTO_REPOSITORY;
const keyPath = process.env.PLUTO_RELEASE_KEY_FILE;
let sourceRevision;
try { sourceRevision = execFileSync('git', ['rev-parse', 'HEAD'], {cwd:root,encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim(); }
catch { if (process.env.PLUTO_ALLOW_UNVERSIONED_TEST_BUILD !== '1') throw new Error('A release requires a Git checkout; unversioned fixtures need PLUTO_ALLOW_UNVERSIONED_TEST_BUILD=1.'); }
const toolchain=execFileSync(process.env.GO_BINARY ?? 'go',['env','GOVERSION'],{cwd:root,encoding:'utf8'}).trim();
if(toolchain!=='go1.26.11') throw new Error('Use the qualified Go 1.26.11 toolchain.');
if (!/^\d+\.\d+\.\d+$/.test(version) || !/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/.test(repository ?? '') || !keyPath) {
  throw new Error('Set PLUTO_VERSION, PLUTO_REPOSITORY and PLUTO_RELEASE_KEY_FILE (RSA PEM).');
}
if(!requiresContract(version))throw Error('New SQLite-linked releases require the qualified runtime-contract policy version.');
const key = createPrivateKey(readFileSync(keyPath));
if (key.asymmetricKeyType !== 'rsa' || key.asymmetricKeyDetails.modulusLength < 3072) throw new Error('Use an RSA key of at least 3072 bits.');
const publicKey = createPublicKey(key).export({ type: 'spki', format: 'pem' });
const publicKeyBase64 = Buffer.from(publicKey).toString('base64');
const out = process.env.PLUTO_OUTPUT_DIRECTORY ? path.resolve(process.env.PLUTO_OUTPUT_DIRECTORY) : path.join(root, 'dist');
mkdirSync(out, { recursive: true });
const artifacts = {};
const telegramArtifacts = {};
const linkedModules = {};
const telegram = requiresTelegram(version);
for (const arch of ['amd64', 'arm64']) {
  const build = (command, extraFlags = '') => {
    const name = `${command}-linux-${arch}`;
    execFileSync(process.env.GO_BINARY ?? 'go', ['build', '-trimpath', '-ldflags', `-s -w -X main.Version=${version}${extraFlags}`, '-o', path.join(out, name), `./cmd/${command}`], {
    cwd: root, stdio: 'inherit', env: { ...process.env, GOOS: 'linux', GOARCH: arch, CGO_ENABLED: '0' },
    });
    const bytes = readFileSync(path.join(out, name));
    const asset = { url: `${repository}/releases/download/pluto-v${version}/${name}`, sha256: createHash('sha256').update(bytes).digest('hex'), size: bytes.length };
    return {asset, modules: inspectLinkedModules(path.join(out, name), {architecture: `linux-${arch}`, qualified: true})};
  };
  const architecture = `linux-${arch}`;
  const pluto = build('pluto', ` -X main.ReleasePublicKey=${publicKeyBase64}`);
  artifacts[architecture] = pluto.asset;
  linkedModules[architecture] = pluto.modules;
  if (telegram) {
    const component = build('pluto-telegram');
    verifyTelegramModules(component.modules, pluto.modules);
    telegramArtifacts[architecture] = component.asset;
  }
}
const noticeBytes=buildNotices(root,linkedModules);
if(!readFileSync(path.join(root,'internal/pluto/runtime-notices.tar')).equals(noticeBytes))throw Error('Embedded source archive is stale; explicitly regenerate and review linked runtime notices.');
for(const arch of ['amd64','arm64'])verifyEmbeddedArchive(readFileSync(path.join(out,`pluto-linux-${arch}`)),noticeBytes);
const native=process.platform==='linux'?{x64:'amd64',arm64:'arm64'}[process.arch]:undefined;
if(!native)throw Error('Release qualification requires a Linux amd64 or arm64 builder for the explicit archive command.');
if(!execFileSync(path.join(out,`pluto-linux-${native}`),['licenses','--archive'],{timeout:5000,maxBuffer:2*1024*1024}).equals(noticeBytes))throw Error('Candidate explicit embedded archive output differs.');
if (telegram) {
  for (const arch of ['amd64', 'arm64']) verifyEmbeddedArchive(readFileSync(path.join(out, `pluto-telegram-linux-${arch}`)), noticeBytes);
  const binary = path.join(out, `pluto-telegram-linux-${native}`);
  if (execFileSync(binary, ['--version'], {encoding:'utf8',timeout:5000}).trim() !== version ||
      !execFileSync(binary, ['licenses','--archive'], {timeout:5000,maxBuffer:2*1024*1024}).equals(noticeBytes)) throw Error('Telegram candidate identity or notice archive differs.');
}
writeFileSync(path.join(out,noticeAsset),noticeBytes);
const runtimeNotices={format:noticeFormat,artifact:{url:`${repository}/releases/download/pluto-v${version}/${noticeAsset}`,sha256:createHash('sha256').update(noticeBytes).digest('hex'),size:noticeBytes.length}};
const runtimeContract=buildRuntimeContract(runtimeNotices.artifact);
const manifest = Buffer.from(JSON.stringify({ schema: 1, version, sourceRevision:sourceRevision??null, toolchain, artifacts, runtimeNotices, runtimeContract, ...(telegram ? {telegramArtifacts} : {}) }, null, 2) + '\n');
writeFileSync(path.join(out, 'pluto-release.json'), manifest);
const keyId = createHash('sha256').update(createPublicKey(key).export({type:'spki',format:'der'})).digest('hex');
writeFileSync(path.join(out, 'pluto-release.json.sig.json'), JSON.stringify({schema:'exocortex.release-signature.v1',algorithm:'RSA-PSS-SHA256',key_id:keyId,signature:sign('sha256', manifest, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }).toString('base64')}) + '\n');
writeFileSync(path.join(out, 'release-public.pem'), publicKey);
const unit = readFileSync(path.join(root, 'packaging/pluto.service'), 'utf8').trim();
const telegramInstaller = readFileSync(path.join(root, 'packaging/install-telegram.sh'), 'utf8')
  .replace('@BOT_UNIT@', readFileSync(path.join(root, 'packaging/pluto-telegram.service'), 'utf8').trim())
  .replace('@HELPER_UNIT@', readFileSync(path.join(root, 'packaging/pluto-telegram-helper.service'), 'utf8').trim())
  .replace('@HELPER_SOCKET@', readFileSync(path.join(root, 'packaging/pluto-telegram-helper.socket'), 'utf8').trim());
const bootstrap = readFileSync(path.join(root, 'packaging/bootstrap.sh'), 'utf8')
  .replaceAll('@REPOSITORY@', repository).replaceAll('@VERSION@', version)
  .replaceAll('@PUBLIC_KEY@', publicKeyBase64).replace('@SYSTEMD_UNIT@', unit)
  .replaceAll('@CONTRACT_VERIFIER@',readFileSync(path.join(root,'packaging/verify-runtime-contract.py'),'utf8'))
  .replace('@NOTICE_VERIFIER@',readFileSync(path.join(root,'packaging/verify-runtime-notices.py'),'utf8'))
  .replace('@TELEGRAM_INSTALLER@', () => telegramInstaller);
writeFileSync(path.join(out, 'bootstrap.sh'), bootstrap, { mode: 0o755 });
if (telegram) writeFileSync(path.join(out, 'telegram-bootstrap.sh'), bootstrap.replace('TELEGRAM_BOOTSTRAP=0', 'TELEGRAM_BOOTSTRAP=1'), {mode: 0o755});
console.log(`Prepared signed Pluto ${version} for Linux amd64 and arm64 in ${out}.`);
