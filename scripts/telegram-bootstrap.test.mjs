import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';

test('signed backend bootstrap is standalone; Pluto bootstrap optionally installs its executor', async () => {
  assert.equal(process.env.PLUTO_BOOTSTRAP_FIXTURE, '1');
  await fs.access('/.dockerenv');
  const assets = process.env.PLUTO_RELEASE_FIXTURE_DIR;
  assert(assets);
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'pluto-telegram-bootstrap-'));
  const commands = path.join(directory, 'commands');
  await fs.mkdir(commands);
  await fs.writeFile(path.join(commands, 'curl'), `#!/bin/sh
for arg do :; done
asset="\${arg##*/}"
echo "$asset" >> "$FIXTURE_WORK/downloads"
case "$asset" in pluto-telegram-linux-*)
  if [ "\${CORRUPT_TELEGRAM:-0}" = 1 ]; then printf corrupt; exit 0; fi;;
esac
cat "$FIXTURE_ASSETS/$asset"
`, {mode: 0o755});
  const systemctl = `#!/bin/sh
echo "$*" >> "$FIXTURE_WORK/systemctl"
if [ "$*" = 'enable --now pluto.service' ]; then
  nohup /usr/local/bin/pluto daemon > "$FIXTURE_WORK/daemon.log" 2>&1 < /dev/null &
  echo "$!" > "$FIXTURE_WORK/daemon.pid"
fi
`;
  await fs.writeFile(path.join(commands, 'systemctl'), systemctl, {mode: 0o755});
  await fs.rename('/usr/bin/systemctl', path.join(directory, 'real-systemctl')).catch(error => {
    if (error.code !== 'ENOENT') throw error;
  });
  await fs.writeFile('/usr/bin/systemctl', systemctl, {mode: 0o755});
  const env = {...process.env, PATH: `${commands}:${process.env.PATH}`, FIXTURE_ASSETS: assets, FIXTURE_WORK: directory};
  const bootstrap = (file, args = [], extra = {}) => spawnSync('sh', [path.join(assets, file), ...args], {
    env: {...env, ...extra}, encoding: 'utf8', timeout: 50000,
  });
  const expectSuccess = result => assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  const backendFiles = ['/usr/local/bin/pluto-telegram','/etc/systemd/system/pluto-telegram.service'];
  const plutoFiles = ['/usr/local/bin/pluto','/etc/systemd/system/pluto.service','/etc/systemd/system/pluto-telegram-helper.socket','/etc/systemd/system/pluto-telegram-helper.service'];
  try {
    assert.notEqual(bootstrap('telegram-bootstrap.sh', [], {CORRUPT_TELEGRAM: '1'}).status, 0);
    for (const file of [...backendFiles, ...plutoFiles]) await assert.rejects(fs.access(file));

    const backend = bootstrap('telegram-bootstrap.sh');
    expectSuccess(backend);
    assert.match(backend.stdout, /sudo pluto-telegram start-bot/);
    for (const file of backendFiles) await fs.access(file);
    for (const file of plutoFiles) await assert.rejects(fs.access(file));
    assert.doesNotMatch(await fs.readFile(path.join(directory, 'downloads'), 'utf8'), /^pluto-linux-/m);
    assert.doesNotMatch(await fs.readFile(path.join(directory, 'systemctl'), 'utf8'), /enable|restart/);
    const tokenFile = '/etc/pluto-telegram/bot-token';
    const botFile = '/etc/pluto-telegram/bot.json';
    assert.equal((await fs.stat(tokenFile)).mode & 0o777, 0o600);
    assert.equal(await fs.readFile(tokenFile, 'utf8'), '');
    const config = JSON.parse(await fs.readFile(botFile, 'utf8'));
    config.host = 'operator-edited';
    await fs.writeFile(botFile, JSON.stringify(config));
    expectSuccess(bootstrap('telegram-bootstrap.sh'));
    assert.equal(JSON.parse(await fs.readFile(botFile, 'utf8')).host, config.host);

    assert.match(bootstrap('bootstrap.sh', ['--telegram-executor-only']).stderr, /Install or update Pluto/);
    expectSuccess(bootstrap('bootstrap.sh', ['--with-telegram-executor']));
    for (const file of plutoFiles) await fs.access(file);
    assert.doesNotMatch(await fs.readFile('/etc/pluto-telegram/helper.json','utf8'), /"remote"|bot_token/);
    const systemdActions = await fs.readFile(path.join(directory, 'systemctl'), 'utf8');
    assert.match(systemdActions, /enable --now pluto\.service/);
    assert.match(systemdActions, /enable --now pluto-telegram-helper\.socket/);
    assert.doesNotMatch(systemdActions, /restart pluto-telegram(-helper)?\.service/);
    expectSuccess(bootstrap('bootstrap.sh', ['--telegram-executor-only']));
  } finally {
    const pid = await fs.readFile(path.join(directory, 'daemon.pid'), 'utf8').catch(() => '');
    if (pid) process.kill(Number(pid.trim()));
    await fs.rm('/usr/bin/systemctl', {force:true});
    await fs.rename(path.join(directory, 'real-systemctl'), '/usr/bin/systemctl').catch(error => {
      if (error.code !== 'ENOENT') throw error;
    });
    for (const file of [...backendFiles, ...plutoFiles]) await fs.rm(file, {force:true});
    await fs.rm(directory, {recursive: true, force: true});
  }
});
